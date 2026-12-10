"""Utilitários de código-fonte compartilhados pelos motores regex e AST (RF-07, RF-10).

``mask_comments`` separa o que é código do que é comentário sem executar nada:
comentários viram espaços (preservando colunas e quebras de linha) e o texto de cada
comentário é devolvido à parte, para que ``codeguard:ignore`` só valha dentro de comentário real.
"""

from __future__ import annotations

import tokenize

# Caracteres que str.splitlines() trata como fim de linha; nunca são mascarados,
# para que a contagem de linhas do texto mascarado seja idêntica à do original.
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")

# Caracteres após os quais uma barra '/' inicia um literal de regex em JavaScript.
_REGEX_PRECEDERS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do")

Span = tuple[int, int]


def _python_comment_spans_tokenize(code: str) -> list[Span] | None:
    """Spans de comentário via tokenize; None se o código não pôde ser tokenizado."""
    lines = code.splitlines(keepends=True)
    starts: list[int] = []
    pos = 0
    for line in lines:
        starts.append(pos)
        pos += len(line)

    it = iter(lines)

    def readline() -> str:
        return next(it, "")

    spans: list[Span] = []
    try:
        for tok in tokenize.generate_tokens(readline):
            if tok.type == tokenize.COMMENT:
                (row, col), (_, end_col) = tok.start, tok.end
                base = starts[row - 1]
                spans.append((base + col, base + end_col))
    except (tokenize.TokenError, SyntaxError, IndexError):
        return None
    return spans


def _scan_spans(code: str, language: str) -> list[Span]:
    """Máquina de estados que reconhece strings e comentários (JS e fallback Python)."""
    is_js = language == "javascript"
    spans: list[Span] = []
    n = len(code)
    i = 0
    # pilha de chaves abertas dentro de ${...} em template literals (JS)
    template_stack: list[int] = []
    brace_depth = 0

    def last_code_char(idx: int) -> str:
        j = idx - 1
        while j >= 0 and code[j] in " \t":
            j -= 1
        return code[j] if j >= 0 else "\n"

    def preceded_by_keyword(idx: int) -> bool:
        j = idx - 1
        while j >= 0 and code[j] in " \t":
            j -= 1
        word_end = j + 1
        while j >= 0 and (code[j].isalnum() or code[j] in "_$"):
            j -= 1
        return code[j + 1 : word_end] in _REGEX_KEYWORDS

    def skip_quoted(start: int, quote: str) -> int:
        """Retorna índice logo após a string simples/dupla que começa em start."""
        j = start + 1
        while j < n:
            c = code[j]
            if c == "\\":
                j += 2
                continue
            if c == quote:
                return j + 1
            if c in "\n\r":  # string não terminada: volta ao modo código
                return j
            j += 1
        return n

    def skip_template(start: int) -> int:
        """Percorre template literal a partir de start (após a crase ou após um '}' de ${...}).

        Retorna índice onde parar: após a crase final, ou após '${' (entrando em código).
        """
        nonlocal brace_depth
        j = start
        while j < n:
            c = code[j]
            if c == "\\":
                j += 2
                continue
            if c == "`":
                return j + 1
            if c == "$" and j + 1 < n and code[j + 1] == "{":
                template_stack.append(brace_depth)
                brace_depth += 1
                return j + 2
            j += 1
        return n

    def skip_regex(start: int) -> int:
        j = start + 1
        in_class = False
        while j < n:
            c = code[j]
            if c == "\\":
                j += 2
                continue
            if c in "\n\r":
                return j
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                return j + 1
            j += 1
        return n

    while i < n:
        c = code[i]
        if is_js:
            if c == "/" and i + 1 < n and code[i + 1] == "/":
                j = i
                while j < n and code[j] not in _LINE_BREAKS:
                    j += 1
                spans.append((i, j))
                i = j
                continue
            if c == "/" and i + 1 < n and code[i + 1] == "*":
                end = code.find("*/", i + 2)
                j = n if end == -1 else end + 2
                spans.append((i, j))
                i = j
                continue
            if c == "/" and (last_code_char(i) in _REGEX_PRECEDERS or preceded_by_keyword(i)):
                i = skip_regex(i)
                continue
            if c in "'\"":
                i = skip_quoted(i, c)
                continue
            if c == "`":
                i = skip_template(i + 1)
                continue
            if c == "{":
                brace_depth += 1
            elif c == "}":
                brace_depth -= 1
                if template_stack and brace_depth == template_stack[-1]:
                    template_stack.pop()
                    i = skip_template(i + 1)
                    continue
            i += 1
        else:
            if c == "#":
                j = i
                while j < n and code[j] not in _LINE_BREAKS:
                    j += 1
                spans.append((i, j))
                i = j
                continue
            if c in "'\"":
                if code.startswith(c * 3, i):
                    end = code.find(c * 3, i + 3)
                    # escapes dentro de triple aspas são raros; ignora-os na busca de fim
                    i = n if end == -1 else end + 3
                else:
                    i = skip_quoted(i, c)
                continue
            i += 1
    return spans


def _config_comment_spans(code: str) -> list[Span]:
    """Comentários '#' de requirements.txt: no início da linha ou após espaço, fora de aspas."""
    spans: list[Span] = []
    pos = 0
    for line in code.splitlines(keepends=True):
        quote = ""
        for k, ch in enumerate(line):
            if ch in _LINE_BREAKS:
                break
            if quote:
                if ch == quote:
                    quote = ""
                continue
            if ch in "'\"":
                quote = ch
                continue
            if ch == "#" and (k == 0 or line[k - 1] in " \t"):
                end = k
                while end < len(line) and line[end] not in _LINE_BREAKS:
                    end += 1
                spans.append((pos + k, pos + end))
                break
        pos += len(line)
    return spans


def mask_comments(code: str, language: str) -> tuple[str, list[str]]:
    """Mascara comentários de ``code``.

    Retorna ``(masked, comment_texts)``:
      - ``masked``: o código com cada comentário substituído por espaços (colunas e quebras
        de linha preservadas); strings, inclusive as que contêm ``#``, ``//`` ou ``/*``, ficam intactas;
      - ``comment_texts``: uma entrada por linha (índice = linha - 1) com o texto de comentário
        que aparece naquela linha ("" se não houver). É a única fonte válida para ``codeguard:ignore``.
    """
    if language == "python":
        spans = _python_comment_spans_tokenize(code)
        if spans is None:
            spans = _scan_spans(code, "python")
    elif language == "javascript":
        spans = _scan_spans(code, "javascript")
    elif language == "config":
        spans = _config_comment_spans(code)
    else:
        spans = []

    masked = list(code)
    only_comments = [ch if ch in _LINE_BREAKS else " " for ch in code]
    for start, end in spans:
        for k in range(start, min(end, len(code))):
            ch = code[k]
            if ch in _LINE_BREAKS:
                continue
            masked[k] = " "
            only_comments[k] = ch

    masked_text = "".join(masked)
    comment_lines = "".join(only_comments).splitlines()
    n_lines = len(code.splitlines())
    comment_texts = [ln.strip() for ln in comment_lines]
    comment_texts += [""] * (n_lines - len(comment_texts))
    return masked_text, comment_texts


def line_comment(comment_texts: list[str], line_number: int) -> str:
    """Texto de comentário da linha (base 1), ou "" se não houver."""
    if 1 <= line_number <= len(comment_texts):
        return comment_texts[line_number - 1]
    return ""


__all__ = ["mask_comments", "line_comment"]