"""Motor de análise por expressões regulares e supressão codeguard:ignore (RF-07, RF-10, RF-32, RF-33)."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Optional

from codeguard.core.models import Finding, IgnoredFinding, Rule
from codeguard.core.source_utils import line_comment, mask_comments

IGNORE_MARKER_RE = re.compile(
    r"codeguard\s*:\s*ignore(?:\s*[=:]?\s*([A-Za-z0-9_,\s-]+))?",
    re.IGNORECASE,
)

_RULE_ID_TOKEN_RE = re.compile(r"^[A-Z]+-\d+$")


def check_suppression(comment_text: str, rule_id: str) -> Optional[str]:
    """
    Verifica se o texto de COMENTÁRIO da linha possui diretiva codeguard:ignore aplicável à regra.

    Deve receber apenas o texto de comentário (ver source_utils.mask_comments), nunca a linha crua:
    assim, um marcador dentro de uma string (eval(x + "codeguard:ignore")) não suprime nada.

    Formatos aceitos:
      - # codeguard:ignore                -> ignora todas as regras na linha
      - # codeguard:ignore CG-001         -> ignora apenas CG-001
      - // codeguard:ignore=CG-001,CG-002 -> ignora CG-001 e CG-002
    Retorna a razão registrada caso suprimido, ou None caso contrário.

    Se o marcador vier seguido de texto que não contém nenhum ID de regra válido
    (ex.: "codeguard:ignore CG001" ou "codeguard:ignore motivo qualquer"), a diretiva é
    considerada malformada e NÃO suprime nada: um erro de digitação nunca silencia todas as regras.
    """
    match = IGNORE_MARKER_RE.search(comment_text)
    if not match:
        return None

    raw_ids = match.group(1)
    if not raw_ids or not raw_ids.strip():
        return "codeguard:ignore (todas as regras na linha)"

    tokens = [
        tok.strip().upper()
        for tok in re.split(r"[,\s]+", raw_ids.strip())
        if tok.strip()
    ]
    # Filtra tokens que parecem IDs de regra (ex.: CG-001)
    rule_tokens = [t for t in tokens if _RULE_ID_TOKEN_RE.match(t)]
    if not rule_tokens:
        return None

    if rule_id.upper() in rule_tokens:
        return f"codeguard:ignore ({rule_id.upper()})"

    return None


def extract_context(lines: list[str], line_number: int, radius: int = 2) -> tuple[list[str], list[str]]:
    """Extrai linhas anteriores e posteriores (base 1) para exibição destacada na interface (RF-19)."""
    idx = line_number - 1
    start = max(0, idx - radius)
    end = min(len(lines), idx + radius + 1)
    before = [f"{i + 1}: {lines[i]}" for i in range(start, idx)]
    after = [f"{i + 1}: {lines[i]}" for i in range(idx + 1, end)]
    return before, after


def _multiline_columns(patterns: list[re.Pattern[str]], masked_text: str) -> dict[int, int]:
    """Busca padrões no arquivo inteiro e retorna {linha: coluna} (base 1) do início de cada ocorrência."""
    columns: dict[int, int] = {}
    if not patterns:
        return columns

    line_starts = [0]
    for line in masked_text.splitlines(keepends=True):
        line_starts.append(line_starts[-1] + len(line))

    for regex in patterns:
        for match in regex.finditer(masked_text):
            line_num = bisect_right(line_starts, match.start())
            columns.setdefault(line_num, match.start() - line_starts[line_num - 1] + 1)
    return columns


def apply_regex_rules(
    content: str,
    file_path: str,
    language: str,
    rules: list[Rule],
) -> tuple[list[Finding], list[IgnoredFinding]]:
    """Aplica todas as regras baseadas em regex (ou parte regex de híbridas) sobre o conteúdo.

    Os padrões são testados linha a linha. Os que usam a flag (?s) são testados no arquivo inteiro,
    e o achado aponta para a linha em que a ocorrência começa.
    """
    findings: list[Finding] = []
    ignored: list[IgnoredFinding] = []
    lines = content.splitlines()

    applicable_rules: list[tuple[Rule, list[re.Pattern[str]]]] = []
    for rule in rules:
        if not rule.applies_to(language):
            continue
        if rule.engine == "regex" or (rule.engine == "hybrid" and language != "python"):
            compiled = [re.compile(p) for p in rule.all_patterns()]
            if compiled:
                applicable_rules.append((rule, compiled))
        # Regras híbridas em Python não usam os padrões regex: nesse caso a detecção é feita
        # exclusivamente pelo checker AST (ast_engine.py), e os padrões valem apenas para JavaScript.

    if not applicable_rules:
        return findings, ignored

    masked_text, comment_texts = mask_comments(content, language)
    masked_lines = masked_text.splitlines()

    prepared_rules: list[tuple[Rule, list[re.Pattern[str]], dict[int, int]]] = []
    for rule, compiled in applicable_rules:
        by_line = [p for p in compiled if not p.flags & re.DOTALL]
        multiline = [p for p in compiled if p.flags & re.DOTALL]
        prepared_rules.append((rule, by_line, _multiline_columns(multiline, masked_text)))

    for line_idx, raw_line in enumerate(lines):
        line_num = line_idx + 1
        # Casa padrões apenas contra o código (comentários viram espaços, colunas preservadas);
        # raw_line é mantida para o snippet exibido.
        code_for_match = masked_lines[line_idx] if line_idx < len(masked_lines) else raw_line
        if not code_for_match.strip():
            continue

        for rule, patterns, multiline_columns in prepared_rules:
            column = multiline_columns.get(line_num)
            for regex in patterns:
                m = regex.search(code_for_match)
                if m:
                    column = m.start() + 1
                    break

            if column is None:
                continue

            suppression_reason = check_suppression(line_comment(comment_texts, line_num), rule.id)
            # Também vale na linha anterior, desde que ela contenha somente comentário
            # (mesmo critério do ast_engine.py).
            if not suppression_reason and line_idx > 0 and not masked_lines[line_idx - 1].strip():
                suppression_reason = check_suppression(line_comment(comment_texts, line_num - 1), rule.id)
            if suppression_reason:
                ignored.append(
                    IgnoredFinding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        file_path=file_path,
                        line=line_num,
                        snippet=raw_line.strip(),
                        reason=suppression_reason,
                    )
                )
                continue

            before, after = extract_context(lines, line_num)
            findings.append(
                Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line_num,
                    column=column,
                    snippet=raw_line.strip(),
                    context_before=before,
                    context_after=after,
                    description=rule.description,
                    recommendation=rule.recommendation,
                    bad_example=rule.bad_example,
                    good_example=rule.good_example,
                    references=list(rule.references),
                    engine="regex",
                    language=language,
                )
            )

    return findings, ignored