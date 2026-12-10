"""Mascaramento de segredos antes de qualquer exportação de relatório.

O código analisado é dado não confiável e pode conter segredos reais
(agents/security-invariants.md: "Nao incluir segredos reais em relatorios").
Toda exportação passa por `redact_result`, que devolve uma CÓPIA do resultado com
os valores mascarados. Arquivo, linha e regra não mudam, então o achado continua
localizável. O resultado original (usado pela interface) não é alterado.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Optional

from codeguard.core.models import ScanResult

MASK = "****"
VISIBLE_CHARS = 4  # caracteres iniciais mantidos (ex.: "sk-9****")
MIN_LENGTH_TO_SHOW = 12  # valores mais curtos são mascarados por inteiro

_SECRET_NAME = (
    r"(?:api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|passphrase|pwd|senha|"
    r"private[_-]?key|credential|authorization)"
)

# Texto entre aspas ou crases, aceitando aspas de outro tipo e escapes dentro do valor.
_QUOTED_VALUE = r"(?P<quote>[\"'`])(?P<value>(?:\\.|(?!(?P=quote))[^\\\n])+)(?P=quote)"

# As repetições têm limite para que linhas longas (ex.: código minificado) não travem a exportação.

# NOME = "valor", NOME: "valor", NOME == "valor", NOME || "valor" e config["NOME"] = "valor"
_ASSIGNMENT_RE = re.compile(
    rf"(?P<head>{_SECRET_NAME}[\w.\-]{{0,64}}[\"']?\]?\s*(?:[=!]==?|[:=]|\|\||\?\?|\bor\b)\s*)"
    + _QUOTED_VALUE,
    re.IGNORECASE,
)

# get("NOME", "valor") e set("NOME", "valor")
_CALL_ARGUMENT_RE = re.compile(
    rf"(?P<head>\(\s*[\"'][\w.\-]{{0,64}}?{_SECRET_NAME}[\w.\-]{{0,64}}[\"']\s*,\s*)"
    + _QUOTED_VALUE,
    re.IGNORECASE,
)

# Qualquer texto entre aspas, usado só nas linhas apontadas pelas regras de segredo.
_LITERAL_RE = re.compile(r"(?P<head>(?<!\\))" + _QUOTED_VALUE)
_SECRET_RULE_IDS = frozenset({"CG-001", "CG-002"})

# Linha que termina em api_key=(, TOKEN = \ ou "senha": e deixa o valor para a linha de baixo.
_VALUE_ON_NEXT_LINE_RE = re.compile(r"(?:[(=\\]|^[\"']?[\w.\-]+[\"']?\s*:)$")

# Linha inteira em base64, como o corpo de uma chave privada.
_BASE64_LINE_RE = re.compile(
    r"^(?P<head>(?:\d+: )?\s*)(?P<value>[A-Za-z0-9+/]{40,}={0,2})(?P<tail>\s*)$"
)

# esquema://usuario:senha@host
_URL_CREDENTIAL_RE = re.compile(
    r"(?P<head>\b[a-z][a-z0-9+.\-]{0,30}://[^\s:/@\"']*:)(?P<value>[^\s@/\"']+)(?P<tail>@)",
    re.IGNORECASE,
)

# Formatos conhecidos de credencial, mesmo fora de uma atribuição.
_TOKEN_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"),  # chaves no estilo OpenAI
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),  # tokens do GitHub
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # access key id da AWS
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),  # tokens do Slack
    re.compile(r"(?<![\w\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
)

# Marcadores de posição não são segredos: {senha}, ${senha}, %s, ?, :senha, <senha>, Bearer {token}
_PLACEHOLDER_RE = re.compile(
    r"^(?:(?:Bearer|Basic)\s+)?(?:\$?\{[^}]*\}|%[sd]|\?|:\w+|<[^>]*>)$", re.IGNORECASE
)


def _mask_value(value: str) -> str:
    if value.endswith(MASK):
        return value  # já mascarado
    visible = VISIBLE_CHARS if len(value) >= MIN_LENGTH_TO_SHOW else 0
    return value[:visible] + MASK


def _mask_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    if _PLACEHOLDER_RE.match(value.strip()):
        return match.group(0)
    quote = match.group("quote")
    return f"{match.group('head')}{quote}{_mask_value(value)}{quote}"


def _mask_literal(match: re.Match[str]) -> str:
    value = match.group("value")
    before = match.string[max(0, match.start() - 20) : match.start()].rstrip()
    after = match.string[match.end() : match.end() + 20].lstrip()
    is_key = after.startswith("]") or (
        after.startswith(":") and (before.endswith(("{", ",", ":")) or not before)
    )
    # Textos com espaço (mensagens, SQL) não têm cara de segredo e ajudam a entender o achado.
    is_message = re.search(r"\s", value) and "PRIVATE KEY" not in value
    return match.group(0) if is_key or is_message else _mask_assignment(match)


def _mask_between(match: re.Match[str]) -> str:
    return f"{match.group('head')}{MASK}{match.group('tail')}"


def mask_secrets(text: str) -> str:
    """Mascara valores de segredo em uma linha ou trecho de código."""
    if not text:
        return text
    masked = _ASSIGNMENT_RE.sub(_mask_assignment, text)
    masked = _CALL_ARGUMENT_RE.sub(_mask_assignment, masked)
    masked = _URL_CREDENTIAL_RE.sub(_mask_between, masked)
    masked = _BASE64_LINE_RE.sub(_mask_between, masked)
    for pattern in _TOKEN_PATTERNS:
        masked = pattern.sub(lambda m: _mask_value(m.group(0)), masked)
    return masked


def _mask_secret_line(text: str) -> str:
    """Mascara uma linha que as regras de segredo apontaram, qualquer que seja o nome usado nela."""
    masked = mask_secrets(text)
    return _LITERAL_RE.sub(_mask_literal, masked) if masked == text else masked


def _mask_optional(text: Optional[str]) -> Optional[str]:
    return None if text is None else mask_secrets(text)


def redact_result(result: ScanResult) -> ScanResult:
    """Devolve uma cópia do resultado com segredos mascarados, pronta para exportar.

    Cobre o trecho do achado, as linhas de contexto, os achados suprimidos por
    `codeguard:ignore`, as mensagens de erro e os textos gerados pela IA.
    Os exemplos inseguros/seguros das regras não são alterados: são texto fixo do
    catálogo, com valores fictícios.
    """
    secret_lines: set[tuple[str, int]] = set()
    for item in (*result.findings, *result.ignored_findings):
        if item.rule_id in _SECRET_RULE_IDS:
            extra = 2 if _VALUE_ON_NEXT_LINE_RE.search(item.snippet) else 0
            secret_lines.update((item.file_path, item.line + n) for n in range(extra + 1))

    def mask_line(file_path: str, line: int, text: str) -> str:
        return _mask_secret_line(text) if (file_path, line) in secret_lines else mask_secrets(text)

    def mask_context(file_path: str, context: list[str]) -> list[str]:
        # Cada linha de contexto vem no formato "<número>: <código>".
        return [mask_line(file_path, int(text.split(":", 1)[0]), text) for text in context]

    findings = [
        replace(
            f,
            snippet=mask_line(f.file_path, f.line, f.snippet),
            context_before=mask_context(f.file_path, f.context_before),
            context_after=mask_context(f.file_path, f.context_after),
            ai_explanation=_mask_optional(f.ai_explanation),
            ai_fix_suggestion=_mask_optional(f.ai_fix_suggestion),
        )
        for f in result.findings
    ]
    ignored = [
        replace(ig, snippet=mask_line(ig.file_path, ig.line, ig.snippet))
        for ig in result.ignored_findings
    ]
    errors = [replace(err, message=mask_secrets(err.message)) for err in result.errors]
    return replace(result, findings=findings, ignored_findings=ignored, errors=errors)
