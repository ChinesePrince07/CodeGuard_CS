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

_QUOTE = "[\"'`]"
_OPTIONAL_QUOTE = "[\"']?"

_SECRET_NAME = (
    "(?:api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|pwd|senha|"
    "private[_-]?key|credential)"
)

# NOME = "valor", NOME: "valor" ou "nome": "valor" (Python, JS, JSON e YAML com aspas)
_ASSIGNMENT_RE = re.compile(
    "(?P<head>" + _SECRET_NAME + "[\\w.\\-]{0,64}" + _OPTIONAL_QUOTE + "\\s*[:=]\\s*)"
    "(?P<quote>" + _QUOTE + ")(?P<value>[^\"'`\\n]+)(?P=quote)",
    re.IGNORECASE,
)

# esquema://usuario:senha@host
_URL_CREDENTIAL_RE = re.compile(
    "(?P<head>\\b[a-z][a-z0-9+.\\-]{0,30}://[^\\s:/@\"']+:)(?P<value>[^\\s@/\"']+)(?P<tail>@)",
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

# Marcadores de posição não são segredos: {senha}, ${senha}, %s, ?, :senha, <senha>
_PLACEHOLDER_RE = re.compile(r"^(?:\$?\{[^}]*\}|%[sd]|\?|:\w+|<[^>]*>)$")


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


def _mask_url_credential(match: re.Match[str]) -> str:
    return f"{match.group('head')}{MASK}{match.group('tail')}"


def mask_secrets(text: str) -> str:
    """Mascara valores de segredo em uma linha ou trecho de código."""
    if not text:
        return text
    masked = _ASSIGNMENT_RE.sub(_mask_assignment, text)
    masked = _URL_CREDENTIAL_RE.sub(_mask_url_credential, masked)
    for pattern in _TOKEN_PATTERNS:
        masked = pattern.sub(lambda m: _mask_value(m.group(0)), masked)
    return masked


def _mask_optional(text: Optional[str]) -> Optional[str]:
    return None if text is None else mask_secrets(text)


def redact_result(result: ScanResult) -> ScanResult:
    """Devolve uma cópia do resultado com segredos mascarados, pronta para exportar.

    Cobre o trecho do achado, as linhas de contexto, os achados suprimidos por
    `codeguard:ignore`, as mensagens de erro e os textos gerados pela IA.
    Os exemplos inseguros/seguros das regras não são alterados: são texto fixo do
    catálogo, com valores fictícios.
    """
    findings = [
        replace(
            f,
            snippet=mask_secrets(f.snippet),
            context_before=[mask_secrets(line) for line in f.context_before],
            context_after=[mask_secrets(line) for line in f.context_after],
            ai_explanation=_mask_optional(f.ai_explanation),
            ai_fix_suggestion=_mask_optional(f.ai_fix_suggestion),
        )
        for f in result.findings
    ]
    ignored = [replace(ig, snippet=mask_secrets(ig.snippet)) for ig in result.ignored_findings]
    errors = [replace(err, message=mask_secrets(err.message)) for err in result.errors]
    return replace(result, findings=findings, ignored_findings=ignored, errors=errors)
