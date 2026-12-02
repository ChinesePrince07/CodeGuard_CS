"""Motor de análise por expressões regulares e supressão codeguard:ignore (RF-07, RF-10, RF-32, RF-33)."""

from __future__ import annotations

import re
from typing import Optional

from codeguard.core.models import Finding, IgnoredFinding, Rule

IGNORE_MARKER_RE = re.compile(
    r"codeguard\s*:\s*ignore(?:\s*[=:]?\s*([A-Za-z0-9_,\s-]+))?",
    re.IGNORECASE,
)


def check_suppression(line_text: str, rule_id: str) -> Optional[str]:
    """
    Verifica se a linha possui diretiva de supressão codeguard:ignore aplicável à regra.

    Formatos aceitos:
      - # codeguard:ignore                -> ignora todas as regras na linha
      - # codeguard:ignore CG-001         -> ignora apenas CG-001
      - // codeguard:ignore=CG-001,CG-002 -> ignora CG-001 e CG-002
    Retorna a razão registrada caso suprimido, ou None caso contrário.
    """
    match = IGNORE_MARKER_RE.search(line_text)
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
    rule_tokens = [t for t in tokens if re.match(r"^[A-Z]+-\d+$", t)]
    if not rule_tokens:
        return "codeguard:ignore (todas as regras na linha)"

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


def _is_pure_comment_line(stripped: str, language: str, in_js_block_comment: bool) -> bool:
    """Ignora linhas puramente de comentário em código-fonte para reduzir falsos positivos."""
    if language == "python":
        return stripped.startswith("#")
    if language == "javascript":
        if in_js_block_comment:
            return True
        if stripped.startswith("//") or (stripped.startswith("/*") and stripped.endswith("*/")):
            return True
    return False


def apply_regex_rules(
    content: str,
    file_path: str,
    language: str,
    rules: list[Rule],
) -> tuple[list[Finding], list[IgnoredFinding]]:
    """Aplica todas as regras baseadas em regex (ou parte regex de híbridas) sobre o conteúdo."""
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
        elif rule.engine == "hybrid" and language == "python":
            # Regras híbridas em Python também podem ter padrões complementares se não forem exclusivos de JS
            pass

    if not applicable_rules:
        return findings, ignored

    in_js_block_comment = False

    for line_idx, raw_line in enumerate(lines):
        line_num = line_idx + 1
        stripped = raw_line.strip()
        if not stripped:
            continue

        if language == "javascript":
            if not in_js_block_comment and "/*" in stripped and "*/" not in stripped:
                if stripped.startswith("/*"):
                    in_js_block_comment = True
                    continue
            elif in_js_block_comment:
                if "*/" in stripped:
                    in_js_block_comment = False
                continue

        if _is_pure_comment_line(stripped, language, in_js_block_comment):
            continue

        # Remove comentários inline apenas durante o casamento do padrão para não casar exemplos comentados,
        # preservando raw_line para checar codeguard:ignore e exibir o trecho fiel!
        code_for_match = raw_line
        if language == "python" and "#" in raw_line:
            # Preserva strings que possam ter '#', removendo apenas comentário final evidente com codeguard:ignore
            code_for_match = re.sub(r"#\s*codeguard\s*:.*$", "", raw_line, flags=re.IGNORECASE)
        elif language == "javascript" and "//" in raw_line:
            code_for_match = re.sub(r"//\s*codeguard\s*:.*$", "", raw_line, flags=re.IGNORECASE)

        for rule, patterns in applicable_rules:
            matched_obj: Optional[re.Match[str]] = None
            for regex in patterns:
                m = regex.search(code_for_match)
                if m:
                    matched_obj = m
                    break

            if matched_obj is None:
                continue

            suppression_reason = check_suppression(raw_line, rule.id)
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
                    column=matched_obj.start() + 1,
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
