"""Carregador e validador de regras YAML (RF-13, RF-14, RF-16)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from codeguard.core.models import Rule, Severity

try:
    import yaml  # type: ignore[import-untyped]

    HAS_PYYAML = True
except ImportError:
    yaml = None
    HAS_PYYAML = False

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

REQUIRED_FIELDS = (
    "id",
    "name",
    "languages",
    "severity",
    "category",
    "cwe",
    "engine",
    "description",
    "recommendation",
)


def _unquote_yaml_scalar(raw: str) -> Any:
    """Desempacota escalares YAML básicos (strings com aspas simples/duplas, bools e listas inline)."""
    val = raw.strip()
    if not val:
        return ""

    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items = []
        for part in inner.split(","):
            items.append(str(_unquote_yaml_scalar(part)))
        return items

    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        # No YAML, aspas simples duplicadas ('') escapam uma aspa simples literal.
        return val[1:-1].replace("''", "'")

    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        inner = (
            inner.replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\\\", "\\")
        )
        return inner

    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    return val


def _fallback_parse_yaml(content: str) -> dict[str, Any]:
    """
    Parser YAML leve de fallback (sem dependências externas) compatível com o esquema de regras do CodeGuard.
    Suporta escalares, strings quotadas, blocos multiline (| ou >) e listas inline/em bloco.
    """
    result: dict[str, Any] = {}
    lines = content.splitlines()
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            idx += 1
            continue

        match = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$", line)
        if not match:
            idx += 1
            continue

        key = match.group(1)
        rest = match.group(2).strip()

        if rest in ("|", ">", "|-", ">-"):
            block_lines: list[str] = []
            idx += 1
            base_indent: Optional[int] = None
            while idx < total:
                bline = lines[idx]
                if not bline.strip():
                    block_lines.append("")
                    idx += 1
                    continue
                indent = len(bline) - len(bline.lstrip(" "))
                if indent == 0 and re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", bline):
                    break
                if base_indent is None:
                    base_indent = indent
                block_lines.append(bline[base_indent:] if indent >= base_indent else bline.lstrip())
                idx += 1
            joiner = "\n" if rest.startswith("|") else " "
            text_val = joiner.join(block_lines).strip("\n")
            result[key] = text_val
            continue

        if rest == "":
            # Lista em bloco nas próximas linhas indentadas com "- "
            items: list[Any] = []
            idx += 1
            while idx < total:
                bline = lines[idx]
                bstripped = bline.strip()
                if not bstripped or bstripped.startswith("#"):
                    idx += 1
                    continue
                indent = len(bline) - len(bline.lstrip(" "))
                if indent == 0 and not bstripped.startswith("-"):
                    break
                if bstripped.startswith("- "):
                    items.append(_unquote_yaml_scalar(bstripped[2:]))
                    idx += 1
                elif bstripped == "-":
                    items.append("")
                    idx += 1
                else:
                    break
            result[key] = items
            continue

        result[key] = _unquote_yaml_scalar(rest)
        idx += 1

    return result


def parse_yaml_text(content: str, source_file: Optional[str] = None) -> dict[str, Any]:
    """Lê texto YAML usando PyYAML quando instalado ou o parser nativo do CodeGuard."""
    loc = f" em {source_file}" if source_file else ""
    if HAS_PYYAML and yaml is not None:
        try:
            loaded = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            raise ValueError(f"YAML inválido{loc}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"YAML inválido{loc}: o arquivo deve conter um mapeamento chave-valor na raiz.")
        return loaded
    return _fallback_parse_yaml(content)


def validate_rule_dict(data: dict[str, Any], source_file: Optional[str] = None) -> Rule:
    """Valida todos os metadados obrigatórios de uma regra (RF-13, RF-14) e retorna uma instância Rule."""
    loc = f" ({source_file})" if source_file else ""
    for req in REQUIRED_FIELDS:
        if req not in data or data[req] in (None, "", []):
            raise ValueError(f"Campo obrigatório '{req}' ausente ou vazio na regra{loc}.")

    languages = data["languages"]
    if isinstance(languages, str):
        languages = [languages]
    if not isinstance(languages, list) or not all(isinstance(x, str) and x.strip() for x in languages):
        raise ValueError(f"Campo 'languages' deve ser uma lista não vazia de linguagens{loc}.")

    engine = str(data["engine"]).strip().lower()
    if engine not in ("regex", "ast", "hybrid"):
        raise ValueError(f"Motor '{engine}' inválido na regra '{data['id']}'{loc}. Use regex, ast ou hybrid.")

    severity = Severity.from_str(str(data["severity"]))

    pattern = str(data["pattern"]) if data.get("pattern") else None
    raw_patterns = data.get("patterns") or []
    if isinstance(raw_patterns, str):
        # Bloco literal '|' produz uma string com um padrao por linha: divide em itens.
        raw_patterns = [p for p in raw_patterns.splitlines() if p.strip()]
    patterns = [str(p) for p in raw_patterns if p]

    ast_check = str(data["ast_check"]).strip() if data.get("ast_check") else None

    if engine == "regex" and not pattern and not patterns:
        raise ValueError(f"Regra regex '{data['id']}'{loc} exige 'pattern' ou 'patterns'.")
    if ast_check:
        from codeguard.core.ast_engine import AST_CHECK_REGISTRY  # import tardio: evita ciclo no carregamento

        if ast_check not in AST_CHECK_REGISTRY:
            raise ValueError(
                f"ast_check '{ast_check}' desconhecido na regra '{data['id']}'{loc}. "
                f"Disponíveis: {', '.join(sorted(AST_CHECK_REGISTRY))}."
            )

    if engine == "ast" and not ast_check:
        raise ValueError(f"Regra AST '{data['id']}'{loc} exige o campo 'ast_check'.")
    if engine == "hybrid" and (not ast_check or (not pattern and not patterns)):
        raise ValueError(f"Regra híbrida '{data['id']}'{loc} exige 'ast_check' e ao menos um padrão regex.")
    # Compila previamente as expressões regulares para detectar erro de sintaxe no carregamento
    for regex_str in ([pattern] if pattern else []) + patterns:
        try:
            re.compile(regex_str)
        except re.error as exc:
            raise ValueError(f"Expressão regular inválida na regra '{data['id']}'{loc}: {exc}") from exc

    raw_refs = data.get("references") or []
    if isinstance(raw_refs, str):
        raw_refs = [raw_refs]
    references = [str(r).strip() for r in raw_refs if str(r).strip()]
    if not references and data.get("cwe"):
        cwe_num = re.sub(r"[^0-9]", "", str(data["cwe"]))
        if cwe_num:
            references.append(f"https://cwe.mitre.org/data/definitions/{cwe_num}.html")
        references.append("https://owasp.org/Top10/")

    enabled = bool(data.get("enabled", True))

    return Rule(
        id=str(data["id"]).strip(),
        name=str(data["name"]).strip(),
        languages=[lang.strip().lower() for lang in languages],
        severity=severity,
        category=str(data["category"]).strip(),
        cwe=str(data["cwe"]).strip(),
        engine=engine,
        description=str(data["description"]).strip(),
        recommendation=str(data["recommendation"]).strip(),
        bad_example=str(data.get("bad_example", "")).strip(),
        good_example=str(data.get("good_example", "")).strip(),
        pattern=pattern,
        patterns=patterns,
        ast_check=ast_check,
        phase=str(data.get("phase", "MVP")).strip(),
        references=references,
        enabled=enabled,
        source_file=source_file,
    )


def load_rules(rules_dir: Optional[Path | str] = None, include_disabled: bool = False) -> list[Rule]:
    """
    Percorre recursivamente o diretório de regras (RF-16) e carrega todos os arquivos .yaml/.yml.
    Adicionar uma nova regra basta criar um novo arquivo YAML sem tocar no código-fonte.
    """
    base_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
    if not base_dir.exists():
        raise FileNotFoundError(f"Diretório de regras não encontrado: {base_dir}")

    yaml_files = sorted(
        list(base_dir.rglob("*.yaml")) + list(base_dir.rglob("*.yml")),
        key=lambda p: p.name.lower(),
    )

    rules_by_id: dict[str, Rule] = {}
    for file_path in yaml_files:
        content = file_path.read_text(encoding="utf-8")
        raw_data = parse_yaml_text(content, source_file=str(file_path))
        rule = validate_rule_dict(raw_data, source_file=str(file_path))
        if rule.id in rules_by_id:
            raise ValueError(
                f"ID de regra duplicado '{rule.id}' em {file_path} (já definido em {rules_by_id[rule.id].source_file})."
            )
        if rule.enabled or include_disabled:
            rules_by_id[rule.id] = rule

    return sorted(rules_by_id.values(), key=lambda r: r.id)
