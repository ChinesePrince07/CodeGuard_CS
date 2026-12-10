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
    "good_example",
)

_RULE_ID_RE = re.compile(r"^CG-\d{3}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_OWASP_CATEGORY_RE = re.compile(r"^A(0[1-9]|10):2021 - .+")


def has_nested_quantifier(pattern: str) -> bool:
    r"""Heurística anti-ReDoS: grupo repetido cujo conteúdo TERMINA em quantificador (``+``/``*``).

    Pega ``(a+)+``, ``(\w+\s*)*`` e ``(?:\s*\w+)*``: cada volta do grupo pode ser fatiada de várias
    formas, o que gera backtracking exponencial. Ignora grupos com alternância (``|``) e grupos cuja
    volta termina em delimitador literal, como ``(?:[\w$]*\.)*`` (linear): ambos existem no catálogo.
    É só a primeira barreira; o smoke test de tests/test_rules.py cobre o restante.
    """
    simplified = re.sub(r"\\.", "E", pattern)  # escapes (\d, \., \() viram um átomo neutro
    simplified = re.sub(r"\[\^?\]?[^\]]*\]", "C", simplified)  # classes de caracteres viram um átomo
    return bool(re.search(r"\([^()|]*[+*]\??\)\s*(?:[+*]|\{\d+,\d*\})", simplified))


_ALLOWED_LANGUAGES = {"python", "javascript", "config"}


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

    parsed = _fallback_parse_yaml(content)
    if not parsed:
        # O parser de fallback ignora linhas que não casam com "chave: valor"; um arquivo sem nenhuma
        # chave reconhecível não é uma regra válida e não deve passar em silêncio.
        raise ValueError(f"YAML inválido{loc}: o arquivo deve conter um mapeamento chave-valor na raiz.")
    return parsed


def validate_rule_dict(data: dict[str, Any], source_file: Optional[str] = None) -> Rule:
    """Valida todos os metadados obrigatórios de uma regra (RF-13, RF-14) e retorna uma instância Rule."""
    loc = f" ({source_file})" if source_file else ""
    raw_id = str(data.get("id", "<sem-id>")).strip() or "<sem-id>"

    for req in REQUIRED_FIELDS:
        val = data.get(req)
        if val is None or val == [] or (isinstance(val, str) and not val.strip()):
            raise ValueError(f"Campo obrigatório '{req}' ausente ou vazio na regra '{raw_id}'{loc}.")

    rule_id = str(data["id"]).strip()
    if not _RULE_ID_RE.match(rule_id):
        raise ValueError(
            f"ID inválido '{rule_id}' na regra '{rule_id}'{loc}. Use o formato 'CG-NNN' (ex.: CG-001)."
        )

    cwe = str(data["cwe"]).strip()
    if not _CWE_RE.match(cwe):
        raise ValueError(
            f"CWE inválido '{cwe}' na regra '{rule_id}'{loc}. Use o formato 'CWE-NNN' (ex.: CWE-79)."
        )

    category = str(data["category"]).strip()
    if not _OWASP_CATEGORY_RE.match(category):
        raise ValueError(
            f"Categoria '{category}' inválida na regra '{rule_id}'{loc}. "
            "Use o padrão OWASP Top 10 2021 ('A01:2021 - ...' até 'A10:2021 - ...')."
        )

    languages = data["languages"]
    if isinstance(languages, str):
        languages = [languages]
    if not isinstance(languages, list) or not languages or not all(isinstance(x, str) and x.strip() for x in languages):
        raise ValueError(f"Campo 'languages' deve ser uma lista não vazia de linguagens na regra '{rule_id}'{loc}.")

    norm_languages = [lang.strip().lower() for lang in languages]
    invalid_langs = sorted(set(norm_languages) - _ALLOWED_LANGUAGES)
    if invalid_langs:
        raise ValueError(
            f"Linguagens não suportadas {invalid_langs} na regra '{rule_id}'{loc}. "
            f"Permitidas: {sorted(_ALLOWED_LANGUAGES)}."
        )

    engine = str(data["engine"]).strip().lower()
    if engine not in ("regex", "ast", "hybrid"):
        raise ValueError(f"Motor '{engine}' inválido na regra '{rule_id}'{loc}. Use regex, ast ou hybrid.")

    severity = Severity.from_str(str(data["severity"]))

    pattern = str(data["pattern"]) if data.get("pattern") else None
    raw_patterns = data.get("patterns") or []
    if isinstance(raw_patterns, str):
        # Bloco literal '|' produz uma string com um padrao por linha: divide em itens.
        raw_patterns = [p for p in raw_patterns.splitlines() if p.strip()]
    patterns = [str(p) for p in raw_patterns if p]

    ast_check = str(data["ast_check"]).strip() if data.get("ast_check") else None

    if engine == "regex" and not pattern and not patterns:
        raise ValueError(f"Regra regex '{rule_id}'{loc} exige 'pattern' ou 'patterns'.")
    if ast_check:
        from codeguard.core.ast_engine import AST_CHECK_REGISTRY  # import tardio: evita ciclo no carregamento

        if ast_check not in AST_CHECK_REGISTRY:
            raise ValueError(
                f"ast_check '{ast_check}' desconhecido na regra '{rule_id}'{loc}. "
                f"Disponíveis: {', '.join(sorted(AST_CHECK_REGISTRY))}."
            )

    if engine == "ast" and not ast_check:
        raise ValueError(f"Regra AST '{rule_id}'{loc} exige o campo 'ast_check'.")
    if engine == "hybrid" and (not ast_check or (not pattern and not patterns)):
        raise ValueError(f"Regra híbrida '{rule_id}'{loc} exige 'ast_check' e ao menos um padrão regex.")

    # Compila previamente as expressões regulares para detectar erro de sintaxe no carregamento
    for regex_str in ([pattern] if pattern else []) + patterns:
        try:
            re.compile(regex_str)
        except re.error as exc:
            raise ValueError(f"Expressão regular inválida na regra '{rule_id}'{loc}: {exc}") from exc
        if has_nested_quantifier(regex_str):
            raise ValueError(
                f"Expressão regular potencialmente catastrófica (quantificador aninhado) "
                f"na regra '{rule_id}'{loc}: {regex_str!r}. Reescreva sem repetir um grupo que já contém + ou *."
            )

    raw_refs = data.get("references")
    if isinstance(raw_refs, str):
        raw_refs = [raw_refs]
    references = [str(r).strip() for r in raw_refs if isinstance(r, str) and r.strip()] if isinstance(raw_refs, list) else []
    if not any(ref.startswith(("http://", "https://")) for ref in references):
        raise ValueError(
            f"Campo 'references' na regra '{rule_id}'{loc} deve conter ao menos uma URL http(s)."
        )

    # 'enabled' deve ser um booleano de verdade: bool("false") seria True e ativaria a regra sem querer.
    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(
            f"Campo 'enabled' deve ser true ou false (sem aspas) na regra '{rule_id}'{loc}; recebido: {enabled!r}."
        )

    return Rule(
        id=rule_id,
        name=str(data["name"]).strip(),
        languages=norm_languages,
        severity=severity,
        category=category,
        cwe=cwe,
        engine=engine,
        description=str(data["description"]).strip(),
        recommendation=str(data["recommendation"]).strip(),
        bad_example=str(data.get("bad_example", "")).strip(),
        good_example=str(data["good_example"]).strip(),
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

    IDs duplicados são rejeitados mesmo quando uma das regras está com ``enabled: false``.
    """
    base_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
    if not base_dir.exists():
        raise FileNotFoundError(f"Diretório de regras não encontrado: {base_dir}")

    yaml_files = sorted(
        list(base_dir.rglob("*.yaml")) + list(base_dir.rglob("*.yml")),
        key=lambda p: p.name.lower(),
    )

    rules_by_id: dict[str, Rule] = {}
    id_sources: dict[str, str] = {}
    for file_path in yaml_files:
        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"Não foi possível ler o arquivo de regra {file_path}: {exc}") from exc
        raw_data = parse_yaml_text(content, source_file=str(file_path))
        rule = validate_rule_dict(raw_data, source_file=str(file_path))
        if rule.id in id_sources:
            raise ValueError(
                f"ID de regra duplicado '{rule.id}' em {file_path} (já definido em {id_sources[rule.id]})."
            )
        id_sources[rule.id] = str(file_path)
        if rule.enabled or include_disabled:
            rules_by_id[rule.id] = rule

    return sorted(rules_by_id.values(), key=lambda r: r.id)