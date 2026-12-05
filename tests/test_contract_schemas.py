"""Valida o contrato publico dos models contra os JSON Schemas de ``agents/schemas``.

Se um campo de ``codeguard/core/models.py`` mudar sem que o schema correspondente
seja atualizado, estes testes falham de proposito.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from referencing import Registry, Resource

from codeguard.core.models import (
    Finding,
    IgnoredFinding,
    ScanConfig,
    ScanError,
    ScanResult,
    Severity,
)
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import CodeGuardScanner

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "agents" / "schemas"
FINDING_URI = "https://codeguard.local/schemas/finding.schema.json"


def _load_schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def _validator(schema_name: str):
    schema = _load_schema(schema_name)
    registry = Registry().with_resource(
        FINDING_URI, Resource.from_contents(_load_schema("finding.schema.json"))
    )
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    return validator_cls(schema, registry=registry)


def _example_finding() -> Finding:
    return Finding(
        rule_id="CG-004",
        rule_name="SQL Injection",
        severity=Severity.CRITICAL,
        category="A03:2021 - Injection",
        cwe="CWE-89",
        file_path="app.py",
        line=10,
        column=5,
        snippet='query = "SELECT * FROM users WHERE id=" + user_id',
        context_before=["def get_user(user_id):"],
        context_after=["    return db.execute(query)"],
        description="Concatenacao de entrada do usuario em SQL.",
        recommendation="Use consultas parametrizadas.",
        bad_example='query = "SELECT * FROM users WHERE id=" + user_id',
        good_example='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        references=["https://owasp.org/Top10/A03_2021-Injection/"],
        engine="regex",
        language="python",
    )


def test_every_rule_matches_rule_schema() -> None:
    validator = _validator("rule.schema.json")
    rules = load_rules()
    assert rules, "Nenhuma regra carregada"
    for rule in rules:
        validator.validate(rule.to_dict())


def test_finding_matches_finding_schema() -> None:
    validator = _validator("finding.schema.json")
    validator.validate(_example_finding().to_dict())


def test_scan_result_matches_scan_result_schema() -> None:
    validator = _validator("scan-result.schema.json")
    result = ScanResult(
        findings=[_example_finding()],
        ignored_findings=[
            IgnoredFinding(
                rule_id="CG-004",
                rule_name="SQL Injection",
                severity=Severity.CRITICAL,
                file_path="app.py",
                line=10,
                snippet="query = ...",
                reason="codeguard:ignore",
            )
        ],
        errors=[
            ScanError(
                file_path="broken.py",
                error_type="SyntaxError",
                message="invalid syntax",
            )
        ],
        scanned_files=["app.py"],
        skipped_files=[{"file": "image.png", "reason": "Arquivo binario ignorado"}],
        duration_ms=12.345,
    ).finalize()
    validator.validate(result.to_dict())


def test_real_scanner_output_matches_scan_result_schema() -> None:
    validator = _validator("scan-result.schema.json")
    scanner = CodeGuardScanner(config=ScanConfig(enabled_rule_ids={"CG-003"}))
    result = scanner.scan_snippet(
        "import hashlib\n\nhashlib.md5(b'segredo').hexdigest()\n",
        language="python",
        virtual_filename="sample.py",
    )
    assert result.findings, "A amostra deveria disparar CG-003"
    validator.validate(result.to_dict())
