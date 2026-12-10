"""Relatórios exportados não podem conter segredos completos (agents/security-invariants.md)."""

from __future__ import annotations

import json
import time
import unittest

from codeguard.core.models import ScanConfig, ScanResult
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import CodeGuardScanner
from codeguard.report.exporter import (
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from codeguard.report.redaction import mask_secrets

SECRET = "sk-9f8e7d6c5b4a3210XYZ"  # chave fictícia
SECRET_TAIL = SECRET[4:]  # parte que nunca pode aparecer no relatório
OTHER_SECRET = "SuperSenhaSecreta123"  # senha fictícia


def _scan(code: str) -> ScanResult:
    rules = load_rules()
    config = ScanConfig(enabled_rule_ids={rule.id for rule in rules})
    scanner = CodeGuardScanner(rules=rules, config=config)
    return scanner.scan_snippet(code, language="python", virtual_filename="trecho.py")


class TestMaskSecrets(unittest.TestCase):
    def test_masks_quoted_value_keeping_prefix(self) -> None:
        self.assertEqual(mask_secrets(f'API_KEY = "{SECRET}"'), 'API_KEY = "sk-9****"')

    def test_masks_short_value_completely(self) -> None:
        self.assertEqual(mask_secrets('password = "hunter2"'), 'password = "****"')

    def test_masks_known_token_format_outside_assignment(self) -> None:
        masked = mask_secrets(f"Authorization: Bearer {SECRET}")
        self.assertNotIn(SECRET_TAIL, masked)
        self.assertIn("sk-9****", masked)

    def test_masks_password_inside_url(self) -> None:
        masked = mask_secrets(f"postgres://admin:{OTHER_SECRET}@db:5432/app")
        self.assertNotIn(OTHER_SECRET, masked)
        self.assertIn("admin", masked)

    def test_keeps_lines_without_secret_values(self) -> None:
        lines = (
            "x = 1",
            'host = request.args.get("host")',
            "API_KEY = os.environ.get('API_KEY', '')",
            "cursor.execute(f\"SELECT id FROM users WHERE password = '{senha}'\")",
        )
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(mask_secrets(line), line)

    def test_is_idempotent(self) -> None:
        once = mask_secrets(f'API_KEY = "{SECRET}"')
        self.assertEqual(mask_secrets(once), once)

    def test_long_lines_do_not_hang(self) -> None:
        for piece in ("a_", "a.", "-eyJabcdefgh", "token=", "password "):
            with self.subTest(trecho=piece):
                start = time.perf_counter()
                mask_secrets(piece * (50_000 // len(piece)))
                self.assertLess(time.perf_counter() - start, 1)


class TestExportedReportsDoNotLeakSecrets(unittest.TestCase):
    def setUp(self) -> None:
        self.result = _scan(f'API_KEY = "{SECRET}"\n')
        self.assertTrue(self.result.findings, "o scanner deveria detectar a chave de teste")

    def test_no_export_contains_the_full_secret(self) -> None:
        exports = {
            "html": export_html(self.result),
            "json": export_json(self.result),
            "markdown": export_markdown(self.result),
            "sarif": export_sarif(self.result),
        }
        for name, content in exports.items():
            with self.subTest(formato=name):
                self.assertNotIn(SECRET, content)
                self.assertNotIn(SECRET_TAIL, content)

    def test_finding_is_still_locatable_by_file_and_line(self) -> None:
        data = json.loads(export_json(self.result))
        located = [
            f for f in data["findings"] if f["file_path"].endswith("trecho.py") and f["line"] == 1
        ]
        self.assertTrue(located, "o achado deveria continuar com arquivo e linha")
        self.assertTrue(any("sk-9****" in f["snippet"] for f in located))
        self.assertIn("trecho.py", export_html(self.result))
        self.assertIn("trecho.py:1", export_markdown(self.result))

    def test_does_not_modify_the_original_result(self) -> None:
        export_json(self.result)
        self.assertTrue(any(SECRET in f.snippet for f in self.result.findings))


class TestContextAndIgnoredFindingsAreMasked(unittest.TestCase):
    def test_context_lines_and_ignored_findings_do_not_leak(self) -> None:
        code = (
            f'DB_PASSWORD = "{OTHER_SECRET}"\n'
            f'API_KEY = "{SECRET}"\n'
            f'API_KEY = "{SECRET}"  # codeguard:ignore\n'
        )
        result = _scan(code)
        self.assertTrue(
            result.ignored_findings, "a diretiva codeguard:ignore deveria suprimir um achado"
        )
        exports = {
            "html": export_html(result),
            "json": export_json(result),
            "markdown": export_markdown(result),
        }
        for name, content in exports.items():
            with self.subTest(formato=name):
                self.assertNotIn(SECRET_TAIL, content)
                self.assertNotIn(OTHER_SECRET, content)


if __name__ == "__main__":
    unittest.main()
