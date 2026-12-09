"""Testes de configuração, interface (helpers puros, sem Streamlit) e IA opcional (itens 18 e 19)."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from codeguard.core.ai_assistant import resolve_model_name
from codeguard.core.models import ScanConfig
from codeguard.core.scanner import format_excluded_dirs, parse_excluded_dirs


class TestExcludedDirsHelper(unittest.TestCase):
    def test_parse_ignores_blanks_and_whitespace(self) -> None:
        self.assertEqual(parse_excluded_dirs(" node_modules, ,.git ,, dist "), {"node_modules", ".git", "dist"})
        self.assertEqual(parse_excluded_dirs(""), set())

    def test_removing_env_from_text_reincludes_it(self) -> None:
        default = ScanConfig().excluded_dirs
        self.assertIn("env", default)

        text = format_excluded_dirs(default)
        edited = ", ".join(p.strip() for p in text.split(",") if p.strip() != "env")
        config = ScanConfig()
        config.excluded_dirs = parse_excluded_dirs(edited)

        self.assertNotIn("env", config.excluded_dirs)
        self.assertEqual(config.excluded_dirs, default - {"env"})

    def test_initial_field_value_covers_all_defaults(self) -> None:
        default = ScanConfig().excluded_dirs
        initial = format_excluded_dirs(default)
        self.assertEqual(parse_excluded_dirs(initial), default)
        for folder in ("env", ".pytest_cache", ".mypy_cache", "coverage"):
            self.assertIn(folder, initial)

    def test_reincluded_folder_is_actually_scanned(self) -> None:
        import tempfile

        from codeguard.core.scanner import CodeGuardScanner

        with tempfile.TemporaryDirectory() as tmp:
            env_dir = Path(tmp) / "env"
            env_dir.mkdir()
            (env_dir / "app.py").write_text("eval(x)\n", encoding="utf-8")

            excluded = CodeGuardScanner().scan_path(tmp)
            self.assertEqual(excluded.findings, [])

            config = ScanConfig()
            config.excluded_dirs = parse_excluded_dirs("node_modules, .git")
            included = CodeGuardScanner(config=config).scan_path(tmp)
            self.assertTrue(any(f.rule_id == "CG-005" for f in included.findings))


class TestModelResolution(unittest.TestCase):
    def test_explicit_model_wins_over_environment(self) -> None:
        with mock.patch.dict(os.environ, {"OPENAI_MODEL": "env-model"}):
            self.assertEqual(resolve_model_name("param-model"), "param-model")

    def test_environment_used_when_no_parameter(self) -> None:
        with mock.patch.dict(os.environ, {"OPENAI_MODEL": "env-model"}):
            self.assertEqual(resolve_model_name(None), "env-model")

    def test_default_when_neither_is_set(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resolve_model_name(None), "gpt-4o-mini")

    def test_compose_does_not_override_volume_variables(self) -> None:
        compose = (Path(__file__).resolve().parent.parent / "docker-compose.yml").read_text(encoding="utf-8-sig")
        env_block = compose.split("environment:", 1)[1].split("command:", 1)[0] if "environment:" in compose else ""
        self.assertNotIn("SCAN_DIR", env_block)
        self.assertNotIn("REPORTS_DIR", env_block)
        self.assertIn("${SCAN_DIR:-./tests/samples}", compose)
        self.assertIn("${REPORTS_DIR:-./reports_out}", compose)


class TestRuleLoaderValidation(unittest.TestCase):
    def test_unknown_ast_check_is_rejected_at_load(self) -> None:
        from codeguard.core.rule_loader import validate_rule_dict

        data = {
            "id": "CG-999",
            "name": "x",
            "languages": ["python"],
            "severity": "low",
            "category": "A03:2021 - Injection",
            "cwe": "CWE-1",
            "engine": "ast",
            "ast_check": "nao_existe",
            "description": "d",
            "recommendation": "r",
            "good_example": "ok()",
            "references": ["https://cwe.mitre.org/data/definitions/1.html"],
        }
        with self.assertRaises(ValueError):
            validate_rule_dict(data)
        data["ast_check"] = "sql_injection"
        self.assertEqual(validate_rule_dict(data).ast_check, "sql_injection")

if __name__ == "__main__":
    unittest.main()
