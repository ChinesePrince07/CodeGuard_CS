"""Testes de regressão e contrato de regras do P2 (Etapas 1 e 2)."""

from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path

from codeguard.core.models import ScanConfig
from codeguard.core.rule_loader import DEFAULT_RULES_DIR, load_rules
from codeguard.core.scanner import CodeGuardScanner

REPO_ROOT = Path(__file__).resolve().parent.parent
README_PATH = REPO_ROOT / "README.md"


class TestRuleLoaderAndDemoContract(unittest.TestCase):
    """Garante que erros de YAML identificam o arquivo e que o exemplo da demo (CG-023) funciona."""

    def test_invalid_yaml_raises_value_error_with_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_yaml = Path(tmp_dir) / "regra_quebrada_demo.yaml"
            bad_yaml.write_text(
                "id: CG-999\n"
                "name: Teste YAML quebrado\n"
                "languages: [python]\n"
                "severity: low\n"
                "category: A02:2021 - Cryptographic Failures\n"
                "cwe: CWE-319\n"
                "engine: regex\n"
                "pattern: 'telnetlib'\n"
                "description: Descricao valida.\n"
                "recommendation: Texto com : dois pontos sem aspas\n",
                encoding="utf-8",
            )

            with self.assertRaises(ValueError) as ctx:
                load_rules(rules_dir=tmp_dir)

            self.assertIn("regra_quebrada_demo.yaml", str(ctx.exception))

    def test_readme_cg023_example_loads_and_detects(self) -> None:
        readme_text = README_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"```yaml\s*\n(id:\s*CG-023\b.*?)```",
            readme_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            match,
            "Bloco YAML da regra CG-023 não encontrado no README.md.",
        )
        assert match is not None
        cg023_yaml = match.group(1)

        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_copy = Path(tmp_dir) / "rules"
            shutil.copytree(DEFAULT_RULES_DIR, rules_copy)

            new_rule_path = rules_copy / "python" / "cg_023_telnet.yaml"
            new_rule_path.write_text(cg023_yaml, encoding="utf-8")

            loaded_rules = load_rules(rules_dir=rules_copy)
            rule_ids = {r.id for r in loaded_rules}
            self.assertIn("CG-023", rule_ids)

            scanner = CodeGuardScanner(
                rules=loaded_rules,
                config=ScanConfig(enabled_rule_ids={"CG-023"}),
            )
            result = scanner.scan_snippet("import telnetlib\n", language="python")
            self.assertTrue(
                any(f.rule_id == "CG-023" for f in result.findings),
                "A regra CG-023 extraída do README.md não disparou para 'import telnetlib'.",
            )


if __name__ == "__main__":
    unittest.main()