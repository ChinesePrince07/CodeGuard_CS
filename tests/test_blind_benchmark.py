"""Integridade do benchmark cego (RNF-07): estrutura, gabaritos e cobertura das regras.

Não verifica a nota da ferramenta de propósito: os erros dela nesses projetos são o que se quer medir.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from codeguard.core.rule_loader import load_rules

BLIND_DIR = Path(__file__).resolve().parent / "blind_benchmark"


class TestBlindBenchmarkIntegrity(unittest.TestCase):
    def test_projects_have_valid_ground_truth_covering_all_rules(self) -> None:
        rule_ids = {rule.id for rule in load_rules()}
        projects = sorted(p for p in BLIND_DIR.iterdir() if p.is_dir())
        self.assertGreaterEqual(len(projects), 10)

        covered: set[str] = set()
        for project in projects:
            with self.subTest(project=project.name):
                self.assertTrue(any((project / "safe").rglob("*.*")), "sem versão corrigida")
                data = json.loads((project / "ground_truth.json").read_text(encoding="utf-8"))
                self.assertTrue(data["expected_findings"])
                for item in data["expected_findings"]:
                    self.assertIn(item["rule_id"], rule_ids)
                    source = project / "vulnerable" / item["file"]
                    lines = source.read_text(encoding="utf-8").splitlines()
                    self.assertTrue(1 <= item["line"] <= len(lines), f"linha inexistente: {item}")
                    self.assertTrue(lines[item["line"] - 1].strip(), f"linha vazia: {item}")
                    covered.add(item["rule_id"])
        self.assertEqual(covered, rule_ids)


if __name__ == "__main__":
    unittest.main()
