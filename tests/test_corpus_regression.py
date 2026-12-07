"""Suíte de regressão do corpus das regras do P2. Os casos vivem em tests/corpus/cg_XXX.py."""

from __future__ import annotations

import textwrap
import unittest

from codeguard.core.models import ScanConfig
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import CodeGuardScanner

from .corpus import ALL_CASES, by_rule


def fires(rule_id: str, code: str, lang: str = "python") -> bool:
    """Executa o scanner isolando a regra informada e retorna True se ela disparar."""
    scanner = CodeGuardScanner(config=ScanConfig(enabled_rule_ids={rule_id}))
    result = scanner.scan_snippet(textwrap.dedent(code), language=lang)
    return any(finding.rule_id == rule_id for finding in result.findings)


# Regras cujo bad_example no catálogo ainda aguarda correção
KNOWN_BAD_EXAMPLES: dict[str, str] = {
    "CG-002": "Dono: Thiago (P5) — bad_example atual não dispara no regex",
    "CG-018": "Dono: Thiago (P5) — bad_example atual não dispara",
}


def _make_rule_test(cases):
    def test(self: unittest.TestCase) -> None:
        for c in cases:
            with self.subTest(label=c.label, lang=c.lang):
                self.assertEqual(fires(c.rule_id, c.code, c.lang), c.expected, f"Falha: '{c.label}'")

    return test


class TestCorpusP2(unittest.TestCase):
    """Um método por regra (test_cg_014...), para rodar isolado com `pytest -k cg_014`."""


for _rule_id, _cases in by_rule(ALL_CASES).items():
    setattr(TestCorpusP2, f"test_{_rule_id.lower().replace('-', '_')}", _make_rule_test(_cases))


class TestCatalogExamples(unittest.TestCase):
    """Audita bad_example e good_example de todas as regras ativas do catálogo."""

    def test_all_rules_examples(self) -> None:
        for rule in load_rules():
            code_langs = [lang for lang in rule.languages if lang in ("python", "javascript")]
            if not code_langs:
                continue

            if rule.bad_example and rule.id not in KNOWN_BAD_EXAMPLES:
                with self.subTest(rule=rule.id, tipo="bad_example"):
                    triggered = any(fires(rule.id, rule.bad_example, lang) for lang in code_langs)
                    self.assertTrue(triggered, f"O bad_example da regra {rule.id} não disparou em {code_langs}")

            if rule.good_example:
                for lang in code_langs:
                    with self.subTest(rule=rule.id, tipo="good_example", lang=lang):
                        self.assertFalse(
                            fires(rule.id, rule.good_example, lang),
                            f"O good_example da regra {rule.id} disparou indevidamente em {lang}",
                        )


if __name__ == "__main__":
    unittest.main()
