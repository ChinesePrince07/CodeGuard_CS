"""Corpus de casos por regra. Para cobrir uma regra nova, basta criar `cg_XXX.py` com `CASES`.

Os módulos `cg_*.py` são descobertos automaticamente: não há lista para manter.
"""

from __future__ import annotations

import importlib
import pkgutil
from collections import defaultdict

from ._case import Case, neg, pos

__all__ = ["ALL_CASES", "Case", "by_rule", "neg", "pos"]


def _load() -> list[Case]:
    cases: list[Case] = []
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if not info.name.startswith("cg_"):
            continue
        module = importlib.import_module(f"{__name__}.{info.name}")
        expected_id = info.name.replace("_", "-").upper()  # cg_004 -> CG-004
        for case in module.CASES:
            if case.rule_id != expected_id:
                raise ValueError(f"{info.name}.py contém caso da regra {case.rule_id}: '{case.label}'")
            cases.append(case)
    labels = [(c.rule_id, c.lang, c.label) for c in cases]
    if len(labels) != len(set(labels)):
        raise ValueError("Há casos com (regra, linguagem, rótulo) duplicados no corpus.")
    return cases


ALL_CASES: list[Case] = _load()


def by_rule(cases: list[Case] = ALL_CASES) -> dict[str, list[Case]]:
    grouped: dict[str, list[Case]] = defaultdict(list)
    for case in cases:
        grouped[case.rule_id].append(case)
    return dict(grouped)
