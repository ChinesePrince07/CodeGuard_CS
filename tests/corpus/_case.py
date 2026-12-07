"""Tipo e construtores dos casos do corpus (um caso = um trecho de código + resultado esperado)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    rule_id: str
    lang: str
    label: str
    expected: bool  # True = a regra deve disparar; False = não deve
    code: str


def pos(rule_id: str, lang: str, label: str, code: str) -> Case:
    """Caso positivo: a regra DEVE disparar."""
    return Case(rule_id, lang, label, True, code)


def neg(rule_id: str, lang: str, label: str, code: str) -> Case:
    """Caso negativo: a regra NÃO deve disparar."""
    return Case(rule_id, lang, label, False, code)
