"""Corpus de casos da regra CG-009."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-009",
        "python",
        "CG-009 pos: pickle.loads direto",
        """
        import pickle

        def carregar(blob):
            return pickle.loads(blob)
        """,
    ),
    pos(
        "CG-009",
        "python",
        "CG-009 pos: pickle com alias de import",
        """
        import pickle as pk

        def restaurar(dados):
            return pk.loads(dados)
        """,
    ),
    pos(
        "CG-009",
        "python",
        "CG-009 pos: yaml.load sem SafeLoader",
        """
        import yaml

        def ler_config(raw):
            return yaml.load(raw)
        """,
    ),
    neg(
        "CG-009",
        "python",
        "CG-009 neg: yaml.safe_load é seguro",
        """
        import yaml

        def ler_config_seguro(raw):
            return yaml.safe_load(raw)
        """,
    ),
    neg(
        "CG-009",
        "python",
        "CG-009 neg: json.loads não executa objetos arbitrários",
        """
        import json

        def ler_json(raw):
            return json.loads(raw)
        """,
    ),
    neg(
        "CG-009",
        "python",
        "CG-009 neg: pickle.loads dentro de literal string",
        """
        aviso = "Evite usar pickle.loads(data) com dados externos"
        """,
    ),
]
