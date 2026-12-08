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
    # --- Etapa 6: pandas.read_pickle (com alias), jsonpickle.decode, shelve.open e pickle.dumps ---
    pos(
        "CG-009",
        "python",
        "CG-009 pos: pandas.read_pickle com alias pd",
        """
        import pandas as pd

        def carregar_df(p):
            return pd.read_pickle(p)
        """,
    ),
    pos(
        "CG-009",
        "python",
        "CG-009 pos: jsonpickle.decode e shelve.open",
        """
        import jsonpickle
        import shelve

        def restaurar_estado(payload, caminho):
            obj = jsonpickle.decode(payload)
            db = shelve.open(caminho)
            return obj, db
        """,
    ),
    neg(
        "CG-009",
        "python",
        "CG-009 neg: pickle.dumps apenas serializa (não desserializa)",
        """
        import pickle

        def serializar(obj):
            return pickle.dumps(obj)
        """,
    ),
]