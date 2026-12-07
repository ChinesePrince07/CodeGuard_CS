"""Corpus de casos da regra CG-013."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-013",
        "python",
        "CG-013 pos: rota Flask sem decorador de auth",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/painel")
        def painel():
            return "dados internos"
        """,
    ),
    pos(
        "CG-013",
        "python",
        "CG-013 pos: rota FastAPI POST sem Depends",
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.post("/usuarios")
        async def criar_usuario():
            return {"ok": True}
        """,
    ),
    pos(
        "CG-013",
        "python",
        "CG-013 pos: rota Blueprint DELETE sem proteção",
        """
        from flask import Blueprint
        bp = Blueprint("admin", __name__)

        @bp.delete("/item")
        def apagar_item():
            return "removido"
        """,
    ),
    neg(
        "CG-013",
        "python",
        "CG-013 neg: rota Flask protegida com @login_required",
        """
        from flask import Flask
        from flask_login import login_required
        app = Flask(__name__)

        @app.route("/painel")
        @login_required
        def painel():
            return "dados internos"
        """,
    ),
    neg(
        "CG-013",
        "python",
        "CG-013 neg: rota FastAPI protegida com Depends",
        """
        from fastapi import Depends, FastAPI
        app = FastAPI()

        @app.get("/perfil")
        async def perfil(user=Depends(get_current_user)):
            return {"user": user}
        """,
    ),
    neg(
        "CG-013",
        "python",
        "CG-013 neg: função utilitária comum sem decorador de rota",
        """
        def calcular_total(itens):
            return sum(itens)
        """,
    ),
]
