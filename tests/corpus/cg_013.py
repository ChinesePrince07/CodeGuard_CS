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
    # --- Etapa 4: falsos positivos de decoradores, proteção global e falso receptor ---
    neg(
        "CG-013",
        "python",
        "decorador customizado @require_login protege a rota",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/relatorios")
        @require_login
        def relatorios():
            return "relatorio"
        """,
    ),
    neg(
        "CG-013",
        "python",
        "proteção global via @app.before_request com abort(401)",
        """
        from flask import Flask, abort, request
        app = Flask(__name__)

        @app.before_request
        def exigir_token():
            if not request.headers.get("Authorization"):
                abort(401)

        @app.route("/dados")
        def dados():
            return {"ok": True}
        """,
    ),
    neg(
        "CG-013",
        "python",
        "proteção global via FastAPI(dependencies=[Depends(...)])",
        """
        from fastapi import Depends, FastAPI
        app = FastAPI(dependencies=[Depends(verify_token)])

        @app.get("/dados")
        async def dados():
            return {"ok": True}
        """,
    ),
    neg(
        "CG-013",
        "python",
        "parâmetro FastAPI protegido com Security(...)",
        """
        from fastapi import FastAPI, Security
        app = FastAPI()

        @app.get("/seguro")
        async def seguro(user=Security(get_current_user)):
            return {"user": user}
        """,
    ),
    neg(
        "CG-013",
        "python",
        "@cache.get não é decorador de rota HTTP",
        """
        cache = Cache()

        @cache.get("chave_config")
        def carregar_config():
            return {"modo": "prod"}
        """,
    ),
    pos(
        "CG-013",
        "python",
        "before_request que apenas faz log não protege as rotas",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.before_request
        def registrar_log():
            log.info("nova requisicao")

        @app.route("/admin")
        def admin():
            return "painel"
        """,
    ),
]
