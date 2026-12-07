"""Corpus de casos da regra CG-014."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-014",
        "python",
        "CG-014 pos: FastAPI com Depends(get_current_user) sem checagem de dono",
        """
        from fastapi import Depends, FastAPI
        app = FastAPI()

        @app.get("/docs/{doc_id}")
        async def ver_doc(doc_id: int, user=Depends(get_current_user)):
            return await Doc.get(doc_id)
        """,
    ),
    pos(
        "CG-014",
        "python",
        "CG-014 pos: literal 'current_user' não configura checagem de dono",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/itens/<int:id>")
        def ver_item(id):
            x = 'current_user'
            return Model.query.get(id)
        """,
    ),
    pos(
        "CG-014",
        "python",
        "CG-014 pos: log.info(current_user.name) não autoriza acesso ao recurso",
        """
        from flask import Flask
        from flask_login import current_user, login_required
        app = Flask(__name__)

        @app.route("/itens/<int:id>")
        @login_required
        def ver_item(id):
            log.info(current_user.name)
            return Model.query.get(id)
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: filter_by inclui owner_id=current_user.id",
        """
        from flask import Flask
        from flask_login import current_user, login_required
        app = Flask(__name__)

        @app.route("/pedidos/<int:id>")
        @login_required
        def ver_pedido(id):
            return Pedido.query.filter_by(id=id, owner_id=current_user.id).first()
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: comparação explícita com user.id e raise HTTPException(403)",
        """
        from fastapi import Depends, FastAPI, HTTPException
        app = FastAPI()

        @app.get("/docs/{doc_id}")
        async def ver_doc(doc_id: int, user=Depends(get_current_user)):
            doc = await Doc.get(doc_id)
            if doc.owner_id != user.id:
                raise HTTPException(403)
            return doc
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: rota com parâmetro doc_id sem consulta a dados",
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.get("/preview/{doc_id}")
        def preview_id(doc_id: int):
            return {"doc_id": doc_id, "status": "ok"}
        """,
    ),
    pos(
        "CG-014",
        "python",
        "CG-014 pos: rota Flask busca por user_id sem checar dono",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/users/<int:user_id>")
        def get_user(user_id):
            return User.query.get(user_id)
        """,
    ),
    pos(
        "CG-014",
        "python",
        "CG-014 pos: rota FastAPI busca documento por doc_id sem auth/dono",
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.get("/docs/{doc_id}")
        async def read_doc(doc_id: int):
            return await Document.get(doc_id)
        """,
    ),
    pos(
        "CG-014",
        "python",
        "CG-014 pos: rota com parâmetro id direto no banco",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/pedidos/<int:id>")
        def ver_pedido(id):
            return Pedido.query.filter_by(id=id).first()
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: consulta filtra explicitamente por current_user.id",
        """
        from flask import Flask
        from flask_login import current_user, login_required
        app = Flask(__name__)

        @app.route("/pedidos/<int:pedido_id>")
        @login_required
        def ver_pedido(pedido_id):
            return Pedido.query.filter_by(id=pedido_id, user_id=current_user.id).first()
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: verificação explícita de proprietário com abort(403)",
        """
        from flask import Flask, abort
        from flask_login import current_user, login_required
        app = Flask(__name__)

        @app.route("/docs/<int:doc_id>")
        @login_required
        def ver_doc(doc_id):
            doc = Document.query.get(doc_id)
            if doc.owner_id != current_user.id:
                abort(403)
            return doc
        """,
    ),
    neg(
        "CG-014",
        "python",
        "CG-014 neg: rota sem parâmetro de identificador",
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/status")
        def status():
            return {"status": "online"}
        """,
    ),
]
