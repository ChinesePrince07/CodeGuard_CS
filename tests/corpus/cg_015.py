"""Corpus de casos da regra CG-015."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-015",
        "python",
        "CG-015 pos: print(n) não deve enganar validação por substring 'int('",
        """
        from flask import request

        def buscar():
            n = request.args['n']
            print(n)
            return db.get(n)
        """,
    ),
    pos(
        "CG-015",
        "python",
        "CG-015 pos: log.info(n) não valida entrada antes de db.get",
        """
        from flask import request

        def buscar():
            n = request.args['n']
            log.info(n)
            return db.get(n)
        """,
    ),
    pos(
        "CG-015",
        "python",
        "CG-015 pos: uso direto inline de request.json['x'] em db.get",
        """
        from flask import request

        def atualizar():
            return db.get(request.json['x'])
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: coerção explícita com int(request.args['n'])",
        """
        from flask import request

        def buscar():
            n = int(request.args['n'])
            return db.get(n)
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: validação explícita com .isdigit() antes do uso",
        """
        from flask import abort, request

        def buscar():
            n = request.args['n']
            if not n.isdigit():
                abort(400)
            return db.get(int(n))
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: rota FastAPI com modelo Pydantic tipado",
        """
        from fastapi import FastAPI
        from pydantic import BaseModel

        app = FastAPI()

        class ItemIn(BaseModel):
            nome: str
            qtd: int

        @app.post("/itens")
        def criar_item(payload: ItemIn):
            return db.get(payload.qtd)
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: retorno em jsonify sem destino de risco",
        """
        from flask import jsonify, request

        def eco():
            return jsonify({"valor": request.args.get("x")})
        """,
    ),
    pos(
        "CG-015",
        "python",
        "CG-015 pos: uso direto de request.args em consulta",
        """
        from flask import request

        def buscar():
            termo = request.args["q"]
            return db.search(termo)
        """,
    ),
    pos(
        "CG-015",
        "python",
        "CG-015 pos: uso direto de request.json sem validar",
        """
        from flask import request

        def atualizar():
            dados = request.json["email"]
            return db.update_email(dados)
        """,
    ),
    pos(
        "CG-015",
        "javascript",
        "CG-015 pos: uso direto de req.body em Express",
        """
        app.post("/perfil", (req, res) => {
            db.save(req.body.nome);
        });
        """,
    ),
    pos(
        "CG-015",
        "javascript",
        "CG-015 pos: redirecionamento direto para destino informado pelo usuário",
        """
        app.get("/sair", (req, res) => {
            res.redirect(req.query.destino);
        });
        """,
    ),
    neg(
        "CG-015",
        "javascript",
        "CG-015 neg: corpo validado por esquema Zod antes de salvar",
        """
        app.post("/perfil", (req, res) => {
            const dados = perfilSchema.parse(req.body);
            db.save(dados.nome);
        });
        """,
    ),
    neg(
        "CG-015",
        "javascript",
        "CG-015 neg: redirecionamento só para destinos de uma lista fixa",
        """
        app.get("/sair", (req, res) => {
            const destino = DESTINOS[req.query.destino] || "/";
            res.redirect(destino);
        });
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: conversão explícita com int()",
        """
        from flask import request

        def buscar_por_id():
            user_id = int(request.args["id"])
            return db.get(user_id)
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: validação com isdigit() e abort",
        """
        from flask import abort, request

        def buscar_validado():
            raw_id = request.args.get("id", "")
            if not raw_id.isdigit():
                abort(400)
            return db.get(int(raw_id))
        """,
    ),
    neg(
        "CG-015",
        "python",
        "CG-015 neg: função sem acesso a request",
        """
        def somar(a: int, b: int) -> int:
            return a + b
        """,
    ),
    # --- Ajuste 2: conversor type= do framework ---
    neg(
        "CG-015",
        "python",
        "request.args.get com type=int valida a entrada",
        """
        def pagina(db):
            return db.fetch(request.args.get("page", type=int))
        """,
    ),
    neg(
        "CG-015",
        "python",
        "variável obtida com type=int antes do uso",
        """
        def pagina(db):
            n = request.args.get("n", type=int)
            return db.fetch(n)
        """,
    ),
    pos(
        "CG-015",
        "python",
        "type=str não valida nada (controle positivo)",
        """
        def buscar(db):
            return db.fetch(request.args.get("q", type=str))
        """,
    ),
]
