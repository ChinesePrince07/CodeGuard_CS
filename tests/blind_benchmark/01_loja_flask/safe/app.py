import os
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request, session

app = Flask(__name__)
app.secret_key = os.environ["LOJA_SECRET_KEY"]
CATEGORIAS = {"livros", "jogos", "roupas"}


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect("loja.db")
        g.db.row_factory = sqlite3.Row
    return g.db


def login_obrigatorio(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "usuario_id" not in session:
            abort(401)
        return f(*args, **kwargs)

    return wrapper


def admin_obrigatorio(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("papel") != "admin":
            abort(403)
        return f(*args, **kwargs)

    return wrapper


@app.get("/produtos")
@login_obrigatorio
def listar_produtos():
    categoria = request.args.get("categoria")
    if categoria not in CATEGORIAS:
        abort(400)
    linhas = get_db().execute(
        "SELECT id, nome, preco FROM produtos WHERE categoria = ?", (categoria,)
    ).fetchall()
    return jsonify([dict(linha) for linha in linhas])


@app.get("/pedidos/<int:pedido_id>")
@login_obrigatorio
def ver_pedido(pedido_id):
    cursor = get_db().execute(
        "SELECT * FROM pedidos WHERE id = ? AND cliente_id = ?",
        (pedido_id, session["usuario_id"]),
    )
    pedido = cursor.fetchone()
    if pedido is None:
        abort(404)
    return jsonify(dict(pedido))


@app.post("/admin/produtos/<int:produto_id>/preco")
@admin_obrigatorio
def alterar_preco(produto_id):
    preco = float(request.form["preco"])
    db = get_db()
    db.execute("UPDATE produtos SET preco = ? WHERE id = ?", (preco, produto_id))
    db.commit()
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(debug=False)
