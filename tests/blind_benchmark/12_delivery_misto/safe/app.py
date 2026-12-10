import os
import uuid

import jwt
import requests
from banco import carrinhos, entregas
from flask import Flask, abort, jsonify, render_template, request
from flask_login import current_user, login_required

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["WTF_CSRF_ENABLED"] = True
EXTENSOES = {".png", ".jpg"}


@app.get("/carrinho")
@login_required
def carrinho():
    return jsonify(carrinhos.do_usuario(current_user.id))


@app.post("/avaliacoes")
@login_required
def avaliar():
    return render_template("obrigado.html", nome=current_user.nome)


@app.get("/entregadores/posicoes")
@login_required
def posicoes():
    return jsonify(entregas.posicoes_atuais())


@app.post("/parceiros/notificar")
def notificar():
    token = request.headers.get("X-Token", "")
    try:
        dados = jwt.decode(token, os.environ["PARCEIRO_KEY"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        abort(401)
    if dados.get("papel") != "parceiro":
        abort(403)
    requests.post("https://parceiro.exemplo.com.br/avisos", json=dados, timeout=5)
    return jsonify({"ok": True})


@app.post("/perfil/foto")
@login_required
def trocar_foto():
    foto = request.files["foto"]
    extensao = os.path.splitext(foto.filename)[1].lower()
    if extensao not in EXTENSOES:
        abort(400)
    foto.save(os.path.join("static/fotos", f"{uuid.uuid4().hex}{extensao}"))
    return jsonify({"ok": True})
