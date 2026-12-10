import base64
import os
import pickle

import jwt
import requests
from banco import entregas
from flask import Flask, abort, jsonify, render_template_string, request
from flask_login import login_required

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["WTF_CSRF_ENABLED"] = False


@app.get("/carrinho")
@login_required
def carrinho():
    itens = pickle.loads(base64.b64decode(request.cookies["carrinho"]))
    return jsonify(itens)


@app.post("/avaliacoes")
@login_required
def avaliar():
    nome = request.form["nome"]
    return render_template_string("<p>Obrigado, " + nome + "!</p>")


@app.get("/entregadores/posicoes")
def posicoes():
    return jsonify(entregas.posicoes_atuais())


@app.post("/parceiros/notificar")
def notificar():
    token = request.headers.get("X-Token", "")
    dados = jwt.decode(token, options={"verify_signature": False})
    if dados.get("papel") != "parceiro":
        abort(403)
    requests.post("https://parceiro.exemplo.com.br/avisos", json=dados, verify=False, timeout=5)
    return jsonify({"ok": True})


@app.post("/perfil/foto")
@login_required
def trocar_foto():
    foto = request.files["foto"]
    foto.save("static/fotos/" + foto.filename)
    return jsonify({"ok": True})
