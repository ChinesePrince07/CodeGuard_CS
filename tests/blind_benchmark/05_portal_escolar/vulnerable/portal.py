import hashlib
import logging
import os
import random
import traceback

from banco import criar_sessao, db
from flask import Flask, abort, jsonify, make_response, request
from flask_login import current_user, login_required
from esquemas import CadastroSchema, LoginSchema, RecuperarSchema

app = Flask(__name__)
logger = logging.getLogger(__name__)
PASTA_TRABALHOS = "/srv/portal/trabalhos"


@app.post("/cadastro")
def cadastro():
    dados = CadastroSchema().load(request.get_json())
    db.execute(
        "INSERT INTO alunos (nome, email, senha) VALUES (?, ?, ?)",
        (dados["nome"], dados["email"], dados["senha"]),
    )
    return jsonify({"ok": True}), 201


@app.post("/login")
def login():
    dados = LoginSchema().load(request.get_json())
    senha_hash = hashlib.md5(dados["senha"].encode()).hexdigest()
    aluno = db.execute(
        "SELECT id FROM professores WHERE email = ? AND senha = ?", (dados["email"], senha_hash)
    ).fetchone()
    if aluno is None:
        abort(401)
    resposta = make_response(jsonify({"ok": True}))
    resposta.set_cookie("sessao", criar_sessao(aluno["id"]), max_age=86400)
    return resposta


@app.post("/recuperar-senha")
def recuperar_senha():
    dados = RecuperarSchema().load(request.get_json())
    codigo_recuperacao = random.randint(100000, 999999)
    db.execute("UPDATE alunos SET codigo = ? WHERE email = ?", (codigo_recuperacao, dados["email"]))
    logger.info("Código de recuperação enviado: %s", codigo_recuperacao)
    return jsonify({"ok": True})


@app.get("/boletim/<int:aluno_id>")
@login_required
def boletim(aluno_id):
    if current_user.id != aluno_id:
        abort(403)
    notas = db.execute("SELECT materia, nota FROM notas WHERE aluno_id = ?", (aluno_id,)).fetchall()
    return jsonify([dict(n) for n in notas])


@app.post("/trabalhos")
@login_required
def enviar_trabalho():
    arquivo = request.files["trabalho"]
    destino = os.path.join(PASTA_TRABALHOS, arquivo.filename)
    arquivo.save(destino)
    return jsonify({"arquivo": arquivo.filename})


@app.errorhandler(Exception)
def erro_interno(erro):
    return traceback.format_exc(), 500
