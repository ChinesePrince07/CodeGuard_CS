import logging
import os
import secrets
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from banco import criar_sessao, db
from flask import Flask, abort, jsonify, make_response, request
from flask_login import current_user, login_required
from esquemas import CadastroSchema, LoginSchema, RecuperarSchema

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
logger = logging.getLogger(__name__)
ph = PasswordHasher()
PASTA_TRABALHOS = "/srv/portal/trabalhos"
EXTENSOES = {".pdf", ".docx"}


@app.post("/cadastro")
def cadastro():
    dados = CadastroSchema().load(request.get_json())
    db.execute(
        "INSERT INTO alunos (nome, email, senha) VALUES (?, ?, ?)",
        (dados["nome"], dados["email"], ph.hash(dados["senha"])),
    )
    return jsonify({"ok": True}), 201


@app.post("/login")
def login():
    dados = LoginSchema().load(request.get_json())
    aluno = db.execute("SELECT id, senha FROM alunos WHERE email = ?", (dados["email"],)).fetchone()
    if aluno is None:
        abort(401)
    try:
        ph.verify(aluno["senha"], dados["senha"])
    except VerifyMismatchError:
        abort(401)
    resposta = make_response(jsonify({"ok": True}))
    resposta.set_cookie(
        "sessao", criar_sessao(aluno["id"]), max_age=86400, secure=True, httponly=True, samesite="Lax"
    )
    return resposta


@app.post("/recuperar-senha")
def recuperar_senha():
    dados = RecuperarSchema().load(request.get_json())
    codigo_recuperacao = secrets.token_urlsafe(16)
    db.execute("UPDATE alunos SET codigo = ? WHERE email = ?", (codigo_recuperacao, dados["email"]))
    logger.info("Pedido de recuperação de senha registrado")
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
    extensao = os.path.splitext(arquivo.filename)[1].lower()
    if extensao not in EXTENSOES:
        abort(400)
    nome = f"{uuid.uuid4().hex}{extensao}"
    arquivo.save(os.path.join(PASTA_TRABALHOS, nome))
    return jsonify({"arquivo": nome})


@app.errorhandler(Exception)
def erro_interno(erro):
    logger.exception("Erro não tratado")
    return jsonify({"erro": "Erro interno"}), 500
