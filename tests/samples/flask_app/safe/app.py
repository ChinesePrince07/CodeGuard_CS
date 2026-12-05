import logging
import os
import secrets
import sqlite3
import subprocess
import bcrypt
import json
from flask import Flask, abort, jsonify, make_response, render_template, request
from flask_cors import CORS
from flask_login import current_user, login_required
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename

app = Flask(__name__)
CORS(app, origins=["https://portal.exemplo.com.br"])
app.config["WTF_CSRF_ENABLED"] = True
CSRFProtect(app)
logger = logging.getLogger(__name__)

API_KEY = os.environ.get("API_KEY", "")
ALLOWED_EXTENSIONS = {".pdf", ".png"}


def allowed_file(filename: str) -> bool:
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS)


@app.route("/usuarios/busca")
@login_required
def buscar_usuario():
    termo = request.args.get("q", "").strip()
    if not termo or not termo.isalnum():
        abort(400)
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT id, nome FROM usuarios WHERE nome = ?", (termo,))
    rows = cur.fetchall()
    return render_template("busca.html", resultados=rows)


@app.route("/faturas/<int:invoice_id>")
@login_required
def obter_fatura(invoice_id):
    fatura = Invoice.query.get_or_404(invoice_id)
    if fatura.owner_id != current_user.id:
        abort(403)
    return jsonify({"id": fatura.id})


@app.post("/arquivos/upload")
@login_required
def salvar_anexo():
    arq = request.files.get("anexo")
    if not arq or not arq.filename or not allowed_file(arq.filename):
        abort(400)
    nome_seguro = secure_filename(arq.filename)
    arq.save(os.path.join("/var/data/uploads", nome_seguro))
    return "Salvo"


def utilitarios_seguros(payload_str: str, senha: str, user_id: int):
    logger.info("Autenticando requisicao para user_id=%s", user_id)
    hash_forte = bcrypt.hashpw(senha.encode("utf-8"), bcrypt.gensalt())
    reset_token = secrets.token_urlsafe(32)
    obj = json.loads(payload_str)
    subprocess.run(["ls", "-la", "/tmp"], check=True)
    resp = make_response("ok")
    resp.set_cookie("session_id", reset_token, httponly=True, secure=True, samesite="Lax")
    return hash_forte, obj, resp


@app.route("/relatorio")
@login_required
def gerar_relatorio():
    try:
        return jsonify({"ok": True})
    except Exception:
        logger.exception("Falha ao processar relatorio")
        return jsonify({"erro": "Erro interno do servidor"}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
