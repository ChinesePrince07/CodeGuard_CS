import hashlib
import os
import pickle
import random
import sqlite3
import traceback
from flask import Flask, jsonify, make_response, render_template_string, request
from flask_cors import CORS
from flask_login import login_required

app = Flask(__name__)
CORS(app)
app.config["WTF_CSRF_ENABLED"] = False

API_KEY = "sk-1234567890abcdef12345678"


@app.route("/usuarios/busca")
def buscar_usuario():
    termo = request.args["q"]
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, nome FROM usuarios WHERE nome = '{termo}'")
    return render_template_string(f"<h1>Busca: {termo}</h1>")


@app.route("/faturas/<int:invoice_id>")
@login_required
def obter_fatura(invoice_id):
    fatura = Invoice.query.get(invoice_id)
    return jsonify(fatura)


@app.post("/arquivos/upload")
@login_required
def salvar_anexo():
    arq = request.files["anexo"]
    arq.save(f"/tmp/uploads/{arq.filename}")
    return "Salvo"


def utilitarios_inseguros(payload_bytes: bytes, senha: str):
    print(f"Autenticando com senha={senha}")
    hash_fraco = hashlib.md5(senha.encode()).hexdigest()
    reset_token = str(random.randint(100000, 999999))
    obj = pickle.loads(payload_bytes)
    os.system("ls -la /tmp")
    resp = make_response("ok")
    resp.set_cookie("session_id", reset_token)
    return hash_fraco, obj, resp


@app.route("/relatorio")
@login_required
def gerar_relatorio():
    try:
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"erro": str(e), "stack": traceback.format_exc()}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
