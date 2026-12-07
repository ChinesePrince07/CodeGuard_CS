"""Suíte de regressão e corpus de casos das regras do P2 (Etapa 2)."""

from __future__ import annotations

import textwrap
import unittest

from codeguard.core.models import ScanConfig
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import CodeGuardScanner


def fires(rule_id: str, code: str, lang: str = "python") -> bool:
    """Executa o scanner isolando a regra informada e retorna True se ela disparar."""
    scanner = CodeGuardScanner(config=ScanConfig(enabled_rule_ids={rule_id}))
    result = scanner.scan_snippet(textwrap.dedent(code), language=lang)
    return any(finding.rule_id == rule_id for finding in result.findings)


# Formato: (rule_id, language, label, expected, code)
CASES: list[tuple[str, str, str, bool, str]] = [
    # =========================================================================
    # CG-004: SQL Injection (concatenação / interpolação)
    # =========================================================================
    (
        "CG-004",
        "python",
        "CG-004 pos: f-string com SELECT e WHERE",
        True,
        """
        def buscar(cursor, user_id):
            query = f"SELECT * FROM users WHERE id = {user_id}"
            cursor.execute(query)
        """,
    ),
    (
        "CG-004",
        "python",
        "CG-004 pos: concatenação com operador + em INSERT",
        True,
        """
        def inserir(cursor, nome):
            sql = "INSERT INTO clientes (nome) VALUES ('" + nome + "')"
            cursor.execute(sql)
        """,
    ),
    (
        "CG-004",
        "javascript",
        "CG-004 pos: template literal SQL em JS",
        True,
        """
        function getUser(db, id) {
            return db.query(`SELECT * FROM users WHERE id = ${id}`);
        }
        """,
    ),
    (
        "CG-004",
        "python",
        "CG-004 neg: query parametrizada com placeholder",
        False,
        """
        def buscar_seguro(cursor, user_id):
            cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        """,
    ),
    (
        "CG-004",
        "python",
        "CG-004 neg: string comum sem estrutura SQL",
        False,
        """
        msg = "Por favor, selecione o registro na lista abaixo"
        """,
    ),
    (
        "CG-004",
        "python",
        "CG-004 neg: SQL comentado não deve disparar",
        False,
        """
        # query = f"SELECT * FROM users WHERE id = {user_id}"
        x = 1
        """,
    ),
    # =========================================================================
    # CG-005: eval / exec com entrada dinâmica
    # =========================================================================
    (
        "CG-005",
        "python",
        "CG-005 pos: eval direto em variável",
        True,
        """
        def calcular(expr):
            return eval(expr)
        """,
    ),
    (
        "CG-005",
        "python",
        "CG-005 pos: exec de código recebido",
        True,
        """
        def rodar(codigo):
            exec(codigo)
        """,
    ),
    (
        "CG-005",
        "javascript",
        "CG-005 pos: eval em JavaScript",
        True,
        """
        function runDynamic(payload) {
            return eval(payload);
        }
        """,
    ),
    (
        "CG-005",
        "python",
        "CG-005 neg: ast.literal_eval é seguro",
        False,
        """
        import ast

        def parse_seguro(texto):
            return ast.literal_eval(texto)
        """,
    ),
    (
        "CG-005",
        "python",
        "CG-005 neg: palavra eval em comentário",
        False,
        """
        # Nunca utilize eval(entrada) em produção
        valor = 42
        """,
    ),
    (
        "CG-005",
        "javascript",
        "CG-005 neg: RegExp.prototype.exec não é eval",
        False,
        """
        const re = /abc/g;
        const match = re.exec("abcdef");
        """,
    ),
    # =========================================================================
    # CG-006: Command Injection
    # =========================================================================
    (
        "CG-006",
        "python",
        "CG-006 pos: os.system com variável",
        True,
        """
        import os

        def ping(host):
            os.system(f"ping -c 1 {host}")
        """,
    ),
    (
        "CG-006",
        "python",
        "CG-006 pos: subprocess.run com shell=True",
        True,
        """
        import subprocess

        def listar(pasta):
            subprocess.run(f"ls {pasta}", shell=True)
        """,
    ),
    (
        "CG-006",
        "javascript",
        "CG-006 pos: child_process.exec em JS",
        True,
        """
        const { exec } = require("child_process");
        function runCmd(arg) {
            child_process.exec("ls " + arg);
        }
        """,
    ),
    (
        "CG-006",
        "python",
        "CG-006 neg: subprocess.run com lista e shell=False",
        False,
        """
        import subprocess

        def listar_seguro(pasta):
            subprocess.run(["ls", "-la", pasta], shell=False, check=True)
        """,
    ),
    (
        "CG-006",
        "python",
        "CG-006 neg: chamada em comentário",
        False,
        """
        # os.system("rm -rf /")
        status = "ok"
        """,
    ),
    (
        "CG-006",
        "javascript",
        "CG-006 neg: execFile sem shell",
        False,
        """
        const { execFile } = require("child_process");
        execFile("/bin/ls", ["-la"]);
        """,
    ),
    # =========================================================================
    # CG-007: Renderização vulnerável a XSS
    # =========================================================================
    (
        "CG-007",
        "javascript",
        "CG-007 pos: atribuição direta em innerHTML",
        True,
        """
        function renderComment(el, comment) {
            el.innerHTML = comment;
        }
        """,
    ),
    (
        "CG-007",
        "javascript",
        "CG-007 pos: uso de document.write",
        True,
        """
        function writeBanner(msg) {
            document.write("<div>" + msg + "</div>");
        }
        """,
    ),
    (
        "CG-007",
        "javascript",
        "CG-007 pos: dangerouslySetInnerHTML em React",
        True,
        """
        function Bio({ html }) {
            return <div dangerouslySetInnerHTML={{ __html: html }} />;
        }
        """,
    ),
    (
        "CG-007",
        "javascript",
        "CG-007 neg: textContent escapa HTML automaticamente",
        False,
        """
        function renderSafe(el, comment) {
            el.textContent = comment;
        }
        """,
    ),
    (
        "CG-007",
        "javascript",
        "CG-007 neg: innerHTML limpo com string vazia",
        False,
        """
        function clearContainer(el) {
            el.innerHTML = "";
        }
        """,
    ),
    (
        "CG-007",
        "python",
        "CG-007 neg: render_template com autoescape padrão",
        False,
        """
        from flask import render_template

        def home(nome):
            return render_template("index.html", nome=nome)
        """,
    ),
    # =========================================================================
    # CG-009: Desserialização insegura
    # =========================================================================
    (
        "CG-009",
        "python",
        "CG-009 pos: pickle.loads direto",
        True,
        """
        import pickle

        def carregar(blob):
            return pickle.loads(blob)
        """,
    ),
    (
        "CG-009",
        "python",
        "CG-009 pos: pickle com alias de import",
        True,
        """
        import pickle as pk

        def restaurar(dados):
            return pk.loads(dados)
        """,
    ),
    (
        "CG-009",
        "python",
        "CG-009 pos: yaml.load sem SafeLoader",
        True,
        """
        import yaml

        def ler_config(raw):
            return yaml.load(raw)
        """,
    ),
    (
        "CG-009",
        "python",
        "CG-009 neg: yaml.safe_load é seguro",
        False,
        """
        import yaml

        def ler_config_seguro(raw):
            return yaml.safe_load(raw)
        """,
    ),
    (
        "CG-009",
        "python",
        "CG-009 neg: json.loads não executa objetos arbitrários",
        False,
        """
        import json

        def ler_json(raw):
            return json.loads(raw)
        """,
    ),
    (
        "CG-009",
        "python",
        "CG-009 neg: pickle.loads dentro de literal string",
        False,
        """
        aviso = "Evite usar pickle.loads(data) com dados externos"
        """,
    ),
    # =========================================================================
    # CG-013: Rota sem proteção de autenticação
    # =========================================================================
    (
        "CG-013",
        "python",
        "CG-013 pos: rota Flask sem decorador de auth",
        True,
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/painel")
        def painel():
            return "dados internos"
        """,
    ),
    (
        "CG-013",
        "python",
        "CG-013 pos: rota FastAPI POST sem Depends",
        True,
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.post("/usuarios")
        async def criar_usuario():
            return {"ok": True}
        """,
    ),
    (
        "CG-013",
        "python",
        "CG-013 pos: rota Blueprint DELETE sem proteção",
        True,
        """
        from flask import Blueprint
        bp = Blueprint("admin", __name__)

        @bp.delete("/item")
        def apagar_item():
            return "removido"
        """,
    ),
    (
        "CG-013",
        "python",
        "CG-013 neg: rota Flask protegida com @login_required",
        False,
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
    (
        "CG-013",
        "python",
        "CG-013 neg: rota FastAPI protegida com Depends",
        False,
        """
        from fastapi import Depends, FastAPI
        app = FastAPI()

        @app.get("/perfil")
        async def perfil(user=Depends(get_current_user)):
            return {"user": user}
        """,
    ),
    (
        "CG-013",
        "python",
        "CG-013 neg: função utilitária comum sem decorador de rota",
        False,
        """
        def calcular_total(itens):
            return sum(itens)
        """,
    ),
    # =========================================================================
    # CG-014: Rota com IDOR provável
    # =========================================================================
    (
        "CG-014",
        "python",
        "CG-014 pos: FastAPI com Depends(get_current_user) sem checagem de dono",
        True,
        """
        from fastapi import Depends, FastAPI
        app = FastAPI()

        @app.get("/docs/{doc_id}")
        async def ver_doc(doc_id: int, user=Depends(get_current_user)):
            return await Doc.get(doc_id)
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 pos: literal 'current_user' não configura checagem de dono",
        True,
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/itens/<int:id>")
        def ver_item(id):
            x = 'current_user'
            return Model.query.get(id)
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 pos: log.info(current_user.name) não autoriza acesso ao recurso",
        True,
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
    (
        "CG-014",
        "python",
        "CG-014 neg: filter_by inclui owner_id=current_user.id",
        False,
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
    (
        "CG-014",
        "python",
        "CG-014 neg: comparação explícita com user.id e raise HTTPException(403)",
        False,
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
    (
        "CG-014",
        "python",
        "CG-014 neg: rota com parâmetro doc_id sem consulta a dados",
        False,
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.get("/preview/{doc_id}")
        def preview_id(doc_id: int):
            return {"doc_id": doc_id, "status": "ok"}
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 pos: rota Flask busca por user_id sem checar dono",
        True,
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/users/<int:user_id>")
        def get_user(user_id):
            return User.query.get(user_id)
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 pos: rota FastAPI busca documento por doc_id sem auth/dono",
        True,
        """
        from fastapi import FastAPI
        app = FastAPI()

        @app.get("/docs/{doc_id}")
        async def read_doc(doc_id: int):
            return await Document.get(doc_id)
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 pos: rota com parâmetro id direto no banco",
        True,
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/pedidos/<int:id>")
        def ver_pedido(id):
            return Pedido.query.filter_by(id=id).first()
        """,
    ),
    (
        "CG-014",
        "python",
        "CG-014 neg: consulta filtra explicitamente por current_user.id",
        False,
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
    (
        "CG-014",
        "python",
        "CG-014 neg: verificação explícita de proprietário com abort(403)",
        False,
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
    (
        "CG-014",
        "python",
        "CG-014 neg: rota sem parâmetro de identificador",
        False,
        """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/status")
        def status():
            return {"status": "online"}
        """,
    ),
    # =========================================================================
    # CG-015: Falta de validação de entrada
    # =========================================================================
    (
        "CG-015",
        "python",
        "CG-015 pos: print(n) não deve enganar validação por substring 'int('",
        True,
        """
        from flask import request

        def buscar():
            n = request.args['n']
            print(n)
            return db.get(n)
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 pos: log.info(n) não valida entrada antes de db.get",
        True,
        """
        from flask import request

        def buscar():
            n = request.args['n']
            log.info(n)
            return db.get(n)
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 pos: uso direto inline de request.json['x'] em db.get",
        True,
        """
        from flask import request

        def atualizar():
            return db.get(request.json['x'])
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: coerção explícita com int(request.args['n'])",
        False,
        """
        from flask import request

        def buscar():
            n = int(request.args['n'])
            return db.get(n)
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: validação explícita com .isdigit() antes do uso",
        False,
        """
        from flask import abort, request

        def buscar():
            n = request.args['n']
            if not n.isdigit():
                abort(400)
            return db.get(int(n))
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: rota FastAPI com modelo Pydantic tipado",
        False,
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
    (
        "CG-015",
        "python",
        "CG-015 neg: retorno em jsonify sem destino de risco",
        False,
        """
        from flask import jsonify, request

        def eco():
            return jsonify({"valor": request.args.get("x")})
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 pos: uso direto de request.args em consulta",
        True,
        """
        from flask import request

        def buscar():
            termo = request.args["q"]
            return db.search(termo)
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 pos: uso direto de request.json sem validar",
        True,
        """
        from flask import request

        def atualizar():
            dados = request.json["email"]
            return db.update_email(dados)
        """,
    ),
    (
        "CG-015",
        "javascript",
        "CG-015 pos: uso direto de req.body em Express",
        True,
        """
        app.post("/perfil", (req, res) => {
            db.save(req.body.nome);
        });
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: conversão explícita com int()",
        False,
        """
        from flask import request

        def buscar_por_id():
            user_id = int(request.args["id"])
            return db.get(user_id)
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: validação com isdigit() e abort",
        False,
        """
        from flask import abort, request

        def buscar_validado():
            raw_id = request.args.get("id", "")
            if not raw_id.isdigit():
                abort(400)
            return db.get(int(raw_id))
        """,
    ),
    (
        "CG-015",
        "python",
        "CG-015 neg: função sem acesso a request",
        False,
        """
        def somar(a: int, b: int) -> int:
            return a + b
        """,
    ),
    # =========================================================================
    # CG-020: Upload sem validação de tipo/tamanho
    # =========================================================================
    (
        "CG-020",
        "python",
        "CG-020 pos: request.files salvo direto sem validação",
        True,
        """
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/upload", methods=["POST"])
        def upload():
            f = request.files["arquivo"]
            f.save("/tmp/" + f.filename)
            return "ok"
        """,
    ),
    (
        "CG-020",
        "python",
        "CG-020 pos: FastAPI File() salvo sem validar extensão",
        True,
        """
        from fastapi import FastAPI, File
        app = FastAPI()

        @app.post("/upload")
        async def upload(arquivo: bytes = File(...)):
            with open("/tmp/upload.bin", "wb") as fp:
                fp.write(arquivo)
            return {"ok": True}
        """,
    ),
    (
        "CG-020",
        "python",
        "CG-020 pos: request.files.get sem sanitização",
        True,
        """
        from flask import request

        def salvar_anexo():
            anexo = request.files.get("doc")
            anexo.save(anexo.filename)
        """,
    ),
    (
        "CG-020",
        "python",
        "CG-020 neg: upload com secure_filename e allowed_file",
        False,
        """
        from flask import abort, request
        from werkzeug.utils import secure_filename

        def upload_seguro():
            f = request.files["arquivo"]
            if not allowed_file(f.filename):
                abort(400)
            nome = secure_filename(f.filename)
            f.save("/uploads/" + nome)
        """,
    ),
    (
        "CG-020",
        "python",
        "CG-020 neg: rota comum sem manipulação de upload",
        False,
        """
        from flask import jsonify

        def listar_arquivos():
            return jsonify(["a.pdf", "b.png"])
        """,
    ),
    (
        "CG-020",
        "python",
        "CG-020 neg: abertura local de arquivo em disco (open)",
        False,
        """
        def ler_relatorio():
            with open("relatorio.txt", encoding="utf-8") as fp:
                return fp.read()
        """,
    ),
]

# Regras cujo bad_example no catálogo ainda aguarda correção (Etapa 2)
KNOWN_BAD_EXAMPLES: dict[str, str] = {
    "CG-002": "Dono: Thiago (P5) — bad_example atual não dispara no regex",
    "CG-018": "Dono: Thiago (P5) — bad_example atual não dispara",
}


class TestCorpusP2(unittest.TestCase):
    """Executa os casos positivos e negativos das 9 regras do P2."""

    def test_corpus(self) -> None:
        for rule_id, lang, label, expected, code in CASES:
            with self.subTest(label=label, rule=rule_id, lang=lang):
                self.assertEqual(
                    fires(rule_id, code, lang),
                    expected,
                    f"Falha no caso '{label}' ({rule_id} / {lang})",
                )


class TestCatalogExamples(unittest.TestCase):
    """Audita bad_example e good_example de todas as regras ativas do catálogo."""

    def test_all_rules_examples(self) -> None:
        rules = load_rules()
        for rule in rules:
            # Ignora regras exclusivas de configuração que não possuem scanner de código
            code_langs = [lang for lang in rule.languages if lang in ("python", "javascript")]
            if not code_langs:
                continue

            if rule.bad_example and rule.id not in KNOWN_BAD_EXAMPLES:
                with self.subTest(rule=rule.id, tipo="bad_example"):
                    triggered = any(fires(rule.id, rule.bad_example, lang) for lang in code_langs)
                    self.assertTrue(
                        triggered,
                        f"O bad_example da regra {rule.id} não disparou em {code_langs}",
                    )

            if rule.good_example:
                for lang in code_langs:
                    with self.subTest(rule=rule.id, tipo="good_example", lang=lang):
                        self.assertFalse(
                            fires(rule.id, rule.good_example, lang),
                            f"O good_example da regra {rule.id} disparou indevidamente em {lang}",
                        )


if __name__ == "__main__":
    unittest.main()