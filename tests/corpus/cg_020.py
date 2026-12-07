"""Corpus de casos da regra CG-020."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-020",
        "python",
        "CG-020 pos: request.files salvo direto sem validação",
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
    pos(
        "CG-020",
        "python",
        "CG-020 pos: FastAPI File() salvo sem validar extensão",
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
    pos(
        "CG-020",
        "python",
        "CG-020 pos: request.files.get sem sanitização",
        """
        from flask import request

        def salvar_anexo():
            anexo = request.files.get("doc")
            anexo.save(anexo.filename)
        """,
    ),
    neg(
        "CG-020",
        "python",
        "CG-020 neg: upload com secure_filename e allowed_file",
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
    neg(
        "CG-020",
        "python",
        "CG-020 neg: rota comum sem manipulação de upload",
        """
        from flask import jsonify

        def listar_arquivos():
            return jsonify(["a.pdf", "b.png"])
        """,
    ),
    neg(
        "CG-020",
        "python",
        "CG-020 neg: abertura local de arquivo em disco (open)",
        """
        def ler_relatorio():
            with open("relatorio.txt", encoding="utf-8") as fp:
                return fp.read()
        """,
    ),
    # --- Etapa 4: análise estrutural AST para upload e eliminação de FP em ZipFile ---
    neg(
        "CG-020",
        "python",
        "zipfile.ZipFile com write não é upload HTTP (caso requests/utils.py)",
        """
        import zipfile

        def extrair(zip_path, member, dest):
            with zipfile.ZipFile(zip_path) as zip_file:
                with open(dest, "wb") as file_handler:
                    file_handler.write(zip_file.read(member))
        """,
    ),
    neg(
        "CG-020",
        "python",
        "UploadFile FastAPI com secure_filename e allowed_file",
        """
        from fastapi import FastAPI, HTTPException, UploadFile
        from werkzeug.utils import secure_filename
        app = FastAPI()

        @app.post("/upload")
        async def upload(file: UploadFile):
            if not allowed_file(file.filename):
                raise HTTPException(status_code=400)
            safe_name = secure_filename(file.filename)
            with open("/uploads/" + safe_name, "wb") as fp:
                fp.write(await file.read())
            return {"ok": True}
        """,
    ),
    pos(
        "CG-020",
        "python",
        "secure_filename apenas em comentário não valida upload",
        """
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/upload", methods=["POST"])
        def upload():
            # TODO: aplicar secure_filename(f.filename)
            f = request.files["arquivo"]
            f.save("/tmp/" + f.filename)
            return "ok"
        """,
    ),
    pos(
        "CG-020",
        "python",
        ".endswith('.png') isolado sem sanitizar o nome do arquivo",
        """
        from flask import Flask, abort, request
        app = Flask(__name__)

        @app.route("/avatar", methods=["POST"])
        def avatar():
            f = request.files["foto"]
            if not f.filename.endswith(".png"):
                abort(400)
            f.save("/avatars/" + f.filename)
            return "ok"
        """,
    ),
    pos(
        "CG-020",
        "python",
        "UploadFile FastAPI anotado salvo sem validação",
        """
        from fastapi import FastAPI, UploadFile
        app = FastAPI()

        @app.post("/upload")
        async def upload(file: UploadFile):
            content = await file.read()
            with open("/tmp/" + file.filename, "wb") as fp:
                fp.write(content)
            return {"ok": True}
        """,
    ),
]
