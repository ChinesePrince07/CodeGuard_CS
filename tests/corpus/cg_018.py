"""Corpus de regressão da regra CG-018 (Exceção interna ou stack trace exposto)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-018",
        "python",
        "except retornando str(e) e traceback.format_exc() (paridade com bad_example)",
        """
        import traceback
        from flask import jsonify

        def rota():
            try:
                processar()
            except Exception as e:
                return jsonify({"erro": str(e), "trace": traceback.format_exc()}), 500
        """,
    ),
    pos(
        "CG-018",
        "python",
        "traceback.format_exc via alias de importação retornado no except",
        """
        from traceback import format_exc as get_tb

        def rota():
            try:
                processar()
            except Exception:
                return {"trace": get_tb()}, 500
        """,
    ),
    pos(
        "CG-018",
        "python",
        "traceback.format_exception retornado na resposta HTTP",
        """
        import traceback

        def rota():
            try:
                processar()
            except Exception as exc:
                return {"trace": traceback.format_exception(exc)}, 500
        """,
    ),
    pos(
        "CG-018",
        "python",
        "exceção exposta via f-string com conversão (!r), .format() ou exc.args",
        """
        def rota_a():
            try:
                processar()
            except Exception as exc:
                return f"Falha: {exc!r}", 500

        def rota_b():
            try:
                processar()
            except Exception as err:
                return "Erro: {}".format(err), 500
        """,
    ),
    pos(
        "CG-018",
        "python",
        "exceção ou stack trace propagado por variável local dentro do except",
        """
        import traceback
        from flask import jsonify

        def rota():
            try:
                processar()
            except Exception as e:
                trace = traceback.format_exc()
                msg = str(e)
                return jsonify({"erro": msg, "trace": trace}), 500
        """,
    ),
    pos(
        "CG-018",
        "python",
        "FastAPI raise HTTPException expondo detail=str(e) ou traceback.format_exc()",
        """
        from fastapi import HTTPException

        def endpoint():
            try:
                consultar_banco()
            except Exception as e:
                raise HTTPException(status_code=500, detail=str(e))
        """,
    ),
    pos(
        "CG-018",
        "python",
        "Flask abort(500, description=str(e)) expondo detalhe da exceção",
        """
        from flask import abort

        def endpoint():
            try:
                consultar_banco()
            except Exception as exc:
                abort(500, description=str(exc))
        """,
    ),
    pos(
        "CG-018",
        "python",
        "Django JsonResponse expondo e.args ou Response recebendo objeto de exceção",
        """
        from django.http import JsonResponse

        def view(request):
            try:
                salvar()
            except Exception as err:
                return JsonResponse({"details": err.args}, status=500)
        """,
    ),
    pos(
        "CG-018",
        "python",
        "Response/HttpResponse retornando o próprio objeto da exceção",
        """
        from django.http import HttpResponse

        def view(request):
            try:
                salvar()
            except Exception as err:
                return HttpResponse(err, status=500)
        """,
    ),
    pos(
        "CG-018",
        "python",
        "handlers globais @app.errorhandler e @app.exception_handler expondo str(exc)",
        """
        import traceback
        from flask import jsonify

        @app.errorhandler(500)
        def handle_500(e):
            return jsonify({"error": str(e)}), 500

        @api.exception_handler(Exception)
        async def global_handler(request, exc):
            return {"detail": str(exc), "trace": traceback.format_exc()}
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-018",
        "python",
        "logger.exception com retorno genérico ao usuário (paridade com good_example)",
        """
        from flask import jsonify

        def rota():
            try:
                processar()
            except Exception:
                logger.exception("Falha interna")
                return jsonify({"erro": "Erro interno no servidor"}), 500
        """,
    ),
    neg(
        "CG-018",
        "python",
        "traceback.format_exc() registrado apenas em log interno sem retornar ao cliente",
        """
        import traceback
        from flask import jsonify

        def rota():
            try:
                processar()
            except Exception as e:
                logger.error("Erro %s: %s", str(e), traceback.format_exc())
                return jsonify({"erro": "Não foi possível concluir a operação"}), 500
        """,
    ),
    neg(
        "CG-018",
        "python",
        "FastAPI HTTPException com mensagem genérica sem vazar detalhe interno",
        """
        from fastapi import HTTPException

        def endpoint():
            try:
                consultar_banco()
            except ValueError as e:
                logger.warning("Entrada inválida: %s", e)
                raise HTTPException(status_code=400, detail="Parâmetro inválido")
        """,
    ),
    neg(
        "CG-018",
        "python",
        "relançamento de exceção interna de domínio sem expor resposta HTTP",
        """
        def carregar_dados():
            try:
                ler_arquivo()
            except OSError as e:
                raise RuntimeError(f"Falha ao carregar dados: {e}") from e
        """,
    ),
    neg(
        "CG-018",
        "python",
        "texto literal no except mencionando str(e) ou traceback.format_exc sem expor exceção",
        """
        def rota():
            try:
                processar()
            except Exception as e:
                logger.exception("Falha: %s", e)
                return {"aviso": "Nao retorne str(e) nem traceback.format_exc()"}, 500
        """,
    ),
    neg(
        "CG-018",
        "python",
        "handler global @app.errorhandler registrando log e retornando mensagem genérica",
        """
        @app.errorhandler(Exception)
        def handle_err(exc):
            logger.exception("Erro inesperado: %s", exc)
            return {"erro": "Erro interno"}, 500
        """,
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-018",
        "javascript",
        "Express res.status(500).json expondo err.stack",
        "res.status(500).json({ error: err.stack });",
    ),
    pos(
        "CG-018",
        "javascript",
        "Express res.send(error.stack) e res.json({ trace: e.stack })",
        """
        res.send(error.stack);
        res.json({ trace: e.stack });
        """,
    ),
    pos(
        "CG-018",
        "javascript",
        "Express/receiver renomeado expondo err.message ou err.toString()",
        """
        response.status(500).json({ message: err.message });
        res.status(500).send(error.toString());
        """,
    ),
    pos(
        "CG-018",
        "javascript",
        "Express retornando o objeto err diretamente em res.json(err) ou res.end(err.stack)",
        """
        res.status(500).json(err);
        res.end(err.stack);
        """,
    ),
    pos(
        "CG-018",
        "javascript",
        "Fastify reply.code(500).send e Koa ctx.body expondo stack/message",
        """
        reply.code(500).send({ error: err.stack });
        ctx.body = { detail: error.message };
        """,
    ),
    pos(
        "CG-018",
        "javascript",
        "regex literal com aspa escapada antes de res.status(500).json({ error: err.stack })",
        r'const re = /foo\"bar/; res.status(500).json({ error: err.stack });',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-018",
        "javascript",
        "stack trace apenas em console.error/logger retornando mensagem genérica",
        """
        console.error(err.stack);
        res.status(500).json({ error: "Erro interno no servidor" });
        """,
    ),
    neg(
        "CG-018",
        "javascript",
        "Fastify e Koa registrando erro em log interno e respondendo mensagem genérica",
        """
        logger.error({ stack: err.stack, msg: err.message });
        reply.code(500).send({ error: "Falha interna" });
        ctx.body = { error: "Recurso indisponivel" };
        """,
    ),
    neg(
        "CG-018",
        "javascript",
        "mensagens de erro e log mencionando res.json com err.stack como texto literal",
        """
        throw new Error("Nao retorne res.status(500).json({ error: err.stack })");
        console.warn("Evite res.send(err.message) em producao");
        """,
    ),
]