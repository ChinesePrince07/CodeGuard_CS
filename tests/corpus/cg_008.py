"""Corpus de regressão da regra CG-008 (Modo debug habilitado diretamente no código)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-008",
        "python",
        "Flask app.run com debug=True (paridade com bad_example)",
        """
        from flask import Flask

        app = Flask(__name__)
        app.run(host="0.0.0.0", debug=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "app.run multilinha com debug=True",
        """
        from flask import Flask

        app = Flask(__name__)
        app.run(
            host="0.0.0.0",
            port=5000,
            debug=True,
        )
        """,
    ),
    pos(
        "CG-008",
        "python",
        "instância Flask com nome customizado (server.run com debug=True)",
        """
        from flask import Flask

        server = Flask(__name__)
        server.run(port=8000, debug=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "app.run recebendo flag debug=True via variável local no mesmo escopo",
        """
        from flask import Flask

        app = Flask(__name__)
        is_debug = True
        app.run(host="0.0.0.0", debug=is_debug)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Django settings DEBUG = True no nível de módulo",
        """
        ALLOWED_HOSTS = ["*"]
        DEBUG = True
        """,
    ),
    pos(
        "CG-008",
        "python",
        "atribuição tipada DEBUG: bool = True",
        """
        DEBUG: bool = True
        """,
    ),
    pos(
        "CG-008",
        "python",
        "classe de configuração Flask/Django com DEBUG = True",
        """
        class ProductionConfig:
            SECRET_KEY = "env"
            DEBUG = True
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Flask app.debug = True e app.config['DEBUG'] = True",
        """
        from flask import Flask

        app = Flask(__name__)
        app.debug = True
        app.config["DEBUG"] = True
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Flask app.config.update e from_mapping com DEBUG=True",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config.update(
            ENV="production",
            DEBUG=True,
        )
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Flask app.config.from_mapping com dicionário contendo DEBUG: True",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config.from_mapping({"DEBUG": True})
        """,
    ),
    pos(
        "CG-008",
        "python",
        "FastAPI e Starlette instanciados com debug=True (inclusive multilinha)",
        """
        from fastapi import FastAPI

        api = FastAPI(
            title="Pedidos API",
            debug=True,
        )
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Starlette instanciado com debug=True via alias",
        """
        from starlette.applications import Starlette as WebApp

        web = WebApp(debug=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "Werkzeug run_simple com use_debugger=True",
        """
        from werkzeug.serving import run_simple

        run_simple("0.0.0.0", 5000, app, use_debugger=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "app.run e run_simple com use_debugger=True ou use_evalex=True (console Werkzeug)",
        """
        from flask import Flask
        from werkzeug.serving import run_simple

        app = Flask(__name__)
        app.run(host="0.0.0.0", use_evalex=True)
        run_simple("0.0.0.0", 5000, app, use_evalex=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "settings.DEBUG = True e app.run(debug=True) dentro de bloco if __name__",
        """
        from flask import Flask

        settings.DEBUG = True
        app = Flask(__name__)

        if __name__ == "__main__":
            app.run(host="0.0.0.0", debug=True)
        """,
    ),
    pos(
        "CG-008",
        "python",
        "uvicorn.run com debug=True e factory create_app aninhada em bloco condicional",
        """
        import uvicorn
        from flask import Flask

        if True:
            def create_app():
                app = Flask(__name__)
                app.debug = True
                return app

        uvicorn.run("app:app", host="0.0.0.0", debug=True)
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-008",
        "python",
        "Flask app.run com debug=False (paridade com good_example)",
        """
        from flask import Flask

        app = Flask(__name__)
        app.run(host="0.0.0.0", debug=False)
        """,
    ),
    neg(
        "CG-008",
        "python",
        "app.run sem argumento debug (padrão seguro False)",
        """
        from flask import Flask

        app = Flask(__name__)
        app.run(host="0.0.0.0", port=5000)
        """,
    ),
    neg(
        "CG-008",
        "python",
        "DEBUG controlado por variável de ambiente ou definido como False",
        """
        import os

        DEBUG = os.getenv("DEBUG", "false").lower() == "true"
        app.debug = False
        app.config["DEBUG"] = False
        app.config.update(DEBUG=False)
        """,
    ),
    neg(
        "CG-008",
        "python",
        "FastAPI com debug=False ou sem flag debug",
        """
        from fastapi import FastAPI

        api = FastAPI(title="Pedidos API", debug=False)
        """,
    ),
    neg(
        "CG-008",
        "python",
        "logging.DEBUG e logger.debug não configuram modo debug de servidor",
        """
        import logging

        logging.basicConfig(level=logging.DEBUG)
        logger = logging.getLogger(__name__)
        logger.debug("Iniciando processamento")
        """,
    ),
    neg(
        "CG-008",
        "python",
        "chamada não-web com parâmetro debug=True ou flag re.DEBUG",
        """
        import re

        pattern = re.compile(r"\\d+", re.DEBUG)
        result = run_migration(dry_run=True, debug=True)
        parsed = parser.parse(payload, debug=True)
        """,
    ),
    neg(
        "CG-008",
        "python",
        "menção a app.run(debug=True) e DEBUG = True em docstring e string de erro",
        '''
        def check_config():
            """Nunca deixe DEBUG = True ou app.run(debug=True) em produção."""
            raise RuntimeError("Configuração insegura: DEBUG = True")
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-008",
        "javascript",
        "Express app.set('env', 'development') (paridade)",
        'app.set("env", "development");',
    ),
    pos(
        "CG-008",
        "javascript",
        "Express com aspas simples e instância server.set('env', 'development')",
        "server.set('env', 'development');",
    ),
    pos(
        "CG-008",
        "javascript",
        "Express app.set('debug', true) e app.enable('debug')",
        """
        app.set("debug", true);
        app.enable("debug");
        """,
    ),
    pos(
        "CG-008",
        "javascript",
        "forçando process.env.NODE_ENV = 'development' direto no código",
        'process.env.NODE_ENV = "development";',
    ),
    pos(
        "CG-008",
        "javascript",
        "constante DEBUG = true habilitada diretamente no código JS",
        "const DEBUG = true;",
    ),
    pos(
        "CG-008",
        "javascript",
        "errorHandler expondo stack trace com dumpExceptions/showStack: true",
        "app.use(errorHandler({ dumpExceptions: true, showStack: true }));",
    ),
    pos(
        "CG-008",
        "javascript",
        "configuração exportada com DEBUG: true em objeto JS",
        "module.exports = { port: 3000, DEBUG: true };",
    ),
    pos(
        "CG-008",
        "javascript",
        "process.env['NODE_ENV'] = 'development' via notação de colchetes",
        'process.env["NODE_ENV"] = "development";',
    ),
    pos(
        "CG-008",
        "javascript",
        "regex literal com aspa escapada antes de app.set('env', 'development')",
        r'const re = /foo\"bar/; app.set("env", "development");',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-008",
        "javascript",
        "Express em modo production e NODE_ENV production",
        """
        app.set("env", "production");
        process.env.NODE_ENV = "production";
        """,
    ),
    neg(
        "CG-008",
        "javascript",
        "DEBUG controlado por variável de ambiente ou definido como false",
        """
        const DEBUG = process.env.DEBUG === "true";
        const isDebug = false;
        app.set("debug", false);
        """,
    ),
    neg(
        "CG-008",
        "javascript",
        "verificação condicional de NODE_ENV sem forçar atribuição",
        """
        if (process.env.NODE_ENV === "development") {
            console.debug("modo local");
        }
        """,
    ),
    neg(
        "CG-008",
        "javascript",
        "logger.debug e console.debug não ativam modo debug do servidor",
        """
        logger.debug("Carregando rotas");
        console.debug("status ok");
        """,
    ),
    neg(
        "CG-008",
        "javascript",
        "mensagens de erro e log mencionando app.set('env', 'development') ou DEBUG = true",
        """
        throw new Error('Nao use app.set("env", "development") em producao');
        console.warn("Evite DEBUG = true no codigo");
        """,
    ),
    neg(
        "CG-008",
        "javascript",
        "opção debug: true em minúsculo para bibliotecas não-servidor (ex.: logger)",
        "const log = createLogger({ level: 'info', debug: true });",
    ),
]