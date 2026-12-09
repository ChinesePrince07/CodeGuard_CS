"""Corpus de regressão da regra CG-012 (Política de CORS excessivamente permissiva)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-012",
        "python",
        "Flask-CORS CORS(app) sem allowlist (padrão aberto *)",
        """
        from flask import Flask
        from flask_cors import CORS

        app = Flask(__name__)
        CORS(app)
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Flask-CORS com nome customizado, alias e origins='*' ou ['*']",
        """
        from flask import Flask
        from flask_cors import CORS as enable_cors

        server = Flask(__name__)
        enable_cors(server, origins="*")
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Flask-CORS com resources mapeando rota para origins='*' (multilinha)",
        """
        from flask import Flask
        from flask_cors import CORS

        app = Flask(__name__)
        CORS(
            app,
            resources={r"/api/*": {"origins": ["*"]}},
        )
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Flask-CORS decorator @cross_origin() sem allowlist ou com origins='*'",
        """
        from flask_cors import cross_origin

        @cross_origin()
        def listar_dados():
            return {"ok": True}
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Flask app.config['CORS_ORIGINS'] = '*'",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config["CORS_ORIGINS"] = "*"
        """,
    ),
    pos(
        "CG-012",
        "python",
        "FastAPI/Starlette CORSMiddleware multilinha com allow_origins=['*']",
        """
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware

        app = FastAPI()
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
        )
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Starlette CORSMiddleware via alias com allow_origin_regex='.*'",
        """
        from starlette.middleware import Middleware
        from starlette.middleware.cors import CORSMiddleware as CorsMw

        middleware = [
            Middleware(CorsMw, allow_origin_regex=".*"),
        ]
        """,
    ),
    pos(
        "CG-012",
        "python",
        "CORSMiddleware recebendo wildcard via variável local no mesmo escopo",
        """
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware

        app = FastAPI()
        allowed = ["*"]
        app.add_middleware(CORSMiddleware, allow_origins=allowed)
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Django django-cors-headers com CORS_ALLOW_ALL_ORIGINS = True",
        """
        CORS_ALLOW_ALL_ORIGINS = True
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Django legado com CORS_ORIGIN_ALLOW_ALL: bool = True",
        """
        CORS_ORIGIN_ALLOW_ALL: bool = True
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Django CORS_ALLOWED_ORIGINS ou CORS_ORIGIN_WHITELIST contendo '*'",
        """
        CORS_ALLOWED_ORIGINS = ["*"]
        """,
    ),
    pos(
        "CG-012",
        "python",
        "cabeçalho HTTP Access-Control-Allow-Origin = '*' em response.headers",
        """
        def handler(response):
            response.headers["Access-Control-Allow-Origin"] = "*"
            return response
        """,
    ),
    pos(
        "CG-012",
        "python",
        "cabeçalho Access-Control-Allow-Origin: '*' em dicionário de headers",
        """
        def lambda_handler(event, context):
            return {
                "statusCode": 200,
                "headers": {"access-control-allow-origin": "*"},
            }
        """,
    ),
    pos(
        "CG-012",
        "python",
        "chamadas send_header / headers.add com Access-Control-Allow-Origin e '*'",
        """
        def do_GET(self):
            self.send_header("Access-Control-Allow-Origin", "*")
        """,
    ),
    pos(
        "CG-012",
        "python",
        "Flask-CORS Factory cors.init_app(app) e settings.CORS_ALLOW_ALL_ORIGINS = True",
        """
        from flask_cors import CORS

        cors = CORS(origins=["https://app.seudominio.com.br"])
        cors.init_app(app, resources={r"/api/*": {"origins": "*"}})
        settings.CORS_ALLOW_ALL_ORIGINS = True
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-012",
        "python",
        "Flask-CORS com allowlist explícita de domínios confiáveis",
        """
        from flask import Flask
        from flask_cors import CORS, cross_origin

        app = Flask(__name__)
        CORS(app, origins=["https://app.seudominio.com.br"])
        CORS(app, resources={r"/api/*": {"origins": "https://app.seudominio.com.br"}})

        @cross_origin(origins=["https://app.seudominio.com.br"])
        def rota_segura():
            return {"ok": True}
        """,
    ),
    neg(
        "CG-012",
        "python",
        "Flask-CORS Application Factory seguro (cors = CORS() seguido de init_app com allowlist)",
        """
        from flask_cors import CORS

        cors = CORS()
        cors.init_app(app, origins=["https://app.seudominio.com.br"])
        """,
    ),
    neg(
        "CG-012",
        "python",
        "FastAPI CORSMiddleware com allow_origins restrito a domínio confiável",
        """
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware

        app = FastAPI()
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["https://app.seudominio.com.br"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
        """,
    ),
    neg(
        "CG-012",
        "python",
        "Django com CORS_ALLOW_ALL_ORIGINS = False e allowlist explícita",
        """
        CORS_ALLOW_ALL_ORIGINS = False
        CORS_ORIGIN_ALLOW_ALL = False
        CORS_ALLOWED_ORIGINS = ["https://app.seudominio.com.br"]
        """,
    ),
    neg(
        "CG-012",
        "python",
        "Access-Control-Allow-Origin restrito e outros headers CORS com '*'",
        """
        def handler(response):
            response.headers["Access-Control-Allow-Origin"] = "https://app.seudominio.com.br"
            response.headers["Access-Control-Allow-Methods"] = "*"
            response.headers["Access-Control-Allow-Headers"] = "*"
            return response
        """,
    ),
    neg(
        "CG-012",
        "python",
        "variáveis ou dicionários não relacionados a CORS contendo '*'",
        """
        glob_pattern = "*"
        query = "SELECT * FROM usuarios"
        allowed_extensions = ["*"]
        """,
    ),
    neg(
        "CG-012",
        "python",
        "menção a CORS(app), allow_origins=['*'] e Access-Control-Allow-Origin em docstring",
        '''
        def validar_cors():
            """Evite CORS(app), allow_origins=["*"] e Access-Control-Allow-Origin: *."""
            raise RuntimeError("Politica insegura: Access-Control-Allow-Origin: *")
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-012",
        "javascript",
        "Express app.use(cors({ origin: '*' })) (paridade com bad_example)",
        'app.use(cors({ origin: "*" }));',
    ),
    pos(
        "CG-012",
        "javascript",
        "Express app.use(cors()) sem opções (padrão aberto *)",
        "app.use(cors());",
    ),
    pos(
        "CG-012",
        "javascript",
        "Express/Router com nome customizado server.use(cors())",
        "server.use(cors());",
    ),
    pos(
        "CG-012",
        "javascript",
        "Express/Fastify/NestJS com origin: true (reflete qualquer origem)",
        """
        app.use(cors({ origin: true, credentials: true }));
        """,
    ),
    pos(
        "CG-012",
        "javascript",
        "NestJS app.enableCors() sem opções ou com origin: '*'",
        """
        app.enableCors();
        """,
    ),
    pos(
        "CG-012",
        "javascript",
        "Fastify/configuração com origin: ['*'] ou origins: '*'",
        'fastify.register(cors, { origin: ["*"] });',
    ),
    pos(
        "CG-012",
        "javascript",
        "res.setHeader / res.header com Access-Control-Allow-Origin '*'",
        'res.setHeader("Access-Control-Allow-Origin", "*");',
    ),
    pos(
        "CG-012",
        "javascript",
        "dicionário de headers HTTP com Access-Control-Allow-Origin: '*'",
        'res.writeHead(200, { "Access-Control-Allow-Origin": "*" });',
    ),
    pos(
        "CG-012",
        "javascript",
        "regex literal com aspa escapada antes de app.use(cors())",
        r'const re = /foo\"bar/; app.use(cors());',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-012",
        "javascript",
        "Express app.use(cors(...)) com allowlist (paridade com good_example)",
        'app.use(cors({ origin: ["https://app.seudominio.com.br"] }));',
    ),
    neg(
        "CG-012",
        "javascript",
        "Express/NestJS com origin específico ou origin: false",
        """
        app.use(cors({ origin: "https://app.seudominio.com.br" }));
        app.use(cors({ origin: false }));
        app.enableCors({ origin: ["https://app.seudominio.com.br"] });
        """,
    ),
    neg(
        "CG-012",
        "javascript",
        "Access-Control-Allow-Origin restrito e Allow-Headers com '*'",
        """
        res.setHeader("Access-Control-Allow-Origin", "https://app.seudominio.com.br");
        res.setHeader("Access-Control-Allow-Headers", "*");
        """,
    ),
    neg(
        "CG-012",
        "javascript",
        "mensagens de erro e log mencionando app.use(cors()) ou Access-Control-Allow-Origin",
        """
        throw new Error('Nao use app.use(cors({ origin: "*" })) em producao');
        console.warn('Proibido: Access-Control-Allow-Origin: "*"');
        """,
    ),
]