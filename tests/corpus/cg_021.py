"""Corpus de regressão da regra CG-021 (Proteção contra CSRF desativada ou ausente)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-021",
        "python",
        "Flask-WTF app.config['WTF_CSRF_ENABLED'] = False (paridade com bad_example)",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config["WTF_CSRF_ENABLED"] = False
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Flask-WTF WTF_CSRF_CHECK_DEFAULT = False e constante de módulo/classe",
        """
        class Config:
            WTF_CSRF_ENABLED = False
            WTF_CSRF_CHECK_DEFAULT = False
        """,
    ),
    pos(
        "CG-021",
        "python",
        "atribuição tipada WTF_CSRF_ENABLED: bool = False",
        """
        WTF_CSRF_ENABLED: bool = False
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Flask app.config.update e from_mapping multilinha com WTF_CSRF_ENABLED=False",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config.update(
            SECRET_KEY="env",
            WTF_CSRF_ENABLED=False,
        )
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Flask app.config.from_mapping com dicionário contendo WTF_CSRF_ENABLED: False",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config.from_mapping({"WTF_CSRF_ENABLED": False})
        """,
    ),
    pos(
        "CG-021",
        "python",
        "WTF_CSRF_ENABLED desabilitado via variável local no mesmo escopo",
        """
        from flask import Flask

        app = Flask(__name__)
        csrf_ativo = False
        app.config["WTF_CSRF_ENABLED"] = csrf_ativo
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Django decorator @csrf_exempt direto e via alias de importação",
        """
        from django.views.decorators.csrf import csrf_exempt as sem_csrf

        @sem_csrf
        def transferir(request):
            return HttpResponse("ok")
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Django wrapper csrf_exempt(view) em rotas/urls.py",
        """
        from django.urls import path
        from django.views.decorators.csrf import csrf_exempt

        urlpatterns = [
            path("api/pagar/", csrf_exempt(PagarView.as_view())),
        ]
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Flask-WTF @csrf.exempt e csrf_protect.exempt(blueprint) em instância CSRFProtect",
        """
        from flask_wtf.csrf import CSRFProtect

        csrf_protect = CSRFProtect()

        @csrf_protect.exempt
        def webhook():
            return "ok"
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Flask-WTF csrf.exempt(bp) chamado diretamente sobre Blueprint ou view",
        """
        from flask_wtf.csrf import CSRFProtect

        csrf = CSRFProtect(app)
        csrf.exempt(api_blueprint)
        """,
    ),
    pos(
        "CG-021",
        "python",
        "WTForms / FlaskForm com meta={'csrf': False} ou csrf_enabled=False",
        """
        from flask_wtf import FlaskForm

        form1 = LoginForm(meta={"csrf": False})
        form2 = CadastroForm(csrf_enabled=False)
        """,
    ),
    pos(
        "CG-021",
        "python",
        "WTForms classe interna Meta definindo csrf = False",
        """
        from wtforms import Form

        class PagamentoForm(Form):
            class Meta:
                csrf = False
        """,
    ),
    pos(
        "CG-021",
        "python",
        "chamada com argumento nomeado csrf=False (paridade)",
        """
        form = MeuForm(request.form, csrf=False)
        """,
    ),
    pos(
        "CG-021",
        "python",
        "Django @method_decorator(csrf_exempt) em CBV e settings.WTF_CSRF_ENABLED = False",
        """
        from django.utils.decorators import method_decorator
        from django.views.decorators.csrf import csrf_exempt

        settings.WTF_CSRF_ENABLED = False

        @method_decorator(csrf_exempt, name="dispatch")
        class WebhookView:
            pass
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-021",
        "python",
        "Flask-WTF app.config['WTF_CSRF_ENABLED'] = True (paridade com good_example)",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config["WTF_CSRF_ENABLED"] = True
        app.config["WTF_CSRF_CHECK_DEFAULT"] = True
        app.config.update(WTF_CSRF_ENABLED=True)
        """,
    ),
    neg(
        "CG-021",
        "python",
        "WTF_CSRF_ENABLED controlado por variável de ambiente",
        """
        import os

        WTF_CSRF_ENABLED = os.getenv("WTF_CSRF_ENABLED", "true").lower() == "true"
        """,
    ),
    neg(
        "CG-021",
        "python",
        "Django @csrf_protect e @ensure_csrf_cookie com proteção ativa",
        """
        from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie

        @csrf_protect
        @ensure_csrf_cookie
        def transferir(request):
            return HttpResponse("ok")
        """,
    ),
    neg(
        "CG-021",
        "python",
        "Flask-WTF CSRFProtect e WTForms com csrf=True",
        """
        from flask_wtf import FlaskForm
        from flask_wtf.csrf import CSRFProtect

        csrf = CSRFProtect(app)
        form = LoginForm(meta={"csrf": True})
        """,
    ),
    neg(
        "CG-021",
        "python",
        "menção a WTF_CSRF_ENABLED = False, @csrf_exempt e csrf=False em docstring e erro",
        '''
        def validar_csrf():
            """Nunca use @csrf_exempt, csrf=False ou WTF_CSRF_ENABLED = False."""
            raise RuntimeError("Configuracao insegura: WTF_CSRF_ENABLED = False")
        ''',
    ),
    neg(
        "CG-021",
        "python",
        "função de template ou serialização não-formulário recebendo kwarg csrf=False",
        """
        html = render_template("public.html", csrf=False)
        payload = dump_schema(data, csrf=False)
        """,
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-021",
        "javascript",
        "csurf com ignoreMethods contendo POST (paridade)",
        'app.use(csurf({ ignoreMethods: ["GET", "HEAD", "POST"] }));',
    ),
    pos(
        "CG-021",
        "javascript",
        "csrf-csrf com ignoredMethods contendo PUT, DELETE ou PATCH",
        "const { doubleCsrfProtection } = doubleCsrf({ ignoredMethods: ['GET', 'DELETE'] });",
    ),
    pos(
        "CG-021",
        "javascript",
        "lusca ou middleware Express desabilitando explicitamente csrf: false",
        "app.use(lusca({ csrf: false, xframe: 'SAMEORIGIN' }));",
    ),
    pos(
        "CG-021",
        "javascript",
        "configuração explícita csrfProtection: false ou csrf: { enabled: false }",
        """
        const securityConfig = { csrfProtection: false };
        const strapiSecurity = { csrf: { enabled: false } };
        """,
    ),
    pos(
        "CG-021",
        "javascript",
        "Express/framework desabilitando proteção via app.disable('csrf')",
        'app.disable("csrf");',
    ),
    pos(
        "CG-021",
        "javascript",
        "regex literal com aspa escapada antes de app.disable('csrf')",
        r'const re = /foo\"bar/; app.disable("csrf");',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-021",
        "javascript",
        "csurf e csrf-csrf ignorando apenas métodos seguros (GET, HEAD, OPTIONS)",
        """
        app.use(csurf({ ignoreMethods: ["GET", "HEAD", "OPTIONS"] }));
        const { doubleCsrfProtection } = doubleCsrf({ ignoredMethods: ["GET", "HEAD", "OPTIONS"] });
        """,
    ),
    neg(
        "CG-021",
        "javascript",
        "lusca e configurações com csrf: true ou csrf: { enabled: true }",
        """
        app.use(lusca({ csrf: true, xframe: "SAMEORIGIN" }));
        const strapiSecurity = { csrf: { enabled: true } };
        app.use(csurf({ cookie: true }));
        """,
    ),
    neg(
        "CG-021",
        "javascript",
        "mensagens de erro e log mencionando csrf: false ou ignoreMethods com POST",
        """
        throw new Error('Nao use ignoreMethods: ["POST"] nem csrf: false em producao');
        console.warn("Evite app.disable('csrf')");
        """,
    ),
]