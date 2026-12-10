"""Corpus de regressão da regra CG-016 (Cookie de sessão sem Secure ou HttpOnly)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-016",
        "python",
        "resp.set_cookie sem flags httponly/secure (paridade com bad_example)",
        """
        resp.set_cookie("session_id", token)
        """,
    ),
    pos(
        "CG-016",
        "python",
        "set_cookie apenas com httponly=True (faltando secure=True)",
        """
        resp.set_cookie("session_id", token, httponly=True, samesite="Lax")
        """,
    ),
    pos(
        "CG-016",
        "python",
        "set_cookie apenas com secure=True (faltando httponly=True)",
        """
        resp.set_cookie("session_id", token, secure=True, samesite="Strict")
        """,
    ),
    pos(
        "CG-016",
        "python",
        "set_cookie com httponly=False ou secure=False explícitos",
        """
        resp.set_cookie("auth_token", token, httponly=False, secure=True)
        """,
    ),
    pos(
        "CG-016",
        "python",
        "FastAPI/Starlette response.set_cookie multilinha com kwargs faltando secure=True",
        """
        response.set_cookie(
            key="session_id",
            value=token,
            httponly=True,
            max_age=3600,
            path="/",
        )
        """,
    ),
    pos(
        "CG-016",
        "python",
        "set_cookie recebendo flag False via variável local no mesmo escopo",
        """
        def login(resp, token):
            is_secure = False
            resp.set_cookie("session_id", token, httponly=True, secure=is_secure)
            return resp
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Flask app.config desabilitando SESSION_COOKIE_SECURE ou SESSION_COOKIE_HTTPONLY",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config["SESSION_COOKIE_SECURE"] = False
        app.config["SESSION_COOKIE_HTTPONLY"] = False
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Flask app.config.update / from_mapping com SESSION_COOKIE_SECURE=False",
        """
        from flask import Flask

        app = Flask(__name__)
        app.config.update(
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SECURE=False,
        )
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Django settings SESSION_COOKIE_SECURE = False (nível de módulo ou classe Config)",
        """
        SESSION_COOKIE_SECURE = False
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Django settings com atribuição tipada SESSION_COOKIE_HTTPONLY: bool = False",
        """
        SESSION_COOKIE_HTTPONLY: bool = False
        """,
    ),
    pos(
        "CG-016",
        "python",
        "cabeçalho manual Set-Cookie sem HttpOnly ou sem Secure",
        """
        def handler(response, token):
            response.headers["Set-Cookie"] = f"session_id={token}; Path=/"
            return response
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Set-Cookie com nome contendo 'secure' sem flag '; Secure' e dict de headers",
        """
        def handler(response):
            response.headers["Set-Cookie"] = "secure_session=abc; HttpOnly; Path=/"
            return {"statusCode": 200, "headers": {"Set-Cookie": "sid=123; Path=/"}}
        """,
    ),
    pos(
        "CG-016",
        "python",
        "Flask-Login REMEMBER_COOKIE_SECURE e Django CSRF_COOKIE_SECURE definidos como False",
        """
        CSRF_COOKIE_SECURE = False
        app.config["REMEMBER_COOKIE_SECURE"] = False
        app.config["REMEMBER_COOKIE_HTTPONLY"] = False
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-016",
        "python",
        "resp.set_cookie com httponly=True e secure=True (paridade com good_example)",
        """
        resp.set_cookie("session_id", token, httponly=True, secure=True, samesite="Lax")
        """,
    ),
    neg(
        "CG-016",
        "python",
        "FastAPI/Starlette response.set_cookie multilinha com httponly=True e secure=True",
        """
        response.set_cookie(
            key="session_id",
            value=token,
            httponly=True,
            secure=True,
            samesite="Strict",
        )
        """,
    ),
    neg(
        "CG-016",
        "python",
        "set_cookie com variáveis locais True no mesmo escopo",
        """
        def login(resp, token):
            use_secure = True
            use_httponly = True
            resp.set_cookie("session_id", token, httponly=use_httponly, secure=use_secure)
            return resp
        """,
    ),
    neg(
        "CG-016",
        "python",
        "Flask e Django com SESSION_COOKIE_SECURE e SESSION_COOKIE_HTTPONLY ativos",
        """
        import os

        SESSION_COOKIE_SECURE = True
        SESSION_COOKIE_HTTPONLY = True
        app.config["SESSION_COOKIE_SECURE"] = True
        app.config["SESSION_COOKIE_HTTPONLY"] = os.getenv("COOKIE_HTTPONLY", "true") == "true"
        """,
    ),
    neg(
        "CG-016",
        "python",
        "cabeçalho Set-Cookie completo com HttpOnly e Secure",
        """
        def handler(response, token):
            response.headers["Set-Cookie"] = f"session_id={token}; HttpOnly; Secure; SameSite=Lax"
            return response
        """,
    ),
    neg(
        "CG-016",
        "python",
        "remoção de cookie via delete_cookie não deve gerar alerta",
        """
        resp.delete_cookie("session_id", path="/")
        """,
    ),
    neg(
        "CG-016",
        "python",
        "menção a set_cookie e SESSION_COOKIE_SECURE = False em docstring e string de erro",
        '''
        def validar_cookies():
            """Evite resp.set_cookie("sid", tok) e SESSION_COOKIE_SECURE = False."""
            raise RuntimeError('Config insegura: resp.set_cookie("session_id", token)')
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-016",
        "javascript",
        "Express res.cookie sem objeto de opções",
        'res.cookie("session_id", token);',
    ),
    pos(
        "CG-016",
        "javascript",
        "Express res.cookie apenas com httpOnly: true (faltando secure: true)",
        'res.cookie("session_id", token, { httpOnly: true, sameSite: "lax" });',
    ),
    pos(
        "CG-016",
        "javascript",
        "Express res.cookie apenas com secure: true (faltando httpOnly: true)",
        'res.cookie("session_id", token, { secure: true, maxAge: 3600000 });',
    ),
    pos(
        "CG-016",
        "javascript",
        "Express res.cookie com httpOnly: false ou secure: false explícitos",
        'res.cookie("session_id", token, { httpOnly: false, secure: true });',
    ),
    pos(
        "CG-016",
        "javascript",
        "Fastify reply.setCookie / Koa ctx.cookies.set sem secure ou httpOnly",
        """
        reply.setCookie("sid", token, { httpOnly: true });
        ctx.cookies.set("sid", token, { secure: false, httpOnly: true });
        """,
    ),
    pos(
        "CG-016",
        "javascript",
        "express-session / cookie-session com cookie: { secure: false } ou httpOnly: false",
        "app.use(session({ secret: key, cookie: { httpOnly: true, secure: false } }));",
    ),
    pos(
        "CG-016",
        "javascript",
        "cabeçalho manual Set-Cookie sem HttpOnly ou Secure",
        'res.setHeader("Set-Cookie", "session_id=abc123; Path=/");',
    ),
    pos(
        "CG-016",
        "javascript",
        "Set-Cookie com nome 'secure' sem atributo '; Secure' e regex com aspa escapada",
        r"""
        res.setHeader("Set-Cookie", "secure=abc123; HttpOnly; Path=/");
        const re = /foo\"bar/; res.cookie("session_id", token);
        """,
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-016",
        "javascript",
        "Express res.cookie com httpOnly: true e secure: true",
        'res.cookie("session_id", token, { httpOnly: true, secure: true, sameSite: "lax" });',
    ),
    neg(
        "CG-016",
        "javascript",
        "Fastify reply.setCookie e express-session com httpOnly: true e secure: true",
        """
        reply.setCookie("sid", token, { httpOnly: true, secure: true, sameSite: "strict" });
        app.use(session({ secret: key, cookie: { httpOnly: true, secure: true } }));
        """,
    ),
    neg(
        "CG-016",
        "javascript",
        "res.cookie com objeto de opções multilinha seguro (não deve gerar FP linha a linha)",
        """
        res.cookie("session_id", token, {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
        });
        """,
    ),
    neg(
        "CG-016",
        "javascript",
        "cabeçalho Set-Cookie completo com HttpOnly e Secure",
        'res.setHeader("Set-Cookie", "session_id=abc123; HttpOnly; Secure; SameSite=Strict");',
    ),
    neg(
        "CG-016",
        "javascript",
        "limpeza de cookie via res.clearCookie",
        'res.clearCookie("session_id");',
    ),
    neg(
        "CG-016",
        "javascript",
        "mensagens de erro e log mencionando res.cookie ou httpOnly: false",
        """
        throw new Error('Nao use res.cookie("session_id", token) sem flags');
        console.warn("Evite cookie: { secure: false } em producao");
        """,
    ),
]