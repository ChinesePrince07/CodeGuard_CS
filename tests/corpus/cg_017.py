"""Corpus de regressão da regra CG-017 (JWT sem verificação de assinatura ou alg 'none')."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-017",
        "python",
        "jwt.decode com options verify_signature=False (paridade com bad_example)",
        """
        import jwt

        payload = jwt.decode(token, options={"verify_signature": False})
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode legado (PyJWT 1.x) com verify=False",
        """
        import jwt

        payload = jwt.decode(token, verify=False)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode multilinha com options verify_signature=False",
        """
        import jwt

        payload = jwt.decode(
            token,
            key=SECRET_KEY,
            algorithms=["HS256"],
            options={
                "verify_exp": True,
                "verify_signature": False,
            },
        )
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode recebendo dicionário options de variável local na função",
        """
        import jwt

        def parse_token(token: str):
            opts = {"verify_signature": False}
            return jwt.decode(token, options=opts)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode com options=dict(verify_signature=False)",
        """
        import jwt

        payload = jwt.decode(token, options=dict(verify_signature=False))
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode aceitando algoritmo none em lista única ou maiúsculo",
        """
        import jwt

        p1 = jwt.decode(token, SECRET_KEY, algorithms=["none"])
        p2 = jwt.decode(token, SECRET_KEY, algorithms=["NONE"])
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode com algoritmo 'none' em segunda posição da lista ou tupla",
        """
        import jwt

        p1 = jwt.decode(token, SECRET_KEY, algorithms=["HS256", "none"])
        p2 = jwt.decode(token, SECRET_KEY, algorithms=("RS256", "None"))
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode recebendo lista de algoritmos com 'none' via variável local",
        """
        import jwt

        def verify_session(token: str):
            allowed_algs = ["HS256", "none"]
            return jwt.decode(token, SECRET_KEY, algorithms=allowed_algs)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.encode emitindo token sem assinatura com algorithm='none'",
        """
        import jwt

        token = jwt.encode({"sub": "admin"}, "", algorithm="none")
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode_complete e jwt.api_jwt.decode com verify_signature=False",
        """
        import jwt

        res = jwt.decode_complete(token, options={"verify_signature": False})
        """,
    ),
    pos(
        "CG-017",
        "python",
        "instância direta de PyJWT().decode com verify_signature=False",
        """
        from jwt import PyJWT

        payload = PyJWT().decode(token, options={"verify_signature": False})
        """,
    ),
    pos(
        "CG-017",
        "python",
        "aliases de importação (import jwt as pyjwt / from jwt import decode as dec)",
        """
        import jwt as pyjwt
        from jwt import decode as dec

        a = pyjwt.decode(token, verify=False)
        b = dec(token, SECRET_KEY, algorithms=["HS256", "none"])
        """,
    ),
    pos(
        "CG-017",
        "python",
        "python-jose jwt.decode com verify_signature=False",
        """
        from jose import jwt

        claims = jwt.decode(
            token,
            key="",
            options={"verify_signature": False},
        )
        """,
    ),
    pos(
        "CG-017",
        "python",
        "python-jose get_unverified_claims extrai payload sem validar assinatura",
        """
        from jose import jwt

        claims = jwt.get_unverified_claims(token)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "importação direta from jose.jwt import get_unverified_claims",
        """
        from jose.jwt import get_unverified_claims as read_claims

        claims = read_claims(token)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode chamado apenas com o token sem chave nem algoritmos",
        """
        import jwt

        payload = jwt.decode(token)
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode via kwarg jwt=token ou apenas options verify_exp sem key/algorithms",
        """
        import jwt

        p1 = jwt.decode(jwt=token)
        p2 = jwt.decode(token, options={"verify_exp": False})
        """,
    ),
    pos(
        "CG-017",
        "python",
        "jwt.decode com verify_signature=0 (falsy inteiro) e função dentro de bloco if",
        """
        import jwt

        if True:
            def parse_unverified(token: str):
                opts = {"verify_signature": 0}
                return jwt.decode(token, options=opts)
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-017",
        "python",
        "jwt.decode com chave secreta e HS256 (paridade com good_example)",
        """
        import jwt

        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        """,
    ),
    neg(
        "CG-017",
        "python",
        "jwt.decode com algoritmos assimétricos fortes e verify_signature=True",
        """
        import jwt

        payload = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=["RS256", "ES256"],
            options={"verify_signature": True, "require": ["exp", "sub"]},
        )
        """,
    ),
    neg(
        "CG-017",
        "python",
        "jwt.encode com algoritmo forte HS256",
        """
        import jwt

        token = jwt.encode({"sub": user_id}, SECRET_KEY, algorithm="HS256")
        """,
    ),
    neg(
        "CG-017",
        "python",
        "jwt.get_unverified_header é uso legítimo para ler kid antes de validar JWKS",
        """
        import jwt

        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        """,
    ),
    neg(
        "CG-017",
        "python",
        "python-jose jwt.decode seguro e get_unverified_header",
        """
        from jose import jwt

        header = jwt.get_unverified_header(token)
        claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
        """,
    ),
    neg(
        "CG-017",
        "python",
        "jwt.decode desabilitando apenas verify_exp/verify_aud mas mantendo assinatura",
        """
        import jwt

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"],
            options={"verify_exp": False, "verify_aud": False},
        )
        """,
    ),
    neg(
        "CG-017",
        "python",
        "método decode de bytes ou objeto não-JWT não deve disparar",
        """
        raw = b"hello"
        text = raw.decode("utf-8")
        decoded = base64_codec.decode(payload)
        """,
    ),
    neg(
        "CG-017",
        "python",
        "menção a verify_signature=False e jwt.decode em docstring e string de erro",
        '''
        def validar_token():
            """Nunca use jwt.decode(token, options={"verify_signature": False})."""
            raise ValueError("Proibido: jwt.decode(token, verify=False)")
        ''',
    ),
    neg(
        "CG-017",
        "python",
        "variável local options reatribuída para verify_signature=True antes do decode",
        """
        import jwt

        opts = {"verify_signature": False}
        opts = {"verify_signature": True}
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"], options=opts)
        """,
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-017",
        "javascript",
        "jwt.decode(token) no Node.js não verifica assinatura",
        "const payload = jwt.decode(token);",
    ),
    pos(
        "CG-017",
        "javascript",
        "jwt.decode com opções { complete: true } continua sem verificar assinatura",
        "const decoded = jwt.decode(req.headers.authorization, { complete: true });",
    ),
    pos(
        "CG-017",
        "javascript",
        "jsonwebtoken.decode chamado pelo nome completo da biblioteca",
        "const user = jsonwebtoken.decode(authToken);",
    ),
    pos(
        "CG-017",
        "javascript",
        "jwt.verify aceitando algoritmo 'none' em primeira ou segunda posição",
        """
        const a = jwt.verify(token, secret, { algorithms: ["none"] });
        const b = jwt.verify(token, secret, { algorithms: ["HS256", "none"] });
        """,
    ),
    pos(
        "CG-017",
        "javascript",
        "jwt.sign emitindo token com algorithm: 'none' (case-insensitive)",
        'const unsigned = jwt.sign({ role: "admin" }, "", { algorithm: "NONE" });',
    ),
    pos(
        "CG-017",
        "javascript",
        "biblioteca jose decodeJwt() lê claims sem verificar assinatura",
        """
        const claims1 = jose.decodeJwt(token);
        const claims2 = decodeJwt(token);
        """,
    ),
    pos(
        "CG-017",
        "javascript",
        "opção verify_signature: false explícita em configuração JS",
        "const opts = { verify_signature: false };",
    ),
    pos(
        "CG-017",
        "javascript",
        "pacote jwt-decode (jwtDecode / jwt_decode) e opção camelCase verifySignature: false",
        """
        const claims1 = jwtDecode(token);
        const claims2 = jwt_decode(token);
        const verifier = createVerifier({ verifySignature: false });
        """,
    ),
    pos(
        "CG-017",
        "javascript",
        "regex literal com aspa escapada antes de jwt.decode na mesma linha",
        r'const re = /foo\"bar/; const payload = jwt.decode(token);',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-017",
        "javascript",
        "jwt.verify com segredo e lista explícita de algoritmos fortes",
        'const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });',
    ),
    neg(
        "CG-017",
        "javascript",
        "jwt.verify com RS256/ES256 e jwt.sign com HS256",
        """
        const data = jwt.verify(token, publicKey, { algorithms: ["RS256", "ES256"] });
        const signed = jwt.sign({ sub: user.id }, secret, { algorithm: "HS256", expiresIn: "1h" });
        """,
    ),
    neg(
        "CG-017",
        "javascript",
        "biblioteca jose jwtVerify com chave e algoritmos fortes",
        """
        const { payload } = await jose.jwtVerify(token, secret, { algorithms: ["HS256"] });
        const verified = await jwtVerify(token, JWKS);
        """,
    ),
    neg(
        "CG-017",
        "javascript",
        "decode de APIs não-JWT (TextDecoder, querystring, Buffer)",
        """
        const text = new TextDecoder().decode(bytes);
        const params = querystring.decode(rawQuery);
        """,
    ),
    neg(
        "CG-017",
        "javascript",
        "mensagens de erro e log mencionando jwt.decode ou algorithm none em strings",
        """
        throw new Error("Nao utilize jwt.decode(token) para autenticar");
        console.warn('Proibido: algorithms: ["none"] e verify_signature: false');
        """,
    ),
]