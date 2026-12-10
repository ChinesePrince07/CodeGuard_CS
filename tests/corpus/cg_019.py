"""Corpus de regressão da regra CG-019 (Registro de dado sensível em logs/console)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-019",
        "python",
        "logger.info com f-string expondo password (paridade com bad_example)",
        """
        logger.info(f"Tentativa de login de {email} com senha {password}")
        """,
    ),
    pos(
        "CG-019",
        "python",
        "print exibindo senha, api_key ou access_token",
        """
        print("Credencial:", user_senha)
        print(f"Token atual: {access_token}")
        """,
    ),
    pos(
        "CG-019",
        "python",
        "logging.getLogger(__name__) encadeado e alias de módulo logging",
        """
        import logging as lg

        logging.getLogger(__name__).debug("Auth com %s", api_key)
        lg.error("Falha usando %s", secret_key)
        """,
    ),
    pos(
        "CG-019",
        "python",
        "app.logger expondo atributos sensíveis (client_secret, private_key, refresh_token)",
        """
        app.logger.warning("Conectando com %s", cfg.client_secret)
        logger.debug("Chave: %s", creds.private_key)
        logger.info("Renovando: %s", session.refresh_token)
        """,
    ),
    pos(
        "CG-019",
        "python",
        "acesso via subscript ou .get() a chaves sensíveis e header Authorization",
        """
        logger.info("Payload: %s", data["password"])
        logger.debug("Header: %s", request.headers.get("Authorization"))
        print(payload.get("api_key"))
        """,
    ),
    pos(
        "CG-019",
        "python",
        "log estruturado (extra={...} e kwargs) com valor dinâmico para campo sensível",
        """
        logger.info("login", extra={"password": raw_input})
        struct_log.debug("auth", api_key=valor)
        """,
    ),
    pos(
        "CG-019",
        "python",
        "chamada multilinha de logger expondo session_token / bearer_token / passphrase",
        """
        logger.info(
            "Sessão iniciada para %s com token %s",
            user_id,
            bearer_token,
        )
        """,
    ),
    pos(
        "CG-019",
        "python",
        "loguru/structlog encadeado via logger.bind(...).info ou logger.opt(...).error",
        """
        logger.bind(user_id=uid).info("Autenticando com %s", password)
        logger.opt(exception=True).error("Chave inválida: %s", api_key)
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-019",
        "python",
        "logger.info apenas com user_id (paridade com good_example)",
        """
        logger.info("Tentativa de login recebida para user_id=%s", user_id)
        """,
    ),
    neg(
        "CG-019",
        "python",
        "texto literal mencionando senha, password, api_key ou token sem variável sensível",
        """
        logger.warning("Senha incorreta ou access_token expirado para o usuário")
        print("Configure a variável API_KEY antes de iniciar")
        """,
    ),
    neg(
        "CG-019",
        "python",
        "metadados e hashes não sensíveis (password_hash, api_key_id, has_password, token_ttl)",
        """
        logger.info("Hash armazenado: %s", password_hash)
        logger.debug("Chave ID=%s, ativa=%s", api_key_id, has_password)
        logger.info("Política: min=%d, ttl=%d", password_length, token_ttl)
        """,
    ),
    neg(
        "CG-019",
        "python",
        "uso seguro de len(), bool() ou funções de mascaramento/redação no log",
        """
        logger.debug("Tamanho da senha informada: %d", len(password))
        logger.info("Possui api_key: %s", bool(api_key))
        logger.info("Token mascarado: %s", redact(access_token))
        """,
    ),
    neg(
        "CG-019",
        "python",
        "log estruturado com campo sensível explicitamente mascarado com literal",
        """
        logger.info("login", extra={"password": "***", "user_id": user_id})
        """,
    ),
    neg(
        "CG-019",
        "python",
        "funções não relacionadas a log recebendo password ou access_token",
        """
        ok = authenticate(email, password)
        digest = hash_password(password)
        """,
    ),
    neg(
        "CG-019",
        "python",
        "menção a logger.info(password) e print(api_key) em docstring e string de erro",
        '''
        def auditar_logs():
            """Nunca execute logger.info(password) ou print(api_key)."""
            raise RuntimeError("Proibido: logger.info(password)")
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-019",
        "javascript",
        "console.log/debug com password ou user.passwd como primeiro argumento",
        """
        console.log(password);
        console.debug(user.passwd);
        """,
    ),
    pos(
        "CG-019",
        "javascript",
        "console.error/warn com apiKey e accessToken via vírgula ou concatenação '+'",
        """
        console.error("Falha de auth:", apiKey);
        console.warn("Token: " + accessToken);
        """,
    ),
    pos(
        "CG-019",
        "javascript",
        "console.info com template string interpolando senha ou jwtToken",
        "console.info(`Login com senha ${req.body.senha}`);",
    ),
    pos(
        "CG-019",
        "javascript",
        "logger/req.log expondo clientSecret, refreshToken ou privateKey",
        """
        logger.info("OAuth secret:", clientSecret);
        req.log.debug(`Refresh: ${refreshToken}`);
        """,
    ),
    pos(
        "CG-019",
        "javascript",
        "log estruturado com objeto contendo password ou apiKey",
        """
        console.log({ userId, password });
        logger.info({ env, apiKey });
        """,
    ),
    pos(
        "CG-019",
        "javascript",
        "log expondo cabeçalho req.headers.authorization",
        "logger.debug('Auth:', req.headers.authorization);",
    ),
    pos(
        "CG-019",
        "javascript",
        "req.headers['authorization'] via colchetes e regex com aspa escapada na linha",
        r"""
        logger.info("Auth:", req.headers["authorization"]);
        const re = /foo\"bar/; console.log(password);
        """,
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-019",
        "javascript",
        "console.log e logger registrando apenas identificadores não sensíveis",
        """
        console.log("Login realizado para userId:", userId);
        logger.info({ userId, requestId, status: "ok" });
        """,
    ),
    neg(
        "CG-019",
        "javascript",
        "prosa literal mencionando password, senha, apiKey ou accessToken",
        """
        console.warn("Senha invalida ou access_token expirado");
        logger.error("Falha ao validar password do usuario");
        """,
    ),
    neg(
        "CG-019",
        "javascript",
        "metadados e hashes não sensíveis (passwordHash, apiKeyId, hasPassword)",
        """
        console.log(passwordHash);
        logger.info("Key ID:", apiKeyId);
        console.debug({ hasPassword, tokenTtl });
        """,
    ),
    neg(
        "CG-019",
        "javascript",
        "funções que não são de log recebendo password ou accessToken",
        """
        const valid = verifyPassword(password, storedHash);
        await saveSession(userId, accessToken);
        """,
    ),
    neg(
        "CG-019",
        "javascript",
        "mensagens de erro e log mencionando console.log(password) como texto literal",
        """
        throw new Error("Nao use console.log(password) em producao");
        console.warn("Evite logger.info({ apiKey }) nos logs");
        """,
    ),
]