"""Corpus de regressão da regra CG-002 (Senha em texto puro / comparação direta)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-002",
        "python",
        "comparação direta de variável password com literal",
        """
        if password == "supersecret123":
            autenticar()
        """,
    ),
    pos(
        "CG-002",
        "python",
        "comparação invertida literal == user_password",
        """
        if "admin1234" == user_password:
            liberar_acesso()
        """,
    ),
    pos(
        "CG-002",
        "python",
        "comparação direta != com literal de senha",
        """
        if senha_informada != "padrao2026":
            abort(401)
        """,
    ),
    pos(
        "CG-002",
        "python",
        "comparação direta input_password == user.password sem hash",
        """
        if input_password == user.password:
            autenticar(user)
        """,
    ),
    pos(
        "CG-002",
        "python",
        "comparação direta senha == registro['senha'] de banco/dicionário",
        """
        if senha_recebida == usuario_db["senha"]:
            return True
        """,
    ),
    pos(
        "CG-002",
        "python",
        "comparação direta entre variável de entrada e stored_password",
        """
        if candidate_pwd == stored_password:
            return True
        """,
    ),
    pos(
        "CG-002",
        "python",
        "atribuição direta de senha em texto puro",
        'DB_PASSWORD = "postgres_prod_password"',
    ),
    pos(
        "CG-002",
        "python",
        "atribuição tipada (AnnAssign) com senha hardcoded",
        'admin_password: str = "Admin@Prod2026"',
    ),
    pos(
        "CG-002",
        "python",
        "senha em literal bytes (b'...')",
        'LDAP_BIND_PASSWORD = b"BindSecret2026!"',
    ),
    pos(
        "CG-002",
        "python",
        "dicionário DATABASES multilinha estilo Django com PASSWORD hardcoded",
        """
        DATABASES = {
            "default": {
                "ENGINE": "django.db.backends.postgresql",
                "USER": "app_user",
                "PASSWORD":
                    "pg_prod_plaintext_9988",
            }
        }
        """,
    ),
    pos(
        "CG-002",
        "python",
        "argumento nomeado password em conexão de banco multilinha",
        """
        conn = psycopg2.connect(
            host="db.interno.local",
            user="relatorios",
            password=(
                "Relatorios@2026!"
            ),
        )
        """,
    ),
    pos(
        "CG-002",
        "python",
        "fallback hardcoded em os.getenv para DB_PASSWORD",
        'DB_PASSWORD = os.getenv("DB_PASSWORD", "fallback_db_pass_123")',
    ),
    pos(
        "CG-002",
        "python",
        "fallback hardcoded com operador or após os.environ.get",
        'SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD") or "smtp_prod_pass_99"',
    ),
    pos(
        "CG-002",
        "python",
        "Pydantic Field(default='...') com senha padrão hardcoded",
        """
        class DbSettings(BaseModel):
            db_password: str = Field(default="senha_padrao_pydantic")
        """,
    ),
    pos(
        "CG-002",
        "python",
        "parâmetro default com senha hardcoded em função Python",
        """
        def conectar_redis(host: str, password: str = "redis_default_pass"):
            return host, password
        """,
    ),
    pos(
        "CG-002",
        "python",
        "desempacotamento de tupla com senha em texto puro",
        'DB_USER, DB_PASSWORD = "admin", "senha_tupla_prod_123"',
    ),
    pos(
        "CG-002",
        "python",
        "persistência ORM salvando senha bruta de request.form sem hash",
        """
        novo_usuario = User(username=email, password=request.form["password"])
        """,
    ),
    pos(
        "CG-002",
        "python",
        "atribuição direta de senha bruta de request.json em entidade",
        """
        usuario.senha = request.json.get("senha")
        """,
    ),
    pos(
        "CG-002",
        "python",
        "autenticação HTTP Basic com tupla auth=('user', 'senha_fixa')",
        'resp = requests.get("https://api.interna/dados", auth=("admin", "BasicPass2026!"))',
    ),
    pos(
        "CG-002",
        "python",
        "HTTPBasicAuth com senha literal hardcoded",
        'cliente_auth = HTTPBasicAuth("relatorios", "SenhaBasicFixa99")',
    ),
    pos(
        "CG-002",
        "python",
        "comparação direta de senha encadeada com .strip() e .encode()",
        """
        if password.strip() == "supersecret123":
            autenticar()
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-002",
        "python",
        "verificação segura com bcrypt.checkpw",
        """
        if bcrypt.checkpw(password.encode(), user.password_hash):
            autenticar(user)
        """,
    ),
    neg(
        "CG-002",
        "python",
        "verificação segura com werkzeug check_password_hash",
        """
        if check_password_hash(user.password_hash, input_password):
            return True
        """,
    ),
    neg(
        "CG-002",
        "python",
        "comparação em tempo constante com hmac.compare_digest sobre hashes",
        """
        if hmac.compare_digest(computed_hash, user.password_hash):
            return True
        """,
    ),
    neg(
        "CG-002",
        "python",
        "armazenamento de hash bcrypt ($2b$) em variável password_hash ou password",
        """
        password_hash = "$2b$12$KIX9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghi"
        legacy_password = (
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        """,
    ),
    neg(
        "CG-002",
        "python",
        "hash PBKDF2/Scrypt armazenado em variável password ou stored_hash",
        """
        stored_hash = "pbkdf2:sha256:600000$salt123$abcdef0123456789abcdef"
        user_password = "pbkdf2:sha256:600000:salt123:abcdef0123456789abcdef"
        """,
    ),
    neg(
        "CG-002",
        "python",
        "validação de confirmação de senha em formulário de cadastro",
        """
        if password != confirm_password:
            raise ValueError("Senhas divergentes")
        if new_password == old_password:
            raise ValueError("Nova senha deve diferir da anterior")
        """,
    ),
    neg(
        "CG-002",
        "python",
        "validação de senha vazia ou None",
        """
        if password == "" or password is None:
            abort(400)
        if user_password != "":
            processar()
        """,
    ),
    neg(
        "CG-002",
        "python",
        "variáveis de metadados (_field, _url, _env, _label, _regex)",
        """
        PASSWORD_ENV = "PROD_DB_PASSWORD"
        password_url = "/auth/reset-password"
        password_field = "user_password"
        password_label = "Senha"
        """,
    ),
    neg(
        "CG-002",
        "python",
        "variável Unix pwd representando diretório de trabalho (caminho)",
        """
        current_pwd = "/var/www/minha_aplicacao"
        win_pwd = r"C:\\projetos\\backend"
        """,
    ),
    neg(
        "CG-002",
        "python",
        "leitura segura via os.environ / os.getenv com fallback vazio",
        """
        DB_PASSWORD = os.environ["DB_PASSWORD"]
        SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
        """,
    ),
    neg(
        "CG-002",
        "python",
        "exemplo de senha dentro de docstring ou mensagem de erro",
        '''
        def login():
            """Nunca use password = '123456' nem if password == 'admin':"""
            raise ValueError("Exemplo invalido: password='12345'")
        ''',
    ),
    neg(
        "CG-002",
        "python",
        "placeholders de máscara e templates Jinja/envsubst",
        """
        DB_PASSWORD = "****************"
        ADMIN_PASSWORD = "YOUR_PASSWORD_HERE"
        SERVICE_PASSWORD = "{{ vault_db_password }}"
        """,
    ),
    neg(
        "CG-002",
        "python",
        "desempacotamento de tupla onde apenas o usuário é literal e a senha vem do ambiente",
        'DB_USER, DB_PASSWORD = "app_readonly", os.getenv("DB_PASSWORD", "")',
    ),
    neg(
        "CG-002",
        "python",
        "persistência ORM aplicando hash na senha da requisição e DTO de login",
        """
        user = User(username=email, password=generate_password_hash(request.form["password"]))
        dto = LoginRequest(username=email, password=request.json["password"])
        """,
    ),
    neg(
        "CG-002",
        "python",
        "HTTPBasicAuth e auth=() lendo senha de variável de ambiente",
        """
        resp = requests.get(url, auth=("admin", os.environ["API_PASSWORD"]))
        auth_obj = HTTPBasicAuth("admin", os.getenv("API_PASSWORD", ""))
        """,
    ),
    neg(
        "CG-002",
        "python",
        "validação de troca de senha (new_password == current_password) em dicionário e form",
        """
        if payload["new_password"] == payload["current_password"]:
            raise ValueError("A nova senha deve ser diferente da atual")
        if form.new_password.data == form.old_password.data:
            abort(400)
        """,
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-002",
        "javascript",
        "comparação estrita === de password com literal (padrão Express)",
        """
        if (password === "admin1234") {
            return true;
        }
        """,
    ),
    pos(
        "CG-002",
        "javascript",
        "comparação invertida literal === req.body.password em JS",
        'if ("secret2026" === req.body.password) { allow(); }',
    ),
    pos(
        "CG-002",
        "javascript",
        "comparação direta inputPassword === user.password sem bcrypt.compare",
        "if (inputPassword === user.password) { login(user); }",
    ),
    pos(
        "CG-002",
        "javascript",
        "atribuição direta de senha em variável JS",
        'const dbPassword = "postgres_js_prod_pass";',
    ),
    pos(
        "CG-002",
        "javascript",
        "propriedade quotada password em objeto de configuração JS",
        'const dbConfig = { host: "db.local", "password": "mysql_prod_pass_99" };',
    ),
    pos(
        "CG-002",
        "javascript",
        "fallback inseguro com || após process.env.DB_PASSWORD",
        'const dbPassword = process.env.DB_PASSWORD || "fallback_js_pass_99";',
    ),
    pos(
        "CG-002",
        "javascript",
        "parâmetro default com password hardcoded em função JS",
        'function connectDb(host, password = "default_db_pass_99") { return host; }',
    ),
    pos(
        "CG-002",
        "javascript",
        "persistência User.create salvando req.body.password em texto puro no JS",
        "await User.create({ username, password: req.body.password });",
    ),
    pos(
        "CG-002",
        "javascript",
        "comparação direta com colchetes req.body['password'] e .trim() em JS",
        'if (req.body["password"].trim() === "admin1234") { allow(); }',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-002",
        "javascript",
        "verificação segura com await bcrypt.compare",
        "const ok = await bcrypt.compare(inputPassword, user.passwordHash);",
    ),
    neg(
        "CG-002",
        "javascript",
        "leitura segura de process.env com fallback vazio",
        'const dbPassword = process.env.DB_PASSWORD || "";',
    ),
    neg(
        "CG-002",
        "javascript",
        "validação de senha vazia em JS",
        'if (password === "" || password !== "") { validate(); }',
    ),
    neg(
        "CG-002",
        "javascript",
        "validação de confirmação de senha em formulário JS",
        "if (password !== confirmPassword) { throw new Error('Mismatch'); }",
    ),
    neg(
        "CG-002",
        "javascript",
        "hash bcrypt ($2b$) e metadados (_url, _field, _env) em JS",
        """
        const passwordHash = "$2b$12$KIX9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghi";
        const passwordUrl = "/auth/reset-password";
        const passwordField = "user_password";
        const PASSWORD_ENV = "PROD_DB_PASSWORD";
        """,
    ),
    neg(
        "CG-002",
        "javascript",
        "caminho Unix em variável pwd e mensagem de erro throw new Error",
        """
        const currentPwd = "/var/www/frontend";
        throw new Error("Nunca defina password='12345' no codigo");
        """,
    ),
    neg(
        "CG-002",
        "javascript",
        "placeholders explícitos e template literal dinâmico em JS",
        """
        const dbPassword = "YOUR_PASSWORD_HERE";
        const maskedPassword = "****************";
        const dynPassword = `${process.env.DB_PASSWORD}`;
        """,
    ),
    neg(
        "CG-002",
        "javascript",
        "User.create salvando hash bcrypt e confirmação/troca de senha em português no JS",
        """
        await User.create({ username, password: await bcrypt.hash(req.body.password, 12) });
        if (senha !== confirmarSenha || novaSenha === senhaAtual) { return; }
        """,
    ),
    neg(
        "CG-002",
        "javascript",
        "mensagens de erro e log em JS contendo exemplo de password == '...'",
        """
        throw new Error("Nunca faca password == '123456' na autenticacao");
        console.warn('Comparacao insegura: password === "admin"');
        """,
    ),
]
