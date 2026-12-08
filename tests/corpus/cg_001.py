"""Corpus de regressão (positivos e negativos) da regra CG-001 (Segredo hardcoded)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-001",
        "python",
        "atribuição direta com prefixo sk-",
        'API_KEY = "sk-1234567890abcdef12345678"',
    ),
    pos(
        "CG-001",
        "python",
        "variável SECRET_KEY com segredo literal",
        'SECRET_KEY = "segredo-super-exposto-12345"',
    ),
    pos(
        "CG-001",
        "python",
        "AWS Access Key ID hardcoded em constante",
        'AWS_ACCESS_ID = "AKIAIOSFODNN7EXAMPLE"',
    ),
    pos(
        "CG-001",
        "python",
        "chave quotada em dicionário multilinha",
        """
        CONFIG = {
            "client_secret":
                "segredo-oauth-producao-99887766",
        }
        """,
    ),
    pos(
        "CG-001",
        "python",
        "argumento nomeado api_key em chamada multilinha",
        """
        client = MeuSDK(
            timeout=10,
            api_key=(
                "chave-privada-producao-12345678"
            ),
        )
        """,
    ),
    pos(
        "CG-001",
        "python",
        "token Bearer hardcoded com espaço",
        'AUTH_TOKEN = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"',
    ),
    pos(
        "CG-001",
        "python",
        "refresh_token literal hardcoded",
        'refresh_token = "rt_prod_9988776655443322"',
    ),
    pos(
        "CG-001",
        "python",
        "atribuição tipada (AnnAssign) com segredo literal",
        'api_key: str = "chave-tipada-secreta-123456"',
    ),
    pos(
        "CG-001",
        "python",
        "fallback hardcoded em os.getenv com valor secreto real",
        'SECRET_KEY = os.getenv("SECRET_KEY", "segredo-fallback-producao-998877")',
    ),
    pos(
        "CG-001",
        "python",
        "fallback hardcoded via operador or após os.environ.get",
        'API_KEY = os.environ.get("API_KEY") or "chave-fallback-or-prod-123456"',
    ),
    pos(
        "CG-001",
        "python",
        "valor default secreto em parâmetro de função",
        """
        def conectar_servico(url: str, api_key: str = "chave-default-param-99887766"):
            return url, api_key
        """,
    ),
    pos(
        "CG-001",
        "python",
        "valor default secreto em parâmetro keyword-only",
        """
        async def assinar_payload(dados: bytes, *, signing_key: str = "segredo-kwonly-prod-112233"):
            return dados
        """,
    ),
    pos(
        "CG-001",
        "python",
        "bloco PEM de chave privada RSA hardcoded em constante multilinha",
        '''
        SERVER_PEM = """-----BEGIN RSA PRIVATE KEY-----
        MIIEpAIBAAKCAQEA75X9fakeKeyMaterialForTestingOnly9988776655
        -----END RSA PRIVATE KEY-----"""
        ''',
    ),
    pos(
        "CG-001",
        "python",
        "cabeçalho HTTP Authorization Bearer fixo em dicionário",
        """
        HEADERS = {
            "Accept": "application/json",
            "Authorization": "Bearer tok_live_9988776655443322",
        }
        """,
    ),
    pos(
        "CG-001",
        "python",
        "cabeçalho HTTP X-API-Key fixo em dicionário",
        'requests_headers = {"X-API-Key": "chave-integracao-parceiro-9988"}',
    ),
    pos(
        "CG-001",
        "python",
        "URI de conexão de banco com credencial hardcoded",
        'DATABASE_URL = "postgresql://app_admin:Pr0dDbS3cret99!@db.interno.local:5432/prod"',
    ),
    pos(
        "CG-001",
        "python",
        "token JWT assinado completo (3 segmentos) hardcoded",
        (
            'SERVICE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
            'eyJzdWIiOiJhZG1pbiJ9.'
            'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"'
        ),
    ),
    pos(
        "CG-001",
        "python",
        "configuração Flask via subscript app.config['SECRET_KEY']",
        'app.config["SECRET_KEY"] = "flask-prod-secret-9988776655"',
    ),
    pos(
        "CG-001",
        "python",
        "segredo em bytes literal (b'...') para assinatura HMAC",
        'SIGNING_KEY = b"segredo-hmac-bytes-prod-998877"',
    ),
    pos(
        "CG-001",
        "python",
        "Pydantic Field(default='...') com api_key hardcoded",
        """
        class Settings(BaseModel):
            api_key: str = Field(default="chave-pydantic-prod-998877")
        """,
    ),
    pos(
        "CG-001",
        "python",
        "os.environ.setdefault com SECRET_KEY hardcoded",
        'os.environ.setdefault("SECRET_KEY", "segredo-wsgi-default-998877")',
    ),
    pos(
        "CG-001",
        "python",
        "desempacotamento de tupla com API_KEY hardcoded",
        'API_KEY, TIMEOUT = "chave-tupla-producao-998877", 30',
    ),
    pos(
        "CG-001",
        "python",
        "chave Stripe com underscore (sk_test_) em identificador neutro",
        'GATEWAY_CRED = "sk_test_51N998877665544332211aabbcc"',
    ),
    pos(
        "CG-001",
        "python",
        "token GitLab (glpat-) e PyPI (pypi-) em identificadores neutros",
        'REPO_AUTH = "glpat-99887766554433221100aabb"',
    ),
    pos(
        "CG-001",
        "python",
        "chave SendGrid (SG.) hardcoded em constante",
        'MAIL_KEY = "SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnop"',
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-001",
        "python",
        "leitura segura via os.environ",
        'API_KEY = os.environ["API_KEY"]',
    ),
    neg(
        "CG-001",
        "python",
        "leitura via os.getenv com fallback vazio",
        'SECRET_KEY = os.getenv("SECRET_KEY", "")',
    ),
    neg(
        "CG-001",
        "python",
        "exemplo de api_key dentro de docstring multilinha",
        '''
        def conectar():
            """
            Exemplo de configuração:
            api_key = "chave_exemplo_documentacao_123"
            """
            return True
        ''',
    ),
    neg(
        "CG-001",
        "python",
        "texto explicativo dentro de exceção ValueError",
        '''raise ValueError("Formato invalido: esperado secret_key='1234567890'")''',
    ),
    neg(
        "CG-001",
        "python",
        "placeholder explícito YOUR_API_KEY_HERE",
        'API_KEY = "YOUR_API_KEY_HERE"',
    ),
    neg(
        "CG-001",
        "python",
        "placeholder changeme",
        'SECRET_KEY = "changeme12345"',
    ),
    neg(
        "CG-001",
        "python",
        "valor mascarado apenas com asteriscos",
        'SECRET_KEY = "****************"',
    ),
    neg(
        "CG-001",
        "python",
        "constante que define apenas o nome da variável de ambiente",
        'API_KEY_ENV = "PROD_OPENAI_API_KEY"',
    ),
    neg(
        "CG-001",
        "python",
        "constante que define apenas nome de cabeçalho HTTP",
        'SECRET_HEADER = "X-Webhook-Secret"',
    ),
    neg(
        "CG-001",
        "python",
        "URL pública de endpoint OAuth sem credenciais",
        'ACCESS_TOKEN_ENDPOINT = "https://auth.exemplo.com.br/oauth2/token"',
    ),
    neg(
        "CG-001",
        "python",
        "ARN do AWS Secrets Manager (referência segura a cofre)",
        'CLIENT_SECRET_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api"',
    ),
    neg(
        "CG-001",
        "python",
        "caminho de arquivo de chave privada no sistema de arquivos",
        'PRIVATE_KEY = "/run/secrets/jwt_private_key.pem"',
    ),
    neg(
        "CG-001",
        "python",
        "mapeamento declarativo de nomes de campos em snake_case",
        'FIELD_MAP = {"api_key": "user_api_key", "refresh_token": "oauth_refresh_token"}',
    ),
    neg(
        "CG-001",
        "python",
        "template Jinja/Ansible sem segredo real",
        'API_KEY = "{{ vault_openai_api_key }}"',
    ),
    neg(
        "CG-001",
        "python",
        "os.getenv com fallback None ou placeholder",
        """
        API_KEY = os.getenv("API_KEY", None)
        SECRET_KEY = os.getenv("SECRET_KEY", "YOUR_SECRET_HERE")
        """,
    ),
    neg(
        "CG-001",
        "python",
        "URI de banco local sem senha embutida",
        'DATABASE_URL = "postgresql://localhost:5432/app_dev"',
    ),
    neg(
        "CG-001",
        "python",
        "Authorization com f-string interpolando token dinâmico",
        'headers = {"Authorization": f"Bearer {user_token}"}',
    ),
    neg(
        "CG-001",
        "python",
        "Pydantic Field sem default secreto (apenas metadados description/alias)",
        """
        class Settings(BaseModel):
            api_key: str = Field(default="", alias="X-API-Key", description="Chave do cliente")
        """,
    ),
    neg(
        "CG-001",
        "python",
        "desempacotamento de tupla onde apenas o elemento não sensível tem literal",
        'API_KEY, SERVICE_LABEL = os.getenv("API_KEY", ""), "servico-pagamentos-v2"',
    ),
    neg(
        "CG-001",
        "python",
        "caminho Windows (.p8) para arquivo de chave privada no disco",
        r'PRIVATE_KEY = r"C:\certs\apple_auth_key.p8"',
    ),
    neg(
        "CG-001",
        "python",
        "máscara de documentação com prefixo sk- seguido apenas de x repetido",
        'API_KEY = "sk-xxxxxxxxxxxxxxxxxxxx"',
    ),
    neg(
        "CG-001",
        "python",
        "os.environ.setdefault para variável não sensível DJANGO_SETTINGS_MODULE",
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "meu_projeto.settings.prod")',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-001",
        "javascript",
        "const CLIENT_SECRET hardcoded",
        'const CLIENT_SECRET = "secret-token-xyz-987654321";',
    ),
    pos(
        "CG-001",
        "javascript",
        "token GitHub ghp_ hardcoded",
        'const gh = "ghp_1234567890abcdefghijklmnopqrstuv";',
    ),
    pos(
        "CG-001",
        "javascript",
        "propriedade quotada api_key em objeto literal",
        'const cfg = { "api_key": "chave-secreta-js-12345678" };',
    ),
    pos(
        "CG-001",
        "javascript",
        "token Bearer hardcoded com espaço em JS",
        'const authToken = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";',
    ),
    pos(
        "CG-001",
        "javascript",
        "refreshToken literal hardcoded em JS",
        'const refreshToken = "rt_live_abcdef1234567890";',
    ),
    pos(
        "CG-001",
        "javascript",
        "fallback hardcoded com operador || após process.env",
        'const SECRET_KEY = process.env.SECRET_KEY || "segredo-fallback-js-99887766";',
    ),
    pos(
        "CG-001",
        "javascript",
        "fallback hardcoded com nullish coalescing (??) após process.env",
        'const apiKey = process.env.API_KEY ?? "chave-fallback-nullish-998877";',
    ),
    pos(
        "CG-001",
        "javascript",
        "parâmetro default com apiKey hardcoded em função JS",
        'function criarCliente(apiKey = "chave-default-func-js-998877") { return apiKey; }',
    ),
    pos(
        "CG-001",
        "javascript",
        "cabeçalhos HTTP Authorization Bearer e X-API-Key fixos em JS",
        'const headers = { "X-API-Key": "chave-header-js-99887766" };',
    ),
    pos(
        "CG-001",
        "javascript",
        "cabeçalho Authorization Bearer literal em objeto JS",
        'const auth = { Authorization: "Bearer tok_js_live_998877665544" };',
    ),
    pos(
        "CG-001",
        "javascript",
        "URI MongoDB com credencial hardcoded em JS",
        'const mongoUri = "mongodb+srv://svc_app:M0ngoPr0d9988!@cluster0.exemplo.net/prod";',
    ),
    pos(
        "CG-001",
        "javascript",
        "token JWT assinado completo (3 segmentos) em JS",
        (
            'const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
            'eyJzdWIiOiJ1c2VyMSJ9.'
            'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";'
        ),
    ),
    pos(
        "CG-001",
        "javascript",
        "template literal estático (crases sem interpolação) com apiKey",
        "const apiKey = `chave-estatica-em-crases-998877`;",
    ),
    pos(
        "CG-001",
        "javascript",
        "headers.set com X-API-Key hardcoded em JS",
        'headers.set("X-API-Key", "chave-fetch-header-99887766");',
    ),
    pos(
        "CG-001",
        "javascript",
        "res.setHeader com Authorization Bearer hardcoded em JS",
        'res.setHeader("Authorization", "Bearer tok_express_header_998877");',
    ),
    pos(
        "CG-001",
        "javascript",
        "tokens de ecossistema npm_ e glpat- em JS",
        'const registryAuth = "npm_1234567890abcdefghijklmnopqrstuv";',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-001",
        "javascript",
        "leitura segura de process.env com fallback vazio",
        'const CLIENT_SECRET = process.env.CLIENT_SECRET || "";',
    ),
    neg(
        "CG-001",
        "javascript",
        "template literal interpolando variável dinâmica",
        "const authToken = `${process.env.AUTH_TOKEN}`;",
    ),
    neg(
        "CG-001",
        "javascript",
        "placeholder explícito YOUR_API_KEY_HERE em JS",
        'const apiKey = "YOUR_API_KEY_HERE";',
    ),
    neg(
        "CG-001",
        "javascript",
        "nome de cabeçalho HTTP X-Webhook-Secret em JS",
        'const SECRET_HEADER = "X-Webhook-Secret";',
    ),
    neg(
        "CG-001",
        "javascript",
        "mensagem de erro literal em throw new Error",
        '''throw new Error("Informe api_key='1234567890' na configuracao");''',
    ),
    neg(
        "CG-001",
        "javascript",
        "comparação estrita === com identificador api_key em JS",
        'const isDisabled = api_key === "disabled_mode_123";\napi_key !== "legacy_mode_456";',
    ),
    neg(
        "CG-001",
        "javascript",
        "URL pública de endpoint OAuth em JS",
        'const accessTokenEndpoint = "https://auth.exemplo.com/oauth2/token";',
    ),
    neg(
        "CG-001",
        "javascript",
        "ARN do AWS Secrets Manager em JS",
        'const clientSecretArn = "arn:aws:secretsmanager:sa-east-1:123456789012:secret:prod/key";',
    ),
    neg(
        "CG-001",
        "javascript",
        "caminho de arquivo PEM no disco em JS",
        'const privateKey = "/etc/ssl/private/server.key";',
    ),
    neg(
        "CG-001",
        "javascript",
        "URI de banco local sem senha ou com variável interpolada em JS",
        'const dbUrl = "postgresql://localhost:5432/app_dev";',
    ),
    neg(
        "CG-001",
        "javascript",
        "template literal com prefixo longo mas interpolando variável dinâmica",
        "const apiKey = `prefixo-dinamico-${process.env.API_KEY}`;",
    ),
    neg(
        "CG-001",
        "javascript",
        "headers.set e res.setHeader com valores dinâmicos ou não sensíveis",
        """
        headers.set("Content-Type", "application/json");
        headers.set("X-API-Key", userProvidedKey);
        res.setHeader("Authorization", `Bearer ${accessToken}`);
        """,
    ),
    neg(
        "CG-001",
        "javascript",
        "caminho Windows (.p8) e máscara sk-xxxx em JS",
        """
        const privateKey = "C:\\\\certs\\\\apple_auth_key.p8";
        const sample = "sk-xxxxxxxxxxxxxxxxxxxx";
        """,
    ),
]
