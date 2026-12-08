"""Corpus de regressão da regra CG-011 (Gerador pseudoaleatório inseguro para token/segredo)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-011",
        "python",
        "random.randint atribuído a reset_token (paridade com bad_example)",
        """
        import random

        reset_token = str(random.randint(100000, 999999))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "random.choices em atribuição de api_key",
        """
        import random
        import string

        chars = string.ascii_letters + string.digits
        api_key = "".join(random.choices(chars, k=32))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "random.choice em generator expression para session_id",
        """
        import random

        session_id = "".join(random.choice("abcdef0123456789") for _ in range(32))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "importação direta from random import randint e choices sem prefixo random.",
        """
        from random import choices, randint

        otp = str(randint(100000, 999999))
        token = "".join(choices("abcdef0123456789", k=24))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "aliases de módulo e função (import random as rnd / getrandbits as bits)",
        """
        import random as rnd
        from random import getrandbits as bits

        nonce = hex(bits(128))
        csrf_token = str(rnd.random())
        """,
    ),
    pos(
        "CG-011",
        "python",
        "random.randbytes e random.getrandbits para secret_key e salt",
        """
        import random

        secret_key = random.randbytes(32).hex()
        salt = random.getrandbits(128).to_bytes(16, "big")
        """,
    ),
    pos(
        "CG-011",
        "python",
        "random.sample e random.randrange para temp_password e otp_code",
        """
        import random

        temp_password = "".join(random.sample("abcdefghij0123456789", 12))
        otp_code = f"{random.randrange(100000, 999999)}"
        """,
    ),
    pos(
        "CG-011",
        "python",
        "instância local de random.Random() (Mersenne Twister inseguro)",
        """
        import random

        rng = random.Random()
        auth_token = rng.randbytes(16).hex()
        """,
    ),
    pos(
        "CG-011",
        "python",
        "chamada multilinha de random.choices para auth_token",
        """
        import random
        import string

        auth_token = "".join(
            random.choices(
                string.ascii_letters + string.digits,
                k=32,
            )
        )
        """,
    ),
    pos(
        "CG-011",
        "python",
        "return direto em função geradora de token sem atribuição intermediária",
        """
        import random
        import string

        def generate_reset_token() -> str:
            return "".join(random.choices(string.ascii_letters, k=32))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "variável local intermediária retornada por função geradora de OTP",
        """
        import random

        def create_otp() -> str:
            code = random.randint(100000, 999999)
            return str(code)
        """,
    ),
    pos(
        "CG-011",
        "python",
        "variável local propagada para alvo sensível na mesma função",
        """
        import random

        def build_payload():
            raw = random.randint(100000, 999999)
            verification_code = str(raw)
            return verification_code
        """,
    ),
    pos(
        "CG-011",
        "python",
        "dicionário multilinha com chave sensível csrf_token",
        """
        import random

        payload = {
            "csrf_token": hex(random.getrandbits(128)),
        }
        """,
    ),
    pos(
        "CG-011",
        "python",
        "argumento nomeado (kwarg) sensível recebendo random.randint",
        """
        import random

        user = User(reset_token=str(random.randint(100000, 999999)))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "atribuição tipada (AnnAssign) para pin",
        """
        import random

        pin: str = str(random.randint(1000, 9999))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "atribuição em atributo e subscript de sessão",
        """
        import random

        self.session_token = str(random.random())
        session["nonce"] = hex(random.getrandbits(64))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "random.shuffle usado dentro de função geradora de senha",
        """
        import random

        def generate_password() -> str:
            chars = list("abcDEF123456!@#")
            random.shuffle(chars)
            return "".join(chars)
        """,
    ),
    pos(
        "CG-011",
        "python",
        "numpy.random utilizado para gerar salt ou nonce",
        """
        import numpy as np

        salt = np.random.bytes(16)
        nonce = int(np.random.randint(100000, 999999))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "numpy.random.default_rng() moderno usado para gerar token ou nonce",
        """
        import numpy as np

        rng = np.random.default_rng()
        reset_token = rng.bytes(16).hex()
        otp = str(rng.integers(100000, 999999))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "identificadores no plural (reset_tokens / recovery_codes) com random",
        """
        import random

        reset_tokens = [str(random.randint(100000, 999999)) for _ in range(5)]
        """,
    ),
    pos(
        "CG-011",
        "python",
        "método em classe geradora de token e chamada inline random.Random()",
        """
        import random

        class AuthService:
            def generate_token(self) -> str:
                return random.Random().randbytes(16).hex()
        """,
    ),
    pos(
        "CG-011",
        "python",
        "uuid.uuid1 previsível (MAC + timestamp) atribuído a token ou chave",
        """
        import uuid

        reset_token = str(uuid.uuid1())
        """,
    ),
    pos(
        "CG-011",
        "python",
        "função geradora de token definida dentro de bloco condicional ou função externa",
        """
        import random

        if True:
            def generate_token() -> str:
                return str(random.randint(100000, 999999))
        """,
    ),
    pos(
        "CG-011",
        "python",
        "desempacotamento de tupla atribuindo random.randint apenas ao alvo sensível",
        """
        import random

        user_id, reset_token = 42, str(random.randint(100000, 999999))
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-011",
        "python",
        "módulo secrets recomendado para tokens, OTP e senhas",
        """
        import secrets
        import string

        reset_token = secrets.token_urlsafe(32)
        api_key = secrets.token_hex(32)
        otp = str(secrets.randbelow(900000) + 100000)
        pin = "".join(secrets.choice(string.digits) for _ in range(6))
        """,
    ),
    neg(
        "CG-011",
        "python",
        "os.urandom e uuid.uuid4 para geração de nonce e session_id",
        """
        import os
        import uuid

        nonce = os.urandom(16).hex()
        session_id = str(uuid.uuid4())
        """,
    ),
    neg(
        "CG-011",
        "python",
        "random.SystemRandom é CSPRNG baseado no SO e deve ser aceito",
        """
        import random
        import string

        csprng = random.SystemRandom()
        reset_token = "".join(csprng.choices(string.ascii_letters, k=32))
        otp = str(random.SystemRandom().randint(100000, 999999))
        """,
    ),
    neg(
        "CG-011",
        "python",
        "alias de from random import SystemRandom",
        """
        from random import SystemRandom as SecureRandom

        sr = SecureRandom()
        api_key = "".join(sr.choice("abcdef0123456789") for _ in range(32))
        """,
    ),
    neg(
        "CG-011",
        "python",
        "uso estatístico comum de random (jogo, jitter, amostragem)",
        """
        import random

        dice_roll = random.randint(1, 6)
        retry_jitter = random.uniform(0.5, 2.0)
        featured = random.sample(products, 3)
        """,
    ),
    neg(
        "CG-011",
        "python",
        "função não sensível usando random.choice para UI",
        """
        import random

        def pick_banner(banners: list[str]) -> str:
            return random.choice(banners)
        """,
    ),
    neg(
        "CG-011",
        "python",
        "identificadores que contêm pin/salt/key como substring não sensível",
        """
        import random

        spin_speed = random.randint(1, 10)
        opinion_score = random.uniform(0, 5)
        mapping_idx = random.randrange(0, 100)
        salted_snack = random.choice(["pretzel", "nuts"])
        """,
    ),
    neg(
        "CG-011",
        "python",
        "metadados não sensíveis com sufixo de índice, contagem ou tempo",
        """
        import random

        token_index = random.randint(0, 10)
        session_timeout = random.randint(5, 15)
        pin_count = random.randrange(1, 5)
        key_delay = random.uniform(0.1, 0.5)
        """,
    ),
    neg(
        "CG-011",
        "python",
        "função local chamada randint sem import do módulo random",
        """
        def randint(a: int, b: int) -> int:
            return a + b

        reset_token = str(randint(100, 200))
        """,
    ),
    neg(
        "CG-011",
        "python",
        "menção a random.randint em docstring multilinha e string de erro",
        '''
        def gerar_token():
            """Nunca use reset_token = str(random.randint(100000, 999999))."""
            raise ValueError("Proibido: token = random.choice(chars)")
        ''',
    ),
    neg(
        "CG-011",
        "python",
        "metadados token_id e session_id_count não devem disparar após ajuste de session_id",
        """
        import random

        token_id = random.randint(1, 100)
        session_id_count = random.randint(1, 5)
        """,
    ),
    neg(
        "CG-011",
        "python",
        "desempacotamento de tupla com secrets no token e random apenas no jitter",
        """
        import random
        import secrets

        reset_token, retry_delay = secrets.token_urlsafe(32), random.uniform(0.1, 1.0)
        """,
    ),
    neg(
        "CG-011",
        "python",
        "reatribuição de variável local ou RNG para fonte segura limpa taint anterior",
        """
        import random
        import secrets

        def build_token() -> str:
            val = str(random.randint(1, 10))
            val = secrets.token_urlsafe(32)
            reset_token = val
            rng = random.Random()
            rng = secrets.SystemRandom()
            api_key = str(rng.randint(100000, 999999))
            return reset_token + api_key
        """,
    ),
    neg(
        "CG-011",
        "python",
        "uuid.uuid1 usado apenas para correlation_id ou request_id não sensível",
        """
        import uuid

        request_id = str(uuid.uuid1())
        trace_id = uuid.uuid1().hex
        """,
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-011",
        "javascript",
        "Math.random().toString(36) para geração de token",
        "const token = Math.random().toString(36).slice(2);",
    ),
    pos(
        "CG-011",
        "javascript",
        "Math.random() para resetToken e otp numéricos",
        """
        const resetToken = Math.floor(100000 + Math.random() * 900000);
        const otp = String(Math.floor(Math.random() * 1000000));
        """,
    ),
    pos(
        "CG-011",
        "javascript",
        "Math.random() em apiKey, sessionId, nonce e salt",
        """
        const apiKey = Array.from({ length: 32 }, () => Math.random().toString(16)[2]).join("");
        const sessionId = "sess_" + Math.floor(Math.random() * 1e9);
        const nonce = Math.random().toString(16).slice(2);
        const salt = Math.random().toString(16).substring(2);
        """,
    ),
    pos(
        "CG-011",
        "javascript",
        "Math.random() em csrfToken, verificationCode e tempPassword",
        """
        const csrfToken = Math.random().toString(16).slice(2);
        const verificationCode = Math.floor(1000 + Math.random() * 9000);
        const tempPassword = Math.random().toString(16).slice(2, 10);
        """,
    ),
    pos(
        "CG-011",
        "javascript",
        "propriedade de objeto com chave sensível recebendo Math.random()",
        'const session = { csrf_token: Math.random().toString(16).slice(2) };',
    ),
    pos(
        "CG-011",
        "javascript",
        "arrow function em uma linha com nome sensível usando Math.random()",
        "const generateToken = () => Math.random().toString(16).slice(2);",
    ),
    pos(
        "CG-011",
        "javascript",
        "atribuição em propriedade de requisição req.session.csrf",
        "req.session.csrf = Math.random().toString(16).slice(2);",
    ),
    pos(
        "CG-011",
        "javascript",
        "return Math.random().toString(16) em função geradora multilinha",
        """
        function generateToken() {
          return Math.random().toString(16).slice(2);
        }
        """,
    ),
    pos(
        "CG-011",
        "javascript",
        "regex literal com aspa escapada antes de Math.random() na mesma linha",
        r'const re = /foo\"bar/; const token = Math.random().toString(36).slice(2);',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-011",
        "javascript",
        "crypto.randomBytes, randomUUID e randomInt no Node.js",
        """
        const token = crypto.randomBytes(32).toString("hex");
        const sessionId = crypto.randomUUID();
        const otp = crypto.randomInt(100000, 999999);
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "Web Crypto API crypto.getRandomValues",
        """
        const bytes = new Uint8Array(32);
        crypto.getRandomValues(bytes);
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "uso comum de Math.random() para jitter, cor e sorteio de UI",
        """
        const delay = Math.floor(Math.random() * 1000);
        const color = colors[Math.floor(Math.random() * colors.length)];
        const index = Math.floor(Math.random() * items.length);
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "identificadores com substring pin/salt não sensíveis em JS",
        """
        const spinAngle = Math.random() * 360;
        const opinionScore = Math.random() * 5;
        const saltedRatio = Math.random();
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "metadados numéricos não sensíveis com sufixo de tempo ou índice em JS",
        """
        const tokenDelay = Math.random() * 500;
        const sessionTimeout = Math.floor(Math.random() * 60);
        const pinIndex = Math.floor(Math.random() * 10);
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "mensagens de erro e log mencionando Math.random() em strings literais",
        """
        throw new Error("Nao use Math.random().toString(36) para tokens");
        console.warn('Substitua token = Math.random() por crypto.randomBytes');
        """,
    ),
    neg(
        "CG-011",
        "javascript",
        "variável com nome sensível recebendo string de erro mencionando Math.random()",
        """
        const tokenError = "Nao use Math.random() para gerar tokens";
        const secretMessage = 'Substitua Math.random() por crypto.randomBytes';
        """,
    ),
]