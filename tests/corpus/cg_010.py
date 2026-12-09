"""Corpus de regressão da regra CG-010 (Verificação de certificado TLS/SSL desabilitada)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-010",
        "python",
        "requests.get com verify=False (paridade com bad_example)",
        """
        import requests

        resp = requests.get("https://api.interna.local/dados", verify=False)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "requests multilinha com outros verbos HTTP (post, put, delete, head, options, request)",
        """
        import requests

        resp = requests.post(
            "https://api.interna.local/pagamentos",
            json={"valor": 100},
            timeout=10,
            verify=False,
        )
        """,
    ),
    pos(
        "CG-010",
        "python",
        "aliases de importação de requests (import requests as req / from requests import get)",
        """
        import requests as req
        from requests import head as http_head

        a = req.put("https://api.local/item", verify=False)
        b = http_head("https://api.local/health", verify=False)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "requests.Session com session.verify = False",
        """
        import requests

        session = requests.Session()
        session.verify = False
        resp = session.get("https://api.local/dados")
        """,
    ),
    pos(
        "CG-010",
        "python",
        "requests.Session em context manager with chamando .get(..., verify=False)",
        """
        import requests

        with requests.Session() as client:
            resp = client.get("https://api.local/dados", verify=False)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "requests recebendo verify=False via variável local no mesmo escopo",
        """
        import requests

        def fetch(url: str):
            verify_tls = False
            return requests.get(url, verify=verify_tls)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "httpx funções de módulo e Client/AsyncClient com verify=False (inclusive multilinha)",
        """
        import httpx

        r = httpx.get("https://api.local/v1", verify=False)
        client = httpx.AsyncClient(
            timeout=30.0,
            verify=False,
        )
        """,
    ),
    pos(
        "CG-010",
        "python",
        "alias de httpx.Client e httpx.request com verify=False",
        """
        from httpx import Client as HttpClient

        with HttpClient(verify=False) as http:
            http.get("https://api.local/dados")
        """,
    ),
    pos(
        "CG-010",
        "python",
        "aiohttp TCPConnector com ssl=False",
        """
        import aiohttp

        connector = aiohttp.TCPConnector(ssl=False)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "aiohttp TCPConnector legado com verify_ssl=False",
        """
        import aiohttp

        connector = aiohttp.TCPConnector(verify_ssl=False)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "aiohttp ClientSession em context manager passando ssl=False na requisição",
        """
        import aiohttp

        async def fetch(url: str):
            async with aiohttp.ClientSession() as session:
                async with session.get(url, ssl=False) as resp:
                    return await resp.text()
        """,
    ),
    pos(
        "CG-010",
        "python",
        "urllib3 PoolManager e HTTPSConnectionPool com cert_reqs CERT_NONE",
        """
        import ssl
        import urllib3

        http1 = urllib3.PoolManager(cert_reqs="CERT_NONE")
        http2 = urllib3.HTTPSConnectionPool("api.local", cert_reqs=ssl.CERT_NONE)
        """,
    ),
    pos(
        "CG-010",
        "python",
        "ssl._create_unverified_context chamado diretamente ou via alias",
        """
        import ssl
        from ssl import _create_unverified_context as unverified_ctx

        ctx1 = ssl._create_unverified_context()
        ctx2 = unverified_ctx()
        """,
    ),
    pos(
        "CG-010",
        "python",
        "sobrescrita global de ssl._create_default_https_context para contexto não verificado",
        """
        import ssl

        ssl._create_default_https_context = ssl._create_unverified_context
        """,
    ),
    pos(
        "CG-010",
        "python",
        "ssl.SSLContext desabilitando verificação via ctx.verify_mode = ssl.CERT_NONE",
        """
        import ssl

        ctx = ssl.create_default_context()
        ctx.verify_mode = ssl.CERT_NONE
        """,
    ),
    pos(
        "CG-010",
        "python",
        "ssl.SSLContext desabilitando validação de hostname via ctx.check_hostname = False",
        """
        import ssl

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        """,
    ),
    pos(
        "CG-010",
        "python",
        "chamada inline requests.Session().get(verify=False) e self.session.verify = False",
        """
        import httpx
        import requests

        requests.Session().get("https://api.local/v1", verify=False)
        httpx.Client().post("https://api.local/v2", verify=False)

        class ApiClient:
            def __init__(self):
                self.session = requests.Session()
                self.session.verify = False
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-010",
        "python",
        "requests.get com CA bundle customizado (paridade com good_example) ou verify=True",
        """
        import requests

        r1 = requests.get("https://api.interna.local/dados", verify="/etc/ssl/certs/ca-interna.pem")
        r2 = requests.get("https://api.interna.local/dados", verify=True)
        r3 = requests.post("https://api.interna.local/dados", json={"ok": True})
        """,
    ),
    neg(
        "CG-010",
        "python",
        "requests.Session e httpx.Client com verificação TLS ativa",
        """
        import httpx
        import requests

        s = requests.Session()
        s.verify = "/etc/ssl/certs/ca-bundle.crt"
        s.get("https://api.local/dados")

        with httpx.Client(verify=True) as client:
            client.get("https://api.local/dados")
        """,
    ),
    neg(
        "CG-010",
        "python",
        "aiohttp, urllib3 e ssl.create_default_context com validação ativa",
        """
        import ssl
        import aiohttp
        import urllib3

        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        conn = aiohttp.TCPConnector(ssl=ctx)
        pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED")
        """,
    ),
    neg(
        "CG-010",
        "python",
        "jwt.decode com verify=False pertence à CG-017 e não deve disparar CG-010",
        """
        import jwt

        payload = jwt.decode(token, verify=False)
        """,
    ),
    neg(
        "CG-010",
        "python",
        "funções e objetos não-HTTP/TLS recebendo verify=False ou ssl=False",
        """
        result = process_order(order, verify=False)
        parsed = signature_tool.check(data, verify=False)
        cfg = {"ssl": False}
        """,
    ),
    neg(
        "CG-010",
        "python",
        "menção a verify=False e _create_unverified_context em docstring e string de erro",
        '''
        def call_api():
            """Nunca use requests.get(url, verify=False) nem ssl._create_unverified_context()."""
            raise RuntimeError("Proibido: requests.get(url, verify=False)")
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-010",
        "javascript",
        "https.Agent com rejectUnauthorized: false (Node.js / axios)",
        "const agent = new https.Agent({ rejectUnauthorized: false });",
    ),
    pos(
        "CG-010",
        "javascript",
        "tls.connect e configuração SSL de cliente/banco com rejectUnauthorized: false",
        "const pool = new Pool({ ssl: { rejectUnauthorized: false } });",
    ),
    pos(
        "CG-010",
        "javascript",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0' (ponto, aspas simples ou duplas)",
        """
        process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
        process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
        """,
    ),
    pos(
        "CG-010",
        "javascript",
        "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0' via notação de colchetes",
        'process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";',
    ),
    pos(
        "CG-010",
        "javascript",
        "atribuição direta NODE_TLS_REJECT_UNAUTHORIZED = 0 sem aspas",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;",
    ),
    pos(
        "CG-010",
        "javascript",
        "opção strictSSL: false em clientes HTTP Node.js",
        "const req = request({ url: endpoint, strictSSL: false });",
    ),
    pos(
        "CG-010",
        "javascript",
        "regex literal com aspa escapada antes de rejectUnauthorized: false",
        r'const re = /foo\"bar/; const agent = new https.Agent({ rejectUnauthorized: false });',
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-010",
        "javascript",
        "https.Agent, tls.connect e strictSSL com verificação TLS ativa",
        """
        const agent = new https.Agent({ rejectUnauthorized: true });
        const req = request({ url: endpoint, strictSSL: true });
        """,
    ),
    neg(
        "CG-010",
        "javascript",
        "NODE_TLS_REJECT_UNAUTHORIZED = '1' e comparação condicional sem atribuição",
        """
        process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
        if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
            logger.warn("TLS desabilitado no ambiente");
        }
        """,
    ),
    neg(
        "CG-010",
        "javascript",
        "chamadas HTTP padrão com fetch e axios sem desabilitar TLS",
        """
        const res = await fetch("https://api.exemplo.com/dados");
        const data = await axios.get("https://api.exemplo.com/items");
        """,
    ),
    neg(
        "CG-010",
        "javascript",
        "mensagens de erro e log mencionando rejectUnauthorized ou NODE_TLS_REJECT_UNAUTHORIZED",
        """
        throw new Error("Nao utilize rejectUnauthorized: false em producao");
        console.warn('Proibido: NODE_TLS_REJECT_UNAUTHORIZED = "0"');
        """,
    ),
]