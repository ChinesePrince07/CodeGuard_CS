"""Corpus de regressão da regra CG-022 (Dependência sem versão fixada ou vulnerável)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- CONFIG / PYTHON: POSITIVOS ----------------
    pos(
        "CG-022",
        "config",
        "pyyaml==5.3 vulnerável em requirements.txt (paridade com bad_example)",
        "pyyaml==5.3",
    ),
    pos(
        "CG-022",
        "config",
        "versão vulnerável com espaços ao redor de == (pyyaml == 5.3.1)",
        "PyYAML == 5.3.1",
    ),
    pos(
        "CG-022",
        "config",
        "operadores de faixa aberta em requirements.txt (>=, >, ~=, !=, <, <=)",
        """
        flask>=2.3.0
        requests~=2.31.0
        django!=4.0.0
        werkzeug<3.0
        """,
    ),
    pos(
        "CG-022",
        "config",
        "dependência com extras e versão não fixada (uvicorn[standard]>=0.20)",
        "uvicorn[standard]>=0.20.0",
    ),
    pos(
        "CG-022",
        "config",
        "pinning parcial com wildcard em requirements.txt (flask==2.*)",
        "flask==2.*",
    ),
    pos(
        "CG-022",
        "config",
        "pacotes conhecidos sem versão com maiúsculas ou comentário inline",
        """
        PyYAML
        Flask  # framework web
        fastapi
        """,
    ),
    pos(
        "CG-022",
        "config",
        "dependência Git/VCS sem commit SHA fixado (branch flutuante ou sem ref)",
        """
        git+https://github.com/org/lib-interna.git@main
        """,
    ),
    pos(
        "CG-022",
        "config",
        "pyproject.toml com dependência em faixa aberta dentro de dependencies",
        """
        [project]
        name = "api-pagamentos"
        dependencies = [
            "flask>=2.3.0",
            "requests~=2.31",
        ]
        """,
    ),
    pos(
        "CG-022",
        "config",
        "versões Python sabidamente vulneráveis (Flask 0.x, Django 2.2, requests 2.19, PyJWT)",
        """
        flask==0.12.2
        django==2.2.10
        requests==2.19.1
        jinja2==2.10.1
        pyjwt==1.7.1
        """,
    ),
    # ---------------- CONFIG / NODE.JS: POSITIVOS ----------------
    pos(
        "CG-022",
        "config",
        "package.json com versão curinga '*' ou 'latest' (inclusive pacote com escopo)",
        """
        {
          "dependencies": {
            "express": "latest",
            "@types/node": "*"
          }
        }
        """,
    ),
    pos(
        "CG-022",
        "config",
        "package.json com faixa aberta (>=, >) ou wildcard 1.x em dependência",
        """
        {
          "dependencies": {
            "express": ">=4.18.0",
            "axios": "1.x"
          }
        }
        """,
    ),
    pos(
        "CG-022",
        "config",
        "package.json com lodash vulnerável (<= 4.17.20)",
        """
        {
          "dependencies": {
            "lodash": "^4.17.20"
          }
        }
        """,
    ),
    pos(
        "CG-022",
        "config",
        "package.json com minimist (< 1.2.6) e axios (< 0.28) vulneráveis",
        """
        {
          "dependencies": {
            "minimist": "1.2.5",
            "axios": "^0.21.1"
          }
        }
        """,
    ),
    # ---------------- CONFIG: NEGATIVOS ----------------
    neg(
        "CG-022",
        "config",
        "PyYAML==6.0.2 (paridade com good_example) e dependências Python fixadas e seguras",
        """
        PyYAML==6.0.2
        flask==3.0.3
        django==5.1.2
        requests==2.32.3
        jinja2==3.1.4
        pyjwt==2.9.0
        uvicorn[standard]==0.30.6
        """,
    ),
    neg(
        "CG-022",
        "config",
        "requirements.txt com versão fixada, marcador de ambiente e hash sha256",
        """
        cryptography==43.0.1 ; python_version >= "3.10" \\
            --hash=sha256:abcdef0123456789abcdef0123456789
        """,
    ),
    neg(
        "CG-022",
        "config",
        "comentários e diretivas do pip em requirements.txt",
        """
        # flask>=2.0
        # pyyaml==5.3
        -r base.txt
        --index-url https://pypi.org/simple
        """,
    ),
    neg(
        "CG-022",
        "config",
        "dependência Git/VCS fixada em commit SHA completo de 40 caracteres",
        "git+https://github.com/org/lib-interna.git@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    ),
    neg(
        "CG-022",
        "config",
        "pyproject.toml com requires-python e dependências fixadas com ==",
        """
        [project]
        name = "api-pagamentos"
        requires-python = ">=3.11"
        dependencies = [
            "fastapi==0.115.0",
            "PyYAML==6.0.2",
        ]
        """,
    ),
    neg(
        "CG-022",
        "config",
        "package.json com dependências em versões exatas e corrigidas",
        """
        {
          "name": "api-pagamentos",
          "version": "1.0.0",
          "dependencies": {
            "express": "4.21.1",
            "lodash": "4.17.21",
            "minimist": "1.2.8",
            "axios": "1.7.7"
          }
        }
        """,
    ),
    neg(
        "CG-022",
        "config",
        "package.json com restrição de engines (node/npm >=) sem vulnerabilidade",
        """
        {
          "engines": {
            "node": ">=20.0.0",
            "npm": ">=10.0.0"
          }
        }
        """,
    ),
]