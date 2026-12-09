"""Corpus de regressão da regra CG-003 (Hash criptográfico fraco: MD5 / SHA-1)."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    # ---------------- PYTHON: POSITIVOS ----------------
    pos(
        "CG-003",
        "python",
        "hashlib.md5 direto sobre senha codificada",
        """
        import hashlib

        digest = hashlib.md5(senha.encode()).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "hashlib.sha1 direto sobre bytes",
        """
        import hashlib

        digest = hashlib.sha1(b"segredo").digest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "importação direta from hashlib import md5 e sha1",
        """
        from hashlib import md5, sha1

        h1 = md5(senha.encode()).hexdigest()
        h2 = sha1(senha.encode()).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "alias de módulo e de função (import hashlib as hl / from hashlib import sha1 as s1)",
        """
        import hashlib as hl
        from hashlib import md5 as calc_md5

        a = hl.sha1(dados).hexdigest()
        b = calc_md5(dados).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "chamada multilinha hashlib.sha1 com usedforsecurity=True explícito",
        """
        import hashlib

        digest = hashlib.sha1(
            senha.encode("utf-8"),
            usedforsecurity=True,
        ).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "hashlib.new posicional e keyword (md5, SHA-1, md4) inclusive multilinha",
        """
        from hashlib import new as novo_hash

        h1 = novo_hash("SHA-1", senha.encode())
        h2 = novo_hash(
            name="md4",
            data=senha.encode(),
        )
        """,
    ),
    pos(
        "CG-003",
        "python",
        "atribuição de referência ao construtor hashlib.md5 sem parênteses imediatos",
        """
        import hashlib

        fabrica_hash = hashlib.md5
        resultado = fabrica_hash(senha.encode()).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "hashlib.pbkdf2_hmac utilizando digest fraco md5 ou sha1",
        """
        import hashlib

        dk = hashlib.pbkdf2_hmac("md5", senha.encode(), salt, 1000)
        """,
    ),
    pos(
        "CG-003",
        "python",
        "hmac.new e hmac.digest utilizando digestmod hashlib.md5 ou 'sha1'",
        """
        import hashlib
        import hmac

        mac1 = hmac.new(chave, mensagem, hashlib.md5).hexdigest()
        mac2 = hmac.digest(chave, mensagem, "sha1")
        """,
    ),
    pos(
        "CG-003",
        "python",
        "PyCryptodome Crypto.Hash (MD5, SHA1, SHA, MD4)",
        """
        from Crypto.Hash import MD5, SHA1

        d1 = MD5.new(senha.encode()).hexdigest()
        d2 = SHA1.new(senha.encode()).hexdigest()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "cryptography.hazmat.primitives.hashes (hashes.MD5 e hashes.SHA1)",
        """
        from cryptography.hazmat.primitives import hashes

        alg1 = hashes.MD5()
        alg2 = hashes.SHA1()
        """,
    ),
    pos(
        "CG-003",
        "python",
        "passlib.hash com algoritmos fracos (md5_crypt, sha1_crypt, hex_md5)",
        """
        from passlib.hash import md5_crypt

        h = md5_crypt.hash(senha)
        """,
    ),
    pos(
        "CG-003",
        "python",
        "Werkzeug generate_password_hash forçando método fraco md5 ou pbkdf2:sha1",
        """
        from werkzeug.security import generate_password_hash

        h = generate_password_hash(senha, method="pbkdf2:md5")
        """,
    ),
    pos(
        "CG-003",
        "python",
        "Django MD5PasswordHasher / UnsaltedMD5PasswordHasher configurado",
        """
        from django.contrib.auth.hashers import MD5PasswordHasher

        hasher = MD5PasswordHasher()
        """,
    ),
    # ---------------- PYTHON: NEGATIVOS ----------------
    neg(
        "CG-003",
        "python",
        "bcrypt.hashpw e Argon2 recomendados para senhas",
        """
        import bcrypt

        digest = bcrypt.hashpw(senha.encode("utf-8"), bcrypt.gensalt())
        """,
    ),
    neg(
        "CG-003",
        "python",
        "hashlib.scrypt, pbkdf2_hmac e hmac com sha256",
        """
        import hashlib
        import hmac

        dk1 = hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, 600_000)
        dk2 = hashlib.scrypt(senha.encode(), salt=salt, n=16384, r=8, p=1)
        mac = hmac.new(chave, mensagem, hashlib.sha256).hexdigest()
        """,
    ),
    neg(
        "CG-003",
        "python",
        "família SHA-2, SHA-3 e BLAKE2 em hashlib e cryptography",
        """
        import hashlib
        from cryptography.hazmat.primitives import hashes

        a = hashlib.sha256(dados).hexdigest()
        b = hashlib.sha512(dados).hexdigest()
        c = hashlib.blake2b(dados).hexdigest()
        d = hashlib.new("sha3_256", dados).hexdigest()
        e = hashes.SHA256()
        """,
    ),
    neg(
        "CG-003",
        "python",
        "Werkzeug generate_password_hash padrão ou com scrypt / pbkdf2:sha256",
        """
        from werkzeug.security import generate_password_hash

        h1 = generate_password_hash(senha)
        h2 = generate_password_hash(senha, method="scrypt")
        h3 = generate_password_hash(senha, method="pbkdf2:sha256")
        """,
    ),
    neg(
        "CG-003",
        "python",
        "hashlib.md5 com usedforsecurity=False inline (checksum ETag não criptográfico)",
        """
        import hashlib

        etag = hashlib.md5(corpo_http, usedforsecurity=False).hexdigest()
        """,
    ),
    neg(
        "CG-003",
        "python",
        "hashlib.sha1 e hashlib.new multilinhas com usedforsecurity=False",
        """
        from hashlib import new, sha1

        c1 = sha1(
            arquivo_bytes,
            usedforsecurity=False,
        ).hexdigest()
        c2 = new(
            "md5",
            arquivo_bytes,
            usedforsecurity=False,
        ).hexdigest()
        """,
    ),
    neg(
        "CG-003",
        "python",
        "função utilitária local com md5 no nome sem import criptográfico",
        """
        def parece_formato_md5(texto: str) -> bool:
            return len(texto) == 32

        def md5(valor: str) -> str:
            return valor.strip()

        ok = parece_formato_md5("abcdef")
        limpo = md5("teste")
        """,
    ),
    neg(
        "CG-003",
        "python",
        "menção a hashlib.md5 em docstring multilinha e mensagem de exceção",
        '''
        def criar_hash():
            """Nunca use hashlib.md5(senha.encode()) para armazenar senhas."""
            raise ValueError("Algoritmo proibido: hashlib.md5( nao aceito")
        ''',
    ),
    # ---------------- JAVASCRIPT: POSITIVOS ----------------
    pos(
        "CG-003",
        "javascript",
        "crypto.createHash('sha1') direto no Node.js",
        'const hash = crypto.createHash("sha1").update(password).digest("hex");',
    ),
    pos(
        "CG-003",
        "javascript",
        "crypto.createHash('MD5') maiúsculo e 'sha-1' com hífen",
        """
        const h1 = crypto.createHash('MD5').update(pwd).digest('hex');
        const h2 = crypto.createHash("sha-1").update(pwd).digest("hex");
        """,
    ),
    pos(
        "CG-003",
        "javascript",
        "createHash desestruturado de require('crypto') ou 'node:crypto'",
        """
        const { createHash } = require("node:crypto");
        const digest = createHash("md5").update(senha).digest("hex");
        """,
    ),
    pos(
        "CG-003",
        "javascript",
        "crypto.pbkdf2Sync e pbkdf2 com digest fraco md5 ou sha1",
        'const key = crypto.pbkdf2Sync(password, salt, 1000, 32, "md5");',
    ),
    pos(
        "CG-003",
        "javascript",
        "Web Crypto API crypto.subtle.digest com SHA-1",
        'const buf = await crypto.subtle.digest("SHA-1", encodedPassword);',
    ),
    pos(
        "CG-003",
        "javascript",
        "Web Crypto API subtle.digest com objeto { name: 'SHA-1' }",
        'const buf = await subtle.digest({ name: "SHA-1" }, data);',
    ),
    pos(
        "CG-003",
        "javascript",
        "CryptoJS.MD5 e CryptoJS.SHA1 sobre senha",
        "const hash = CryptoJS.MD5(userPassword).toString();",
    ),
    pos(
        "CG-003",
        "javascript",
        "node-forge forge.md.md5.create() e sha1.create()",
        "const md = forge.md.md5.create();",
    ),
    # ---------------- JAVASCRIPT: NEGATIVOS ----------------
    neg(
        "CG-003",
        "javascript",
        "bcrypt.hash, argon2.hash e crypto.scryptSync em JS",
        """
        const h1 = await bcrypt.hash(password, 12);
        const h2 = await argon2.hash(password);
        const h3 = crypto.scryptSync(password, salt, 64);
        """,
    ),
    neg(
        "CG-003",
        "javascript",
        "crypto.createHash e pbkdf2Sync com sha256 / sha512 / blake2b512",
        """
        const h1 = crypto.createHash("sha256").update(data).digest("hex");
        const h2 = createHash("sha512").update(data).digest("hex");
        const dk = crypto.pbkdf2Sync(password, salt, 600000, 32, "sha256");
        """,
    ),
    neg(
        "CG-003",
        "javascript",
        "Web Crypto subtle.digest com SHA-256 e CryptoJS.SHA256",
        """
        const b1 = await crypto.subtle.digest("SHA-256", data);
        const b2 = await subtle.digest({ name: "SHA-512" }, data);
        const c1 = CryptoJS.SHA256(data).toString();
        """,
    ),
    neg(
        "CG-003",
        "javascript",
        "mensagens de erro e log em JS mencionando crypto.createHash('md5')",
        """
        throw new Error("Nao utilize crypto.createHash('md5') para senhas");
        console.warn('Substitua createHash("sha1") por bcrypt');
        """,
    ),
]
