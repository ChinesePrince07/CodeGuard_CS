"""Corpus de casos da regra CG-004."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-004",
        "python",
        "CG-004 pos: f-string com SELECT e WHERE",
        """
        def buscar(cursor, user_id):
            query = f"SELECT * FROM users WHERE id = {user_id}"
            cursor.execute(query)
        """,
    ),
    pos(
        "CG-004",
        "python",
        "CG-004 pos: concatenação com operador + em INSERT",
        """
        def inserir(cursor, nome):
            sql = "INSERT INTO clientes (nome) VALUES ('" + nome + "')"
            cursor.execute(sql)
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "CG-004 pos: template literal SQL em JS",
        """
        function getUser(db, id) {
            return db.query(`SELECT * FROM users WHERE id = ${id}`);
        }
        """,
    ),
    neg(
        "CG-004",
        "python",
        "CG-004 neg: query parametrizada com placeholder",
        """
        def buscar_seguro(cursor, user_id):
            cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        """,
    ),
    neg(
        "CG-004",
        "python",
        "CG-004 neg: string comum sem estrutura SQL",
        """
        msg = "Por favor, selecione o registro na lista abaixo"
        """,
    ),
    neg(
        "CG-004",
        "python",
        "CG-004 neg: SQL comentado não deve disparar",
        """
        # query = f"SELECT * FROM users WHERE id = {user_id}"
        x = 1
        """,
    ),
    # --- Etapa 5: forma estrutural SQL (Python) e concatenação com + (JavaScript) ---
    pos(
        "CG-004",
        "javascript",
        "concatenação SQL com aspas simples e operador +",
        """
        function buscar(db, id) {
            return db.query('SELECT * FROM users WHERE id = ' + id);
        }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação SQL com aspas duplas e operador +",
        """
        function remover(db, tok) {
            return db.query("DELETE FROM sessions WHERE token = " + tok);
        }
        """,
    ),
    pos(
        "CG-004",
        "python",
        "CTE (WITH ... SELECT) montada por f-string com variável",
        """
        def consultar(cur, a):
            q = f"WITH x AS (SELECT 1) SELECT * FROM x WHERE a={a}"
            cur.execute(q)
        """,
    ),
    neg(
        "CG-004",
        "python",
        "frases em inglês iniciadas por select, update ou delete não são SQL",
        """
        def mensagens(x, nome, n):
            msg1 = f"select an option {x}"
            msg2 = f"Update your profile, {nome}"
            print(f"Delete {n} files?")
            return msg1, msg2
        """,
    ),
    neg(
        "CG-004",
        "python",
        "consulta SQL parametrizada com placeholder ? em Python",
        """
        def buscar_seguro(cur, n):
            cur.execute("SELECT * FROM users WHERE id = ?", (n,))
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "consulta SQL parametrizada com placeholder ? em JavaScript",
        """
        function buscarSeguro(db, id) {
            return db.query("SELECT * FROM users WHERE id = ?", [id]);
        }
        """,
    ),
]
