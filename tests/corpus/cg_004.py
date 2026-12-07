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
]
