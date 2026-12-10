"""Corpus de casos da regra CG-004."""

from __future__ import annotations

from ._case import Case, neg, pos

# Limitações conhecidas da CG-004 (não cobertas de propósito; fora do escopo do MVP):
#   - SQL montado em duas etapas: base = "SELECT ..."; cur.execute(base + uid)
#   - acumulação com +=: q = "SELECT ... WHERE 1=1"; q += " AND n = '" + n + "'"
#   - operador % aplicado a uma variável que guarda o SQL: cur.execute(tpl % i)
#   - variável entre parênteses após o +: db.query("SELECT ... " + (id))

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
    # --- Issue: aspa de um tipo dentro de string delimitada pelo outro tipo ---
    pos(
        "CG-004",
        "javascript",
        "valor entre aspas simples dentro de string com aspas duplas",
        """
        function buscar(db, name) {
            return db.query("SELECT * FROM u WHERE n = '" + name + "'");
        }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "valor entre aspas duplas dentro de string com aspas simples (caso inverso)",
        """
        function buscar(db, name) {
            return db.query('SELECT * FROM u WHERE n = "' + name + '"');
        }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "UPDATE e INSERT com aspa interna e variável concatenada",
        """
        function gravar(db, n, a) {
            db.run("UPDATE u SET n = '" + n + "' WHERE id = 1");
            db.run("INSERT INTO t (a) VALUES ('" + a + "')");
        }
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "log com aspas concatenadas e sem estrutura SQL",
        """
        function logar(name, item) {
            console.log("Usuário '" + name + "' logado");
            console.log("Select '" + item + "' from the list");
        }
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "SQL com aspas internas, mas totalmente literal (sem variável concatenada)",
        """
        function admin(db) {
            return db.query("SELECT * FROM u WHERE n = 'admin'");
        }
        """,
    ),
    # --- Python: variações de montagem de SQL que devem alertar ---
    pos(
        "CG-004",
        "python",
        "operador % formata valor direto no SQL",
        """
        def f(cur, uid):
            cur.execute("SELECT * FROM users WHERE id = %s" % uid)
        """,
    ),
    pos(
        "CG-004",
        "python",
        "str.format monta DELETE",
        """
        def f(cur, uid):
            q = "DELETE FROM users WHERE id = {}".format(uid)
            cur.execute(q)
        """,
    ),
    pos(
        "CG-004",
        "python",
        "SQL em minúsculas com f-string",
        """
        def f(cur, uid):
            q = f"select * from users where id = {uid}"
            cur.execute(q)
        """,
    ),
    pos(
        "CG-004",
        "python",
        "f-string multilinha com aspas triplas",
        '''
        def f(cur, uid):
            q = f"""
                SELECT id, name
                FROM users
                WHERE id = {uid}
            """
            cur.execute(q)
        ''',
    ),
    pos(
        "CG-004",
        "python",
        "interpolação antes do FROM (colunas dinâmicas)",
        """
        def f(cur, cols):
            cur.execute(f"SELECT {cols} FROM users")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "ORDER BY com coluna vinda do usuário",
        """
        def f(cur, col):
            cur.execute(f"SELECT * FROM users ORDER BY {col}")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "LIKE com termo interpolado",
        """
        def f(cur, term):
            cur.execute(f"SELECT * FROM users WHERE name LIKE '%{term}%'")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "UPDATE com f-string",
        """
        def f(cur, n, i):
            cur.execute(f"UPDATE users SET name = '{n}' WHERE id = {i}")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "DELETE com f-string",
        """
        def f(cur, i):
            cur.execute(f"DELETE FROM sessions WHERE id = {i}")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "INSERT com f-string",
        """
        def f(cur, n):
            cur.execute(f"INSERT INTO t (name) VALUES ('{n}')")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "expressão complexa dentro da f-string",
        """
        def f(cur, req):
            cur.execute(f"SELECT * FROM users WHERE id = {req['id']}")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "concatenação com várias variáveis e aspas",
        """
        def f(cur, a, b):
            cur.execute("SELECT * FROM u WHERE a = '" + a + "' AND b = '" + b + "'")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "concatenação com str(var)",
        """
        def f(cur, i):
            cur.execute("SELECT * FROM users WHERE id = " + str(i))
        """,
    ),
    pos(
        "CG-004",
        "python",
        "SQLAlchemy text() com f-string",
        """
        from sqlalchemy import text

        def f(conn, n):
            return conn.execute(text(f"SELECT * FROM users WHERE name = '{n}'"))
        """,
    ),
    pos(
        "CG-004",
        "python",
        "rota Flask com SQL interpolado",
        """
        @app.route("/u")
        def u():
            q = request.args["q"]
            return db.execute(f"SELECT * FROM users WHERE name = '{q}'")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "método assíncrono (asyncpg) com f-string",
        """
        async def f(conn, i):
            return await conn.fetch(f"SELECT * FROM users WHERE id = {i}")
        """,
    ),
    pos(
        "CG-004",
        "python",
        "UNION injetável via f-string",
        """
        def f(cur, i):
            cur.execute(f"SELECT a FROM t1 WHERE id = {i} UNION SELECT b FROM t2")
        """,
    ),
    # --- Python: código que parece SQL mas é seguro ou não é SQL ---
    neg(
        "CG-004",
        "python",
        "placeholder %s com tupla de parâmetros",
        """
        def f(cur, uid):
            cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        """,
    ),
    neg(
        "CG-004",
        "python",
        "placeholder nomeado :id",
        """
        def f(conn, uid):
            conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": uid})
        """,
    ),
    neg(
        "CG-004",
        "python",
        "SQL totalmente literal (sem variável)",
        """
        def f(cur):
            cur.execute("SELECT * FROM users WHERE active = 1")
        """,
    ),
    neg(
        "CG-004",
        "python",
        "f-string sem SQL (mensagem de log)",
        """
        def f(n):
            logger.info(f"Removidos {n} registros do cache")
        """,
    ),
    neg(
        "CG-004",
        "python",
        "mensagem em português que cita selecionar e de",
        """
        def f(x):
            return f"Selecione um item de {x}"
        """,
    ),
    neg(
        "CG-004",
        "python",
        "comentário com SQL montado",
        """
        def f(cur, i):
            # cur.execute(f"DELETE FROM t WHERE id = {i}")
            return None
        """,
    ),
    neg(
        "CG-004",
        "python",
        "executemany parametrizado",
        """
        def f(cur, rows):
            cur.executemany("INSERT INTO t (a, b) VALUES (?, ?)", rows)
        """,
    ),
    neg(
        "CG-004",
        "python",
        "ORM sem string SQL",
        """
        def f(session, i):
            return session.query(User).filter(User.id == i).first()
        """,
    ),
    neg(
        "CG-004",
        "python",
        "texto longo que contém a palavra update no meio",
        """
        def f(v):
            return f"Please update {v} before continuing"
        """,
    ),
    neg(
        "CG-004",
        "python",
        "nome de tabela fixo em constante literal",
        """
        def f(cur):
            cur.execute("SELECT count(*) FROM users")
        """,
    ),
    # --- JavaScript: variações de montagem de SQL que devem alertar ---
    pos(
        "CG-004",
        "javascript",
        "template literal com DELETE",
        """
        function f(db, id) { return db.query(`DELETE FROM sessions WHERE id = ${id}`); }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal com UPDATE e SQL em minúsculas",
        """
        function f(db, n, i) { return db.query(`update users set name = '${n}' where id = ${i}`); }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal com INSERT",
        """
        function f(db, n) { return db.query(`INSERT INTO t (name) VALUES ('${n}')`); }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação com propriedade da requisição",
        """
        app.get("/u", (req, res) => {
          db.query("SELECT * FROM users WHERE id = " + req.params.id, cb);
        });
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação com SQL em minúsculas",
        """
        db.query('select * from users where id = ' + id);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação sem espaço ao redor do operador",
        """
        db.query("SELECT * FROM users WHERE id = "+id);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "corpo da requisição dentro de aspas simples do SQL",
        """
        db.query("SELECT * FROM u WHERE n = '" + req.body.name + "'");
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "knex.raw com template literal interpolado",
        """
        knex.raw(`SELECT * FROM users WHERE id = ${id}`);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "Prisma $queryRawUnsafe com template",
        """
        prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "async/await com sequelize.query e interpolação",
        """
        async function f(id) {
          return await sequelize.query(`SELECT * FROM users WHERE id = ${id}`);
        }
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação em duas variáveis",
        """
        db.query("SELECT * FROM u WHERE a = '" + a + "' AND b = '" + b + "'");
        """,
    ),
    # --- JavaScript: formas seguras (parametrizadas, tagged template, builders) e falsos alvos ---
    neg(
        "CG-004",
        "javascript",
        "placeholder $1 do node-postgres",
        """
        db.query("SELECT * FROM users WHERE id = $1", [id]);
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "placeholders nomeados do sequelize",
        """
        sequelize.query("SELECT * FROM users WHERE id = :id", { replacements: { id } });
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "tagged template (sql`...`) é parametrizado",
        """
        const rows = await sql`SELECT * FROM users WHERE id = ${id}`;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "Prisma $queryRaw com tagged template",
        """
        const r = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "query builder sem string SQL",
        """
        knex("users").where({ id }).first();
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "comentário com SQL concatenado",
        """
        // db.query("SELECT * FROM users WHERE id = " + id);
        const x = 1;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "mensagem de erro que contém SELECT no meio",
        """
        throw new Error("Falha ao executar SELECT para " + nome);
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "template literal sem interpolação",
        """
        db.query(`SELECT * FROM users WHERE active = 1`);
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "concatenação de dois literais SQL sem variável",
        """
        db.query("SELECT * " + "FROM users");
        """,
    ),
    # --- JavaScript: SQL dividido em várias linhas ---
    pos(
        "CG-004",
        "javascript",
        "template literal multilinha com SELECT",
        r"""
        db.query(`
          SELECT id, nome
          FROM users
          WHERE id = ${id}
        `);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal multilinha com a interpolação antes do FROM",
        r"""
        db.query(`
          SELECT
            ${colunas}
          FROM users
        `);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal multilinha com INSERT",
        r"""
        db.query(`
          INSERT INTO users (nome)
          VALUES ('${nome}')
        `);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal multilinha com UPDATE",
        r"""
        db.query(`UPDATE users
          SET nome = '${nome}'
          WHERE id = 1`);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "template literal multilinha com DELETE",
        r"""
        db.query(`
          DELETE FROM users
          WHERE id = ${id}
        `);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação multilinha com FROM na primeira string",
        r"""
        db.query("SELECT * FROM users " +
          "WHERE nome = '" + nome + "'");
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação multilinha com FROM na segunda string e + no início da linha",
        r"""
        db.query('SELECT * '
          + 'FROM users WHERE id = '
          + id);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação multilinha com SET na segunda string",
        r"""
        db.query("UPDATE users " +
          "SET nome = '" + nome + "'");
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "concatenação multilinha com comentário entre as partes",
        r"""
        db.query("SELECT * FROM users " + // filtro
          "WHERE id = " + id);
        """,
    ),
    pos(
        "CG-004",
        "javascript",
        "aspa escapada dentro da string SQL",
        r"""
        db.query('SELECT * FROM users WHERE nome = \'' + nome + '\'');
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "template literal multilinha sem interpolação",
        r"""
        db.query(`
          SELECT *
          FROM users
          WHERE id = $1
        `, [id]);
        const msg = `Olá, ${nome}`;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "tagged template multilinha, inclusive com tipo genérico do TypeScript",
        r"""
        const a = await sql`
          SELECT * FROM users
          WHERE id = ${id}
        `;
        const b = await prisma.$queryRaw<User[]>`
          SELECT * FROM users
          WHERE id = ${id}
        `;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "concatenação multilinha só de literais, com parâmetros separados",
        r"""
        db.query("SELECT * " +
          "FROM users " +
          "WHERE id = ?", [id]);
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "textos multilinha iniciados por select e update que não são SQL",
        r"""
        const a = `
          Update disponível
          Versão ${versao}
        `;
        const b = `
          Select an option:
          ${opcoes}
        `;
        const c = "Update offset " +
          "for " + nome;
        """,
    ),
    neg(
        "CG-004",
        "javascript",
        "SQL multilinha comentado",
        r"""
        /*
        db.query(`
          SELECT * FROM users
          WHERE id = ${id}
        `);
        */
        const x = 1;
        """,
    ),
]
