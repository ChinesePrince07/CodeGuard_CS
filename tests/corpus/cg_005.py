"""Corpus de casos da regra CG-005."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-005",
        "python",
        "CG-005 pos: eval direto em variável",
        """
        def calcular(expr):
            return eval(expr)
        """,
    ),
    pos(
        "CG-005",
        "python",
        "CG-005 pos: exec de código recebido",
        """
        def rodar(codigo):
            exec(codigo)
        """,
    ),
    pos(
        "CG-005",
        "javascript",
        "CG-005 pos: eval em JavaScript",
        """
        function runDynamic(payload) {
            return eval(payload);
        }
        """,
    ),
    neg(
        "CG-005",
        "python",
        "CG-005 neg: ast.literal_eval é seguro",
        """
        import ast

        def parse_seguro(texto):
            return ast.literal_eval(texto)
        """,
    ),
    neg(
        "CG-005",
        "python",
        "CG-005 neg: palavra eval em comentário",
        """
        # Nunca utilize eval(entrada) em produção
        valor = 42
        """,
    ),
    neg(
        "CG-005",
        "javascript",
        "CG-005 neg: RegExp.prototype.exec não é eval",
        """
        const re = /abc/g;
        const match = re.exec("abcdef");
        """,
    ),
    # --- Etapa 5: execução dinâmica via AST (Python) e setTimeout dinâmico (JS) ---
    pos(
        "CG-005",
        "python",
        "chamada dinâmica via builtins.eval com entrada variável",
        """
        import builtins

        def calcular(user_expr):
            return builtins.eval(user_expr)
        """,
    ),
    pos(
        "CG-005",
        "python",
        "chamadas dinâmicas diretas a eval e exec com variável",
        """
        def rodar(expr, code):
            res = eval(expr)
            exec(code)
            return res
        """,
    ),
    pos(
        "CG-005",
        "javascript",
        "setTimeout recebendo string concatenada dinamicamente",
        """
        function agendar(x) {
            setTimeout("alert(" + x + ")", 100);
        }
        """,
    ),
    neg(
        "CG-005",
        "python",
        "texto literal contendo 'eval(' não dispara alerta",
        """
        def aviso():
            s = "use eval( carefully"
            return s
        """,
    ),
    neg(
        "CG-005",
        "python",
        "eval com argumento estático constante não é execução dinâmica",
        """
        def constante():
            return eval("1 + 1")
        """,
    ),
]
