"""Corpus de casos da regra CG-007."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: atribuição direta em innerHTML",
        """
        function renderComment(el, comment) {
            el.innerHTML = comment;
        }
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: uso de document.write",
        """
        function writeBanner(msg) {
            document.write("<div>" + msg + "</div>");
        }
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: dangerouslySetInnerHTML em React",
        """
        function Bio({ html }) {
            return <div dangerouslySetInnerHTML={{ __html: html }} />;
        }
        """,
    ),
    neg(
        "CG-007",
        "javascript",
        "CG-007 neg: textContent escapa HTML automaticamente",
        """
        function renderSafe(el, comment) {
            el.textContent = comment;
        }
        """,
    ),
    neg(
        "CG-007",
        "javascript",
        "CG-007 neg: innerHTML limpo com string vazia",
        """
        function clearContainer(el) {
            el.innerHTML = "";
        }
        """,
    ),
    neg(
        "CG-007",
        "python",
        "CG-007 neg: render_template com autoescape padrão",
        """
        from flask import render_template

        def home(nome):
            return render_template("index.html", nome=nome)
        """,
    ),
]
