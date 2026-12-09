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
    # --- Etapa 6: outerHTML, insertAdjacentHTML, .html(), res.send, Markup, render_template_string e HTMLResponse ---
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: atribuição dinâmica em outerHTML",
        """
        function replaceBox(el, c) {
            el.outerHTML = c;
        }
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: uso de insertAdjacentHTML com conteúdo dinâmico",
        """
        function appendHtml(el, c) {
            el.insertAdjacentHTML("beforeend", c);
        }
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: jQuery .html() com variável",
        """
        function setHtml(c) {
            $("#a").html(c);
        }
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "CG-007 pos: XSS refletido em res.send() no Express",
        """
        app.get("/ola", (req, res) => {
            res.send("<h1>" + req.query.n + "</h1>");
        });
        """,
    ),
    pos(
        "CG-007",
        "python",
        "CG-007 pos: Markup() recebendo identificador variável",
        """
        from markupsafe import Markup

        def render_badge(variavel):
            return Markup(variavel)
        """,
    ),
    pos(
        "CG-007",
        "python",
        "CG-007 pos: render_template_string() com template variável",
        """
        from flask import render_template_string

        def preview(tpl):
            return render_template_string(tpl)
        """,
    ),
    pos(
        "CG-007",
        "python",
        "CG-007 pos: HTMLResponse() com f-string",
        """
        from fastapi.responses import HTMLResponse

        def page(nome):
            return HTMLResponse(f"<h1>{nome}</h1>")
        """,
    ),
    neg(
        "CG-007",
        "python",
        "CG-007 neg: Markup com literal estático é seguro",
        """
        from markupsafe import Markup

        def ok_badge():
            return Markup("<b>ok</b>")
        """,
    ),
    neg(
        "CG-007",
        "javascript",
        "CG-007 neg: jQuery .html() com texto literal estático",
        """
        function setStaticHtml() {
            $("#a").html("texto");
        }
        """,
    ),
    neg(
        "CG-007",
        "javascript",
        "CG-007 neg: res.send() enviando JSON.stringify",
        """
        app.get("/api", (req, res) => {
            res.send(JSON.stringify(x));
        });
        """,
    ),
    neg(
        "CG-007",
        "python",
        "CG-007 neg: escape() explícito de conteúdo",
        """
        from markupsafe import escape

        def safe_out(c):
            return escape(c)
        """,
    ),
    # --- Ajuste 2: literais puros e definições não são XSS ---
    neg(
        "CG-007",
        "javascript",
        "atribuição de string literal pura ao innerHTML",
        """
        output.innerHTML = "[console ready]";
        form.innerHTML = '&gt;&gt;&gt; ';
        """,
    ),
    neg(
        "CG-007",
        "javascript",
        "append de literal e template literal sem interpolação",
        """
        lista.innerHTML += '<li>fixo</li>';
        caixa.outerHTML = `<div>fixo</div>`;
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "innerHTML com concatenação de variável",
        """
        el.innerHTML = "<b>" + nome + "</b>";
        """,
    ),
    pos(
        "CG-007",
        "javascript",
        "innerHTML com template literal interpolado",
        """
        el.innerHTML = `<b>${nome}</b>`;
        """,
    ),
    neg(
        "CG-007",
        "python",
        "definição de render_template_string e class Markup não disparam",
        """
        def render_template_string(source, **context):
            return source

        class Markup(str):
            pass
        """,
    ),
]
