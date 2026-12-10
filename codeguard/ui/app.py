"""
Interface Web do CodeGuard construída com Streamlit.
Execução: streamlit run codeguard/ui/app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Garante que o pacote raiz `codeguard` seja importável ao rodar `streamlit run codeguard/ui/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # type: ignore[import-not-found]

from codeguard.core.ai_assistant import PRIVACY_NOTICE, generate_ai_assistance
from codeguard.core.models import Finding, ScanConfig, ScanResult, Severity
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import (
    CodeGuardScanner,
    detect_language,
    format_excluded_dirs,
    parse_excluded_dirs,
)
from codeguard.report.exporter import (
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)

DEMO_SAMPLES: dict[str, tuple[str, str]] = {
    "Python (Flask) — Exemplo Vulnerável": (
        "python",
        '''import hashlib
import os
import sqlite3
from flask import Flask, render_template_string, request

app = Flask(__name__)
API_KEY = "sk-9876543210abcdef123456"

@app.route("/usuarios/busca")
def buscar_usuario():
    nome = request.args["nome"]
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, email FROM users WHERE username = '{nome}'")
    return render_template_string(f"<h2>Resultados para {nome}</h2>")

@app.route("/admin/diagnostico")
def diagnostico():
    host = request.args.get("host", "127.0.0.1")
    os.system(f"ping -c 1 {host}")
    return "OK"

def gerar_hash_legado(senha: str) -> str:
    return hashlib.md5(senha.encode()).hexdigest()

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
'''.replace("\n     html =", "\n    html ="),
    ),
    "Python (Flask) — Versão Corrigida (Zero Alertas)": (
        "python",
        '''import os
import sqlite3
import subprocess
import bcrypt
from flask import Flask, abort, jsonify, render_template, request
from flask_login import login_required

app = Flask(__name__)
API_KEY = os.environ.get("API_KEY", "")

@app.route("/usuarios/busca")
@login_required
def buscar_usuario():
    nome = request.args.get("nome", "").strip()
    if not nome or not nome.isalnum():
        abort(400)
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE username = ?", (nome,))
    rows = cursor.fetchall()
    return jsonify({"resultados": rows})

@app.route("/admin/diagnostico")
@login_required
def diagnostico():
    host = request.args.get("host", "127.0.0.1")
    if not host.replace(".", "").isdigit():
        abort(400)
    subprocess.run(["ping", "-c", "1", host], check=True)
    return render_template("status.html")

def gerar_hash_seguro(senha: str) -> bytes:
    return bcrypt.hashpw(senha.encode("utf-8"), bcrypt.gensalt())

if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
''',
    ),
    "JavaScript (Express) — Exemplo Vulnerável": (
        "javascript",
        '''const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");

const app = express();
app.use(cors({ origin: "*" }));

const JWT_SECRET = "segredo-super-exposto-12345";

app.post("/login", (req, res) => {
  const { email, password } = req.body;
  console.log("Login recebido com password:", password);
  const query = `SELECT * FROM users WHERE email = '${email}'`;
  db.execute(query);
  const resetToken = Math.random().toString(36);
  res.cookie("session_id", resetToken);
  res.send("Autenticado");
});

app.get("/perfil", (req, res) => {
  const payload = jwt.decode(req.headers.authorization);
  exec(`whoami && echo ${payload.sub}`);
  res.json(payload);
});
''',
    ),
}

SEVERITY_BADGE_EMOJI = {
    Severity.CRITICAL: "🔴 Crítica",
    Severity.HIGH: "🟠 Alta",
    Severity.MEDIUM: "🟡 Média",
    Severity.LOW: "🔵 Baixa",
}

RISK_BADGE = {
    "Baixo": ("blue", ":material/arrow_downward:"),
    "Moderado": ("yellow", ":material/arrow_forward:"),
    "Alto": ("orange", ":material/arrow_upward:"),
    "Crítico": ("red", ":material/arrow_upward:"),
}

MODE_UPLOAD = "Upload de Arquivo(s) ou Projeto (.zip)"
MODE_PASTE = "Colar Trecho de Código"
MODE_DEMO = "Carregar Exemplo de Demonstração (1 clique)"


def _set_input_mode(mode: str) -> None:
    st.session_state["input_mode"] = mode

def classify_uploads(names, detector=detect_language):
    """Separa os arquivos enviados em (suportados, ignorados). .zip conta como suportado."""
    supported, ignored = [], []
    for name in names:
        if name.lower().endswith(".zip") or detector(name) is not None:
            supported.append(name)
        else:
            ignored.append(name)
    return supported, ignored


def snippet_virtual_name(lang_choice, text, detector=detect_language):
    """Nome virtual do trecho colado, com extensão quando a linguagem é conhecida."""
    fixed = {"python": "trecho.py", "javascript": "trecho.js", "config": "requirements.txt"}
    if lang_choice in fixed:
        return fixed[lang_choice]
    detected = detector(None, text)
    return {"python": "trecho.py", "javascript": "trecho.js"}.get(detected, "trecho_colado")

def empty_state_kind(result, upload_info):
    """Decide a mensagem de estado vazio: 'no_supported', 'failed' ou 'clean'."""
    if upload_info is not None and upload_info["supported"] == 0:
        return "no_supported"
    if result.errors:
        return "failed"
    return "clean"

def _render_highlighted_code(finding: Finding) -> str:
    """Monta visualização do trecho com contexto e destaque claro na linha do achado (RF-19)."""
    block_lines: list[str] = []
    for line in finding.context_before:
        block_lines.append(f"   {line}")
    block_lines.append(f">> {finding.line}: {finding.snippet}")
    for line in finding.context_after:
        block_lines.append(f"   {line}")
    return "\n".join(block_lines)


def _render_findings_section(result: ScanResult, ai_enabled: bool, ai_external: bool, ai_key: str, upload_info: dict | None = None,) -> None:
    s = result.to_dict()["summary"]

    # Painel de Resumo (RF-22, RF-30, RF-33)
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Score de Risco", f"{s['risk_score']}/100")
    risk_color, risk_icon = next(
        (v for k, v in RISK_BADGE.items() if s["risk_level"].startswith(k)),
        ("gray", None),
    )
    col1.badge(s["risk_level"], icon=risk_icon, color=risk_color)
    col2.metric("Total de Achados", s["total_findings"])
    col3.metric("Crítica / Alta", f"{s['by_severity']['critical']} / {s['by_severity']['high']}")
    col4.metric("Média / Baixa", f"{s['by_severity']['medium']} / {s['by_severity']['low']}")
    col5.metric("Suprimidos (ignore)", s["total_ignored"])

    # Exportação de Relatórios (RF-28, RF-29)
    exp_c1, exp_c2, exp_c3, exp_c4 = st.columns(4)
    exp_c1.download_button(
        "Exportar Relatório HTML",
        data=export_html(result),
        file_name="codeguard_relatorio.html",
        mime="text/html",
        width="stretch",
    )
    exp_c2.download_button(
        "Exportar Resultado JSON",
        data=export_json(result),
        file_name="codeguard_resultado.json",
        mime="application/json",
        width="stretch",
    )
    exp_c3.download_button(
        "Exportar Markdown",
        data=export_markdown(result),
        file_name="codeguard_relatorio.md",
        mime="text/markdown",
        width="stretch",
    )
    exp_c4.download_button(
        "Exportar SARIF",
        data=export_sarif(result),
        file_name="codeguard_resultado.sarif.json",
        mime="application/json",
        width="stretch",
    )

    error_paths = {err.file_path for err in result.errors}
    ignored = [n for n in (upload_info or {}).get("ignored", []) if n not in error_paths]
    if ignored:
        with st.expander(f"⚠️ Arquivos ignorados ({len(ignored)})", expanded=True):
            for name in ignored:
                st.warning(
                    f"**{name}**: tipo não analisado, arquivo ignorado. São analisados .py, .js, .jsx, "
                    ".ts, .tsx, requirements.txt, package.json e .zip."
                )

    top_level = set(ignored)
    skipped = [sf for sf in result.skipped_files if sf["file"] not in top_level]
    if skipped:
        with st.expander(f"ℹ️ Arquivos não analisados ({len(skipped)})", expanded=False):
            for sf in skipped:
                st.write(f"- **{sf['file']}**: {sf['reason']}")

    if result.errors:
        with st.expander(f"⚠️ Avisos / Falhas parciais na análise ({len(result.errors)})", expanded=True):
            for err in result.errors:
                st.warning(f"**{err.file_path}** (`{err.error_type}`): {err.message}")

    # Estado vazio transparente
    if not result.findings:
        state = empty_state_kind(result, upload_info)
        if state == "no_supported":
            st.warning("Nenhum arquivo suportado foi analisado, então não há resultado para mostrar.")
        elif state == "failed":
            st.warning(
                "A análise não foi concluída em todos os arquivos (veja os avisos acima), "
                "então não dá para afirmar que o código está livre de padrões inseguros."
            )
        else:
            st.success(
                "Nenhum padrão inseguro conhecido pelas regras ativas foi identificado nos arquivos analisados."
            )
            st.info(
                "**Nota de transparência:** O CodeGuard verifica padrões estáticos específicos "
                "(regex e AST). A ausência de alertas não garante inexistência de falhas de lógica de negócio "
                "nem substitui revisão humana ou SAST completo."
            )
    else:
        # Resumo por Categoria OWASP (RF-22)
        with st.expander("Distribuição por Categoria OWASP Top 10", expanded=False):
            for cat, count in s["by_category"].items():
                st.write(f"- **{cat}**: {count} achado(s)")

        # Filtros combináveis (RF-21)
        st.subheader("Filtros de Achados")
        all_sevs = ["critical", "high", "medium", "low"]
        sev_labels = {"critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa"}
        selected_sevs = st.pills(
            "Severidade",
            options=all_sevs,
            selection_mode="multi",
            default=all_sevs,
            format_func=lambda x: sev_labels[x],
        )

        available_cats = sorted({f.category for f in result.findings})
        selected_cats = st.pills(
            "Categoria OWASP",
            options=available_cats,
            selection_mode="multi",
            default=available_cats,
        )

        available_files = sorted({f.file_path for f in result.findings})
        selected_files = st.pills(
            "Arquivo",
            options=available_files,
            selection_mode="multi",
            default=available_files,
        )

        available_rules = sorted({f.rule_id for f in result.findings})
        selected_rules = st.pills(
            "Regra",
            options=available_rules,
            selection_mode="multi",
            default=available_rules,
        )

        filtered = [
            f
            for f in result.findings
            if f.severity.value in selected_sevs
            and f.category in selected_cats
            and f.file_path in selected_files
            and f.rule_id in selected_rules
        ]

        st.subheader(f"Lista de Achados ({len(filtered)} de {len(result.findings)})")
        if filtered:
            table_rows = [
                {
                    "Severidade": SEVERITY_BADGE_EMOJI[f.severity],
                    "Regra": f"{f.rule_id} — {f.rule_name}",
                    "Arquivo": f.file_path,
                    "Linha": f.line,
                    "Categoria OWASP": f.category,
                    "CWE": f.cwe,
                    "Motor": f.engine.upper(),
                }
                for f in filtered
            ]
            st.dataframe(table_rows, width="stretch", hide_index=True)

            st.subheader("Detalhamento e Orientações de Correção")
            for idx, f in enumerate(filtered, start=1):
                header = (
                    f"{SEVERITY_BADGE_EMOJI[f.severity]} | {f.rule_id}: {f.rule_name} "
                    f"— `{f.file_path}:{f.line}` ({f.cwe})"
                )
                with st.expander(header, expanded=(idx == 1)):
                    st.markdown(f"**Categoria de Risco:** `{f.category}` • **CWE:** `{f.cwe}` • **Motor:** `{f.engine}`")
                    st.markdown(f"**Descrição do Problema:** {f.description}")
                    st.markdown("**Trecho Localizado (linha destacada com `>>`):**")
                    st.code(_render_highlighted_code(f), language=f.language if f.language != "config" else "text")
                    st.markdown(f"**Recomendação de Correção:** {f.recommendation}")

                    if f.bad_example or f.good_example:
                        ex_c1, ex_c2 = st.columns(2)
                        with ex_c1:
                            st.markdown("❌ **Exemplo Inseguro:**")
                            st.code(f.bad_example, language=f.language if f.language != "config" else "text")
                        with ex_c2:
                            st.markdown("✅ **Exemplo Seguro:**")
                            st.code(f.good_example, language=f.language if f.language != "config" else "text")

                    if f.references:
                        refs_md = " • ".join(f"[{url}]({url})" for url in f.references)
                        st.markdown(f"**Referências para aprofundamento (RF-27):** {refs_md}")

                    if ai_enabled:
                        btn_key = f"ai_btn_{idx}_{f.file_path}_{f.line}_{f.rule_id}"
                        if st.button("🤖 Gerar Explicação Didática e Sugestão Assistida", key=btn_key):
                            ai_resp = generate_ai_assistance(
                                f,
                                api_key=ai_key or None,
                                allow_external_api=ai_external,
                            )
                            st.info(f"**Modo utilizado:** {ai_resp.provider_used}\n\n{ai_resp.explanation}")
                            st.code(ai_resp.suggested_fix, language=f.language if f.language != "config" else "text")
                            st.caption(f"⚠️ {ai_resp.disclaimer}")

    # Registro de achados ignorados por codeguard:ignore (RF-33)
    if result.ignored_findings:
        with st.expander(f"🙈 Achados Suprimidos por `codeguard:ignore` ({len(result.ignored_findings)})"):
            ig_rows = [
                {
                    "Regra": ig.rule_id,
                    "Arquivo": ig.file_path,
                    "Linha": ig.line,
                    "Motivo": ig.reason,
                    "Trecho": ig.snippet,
                }
                for ig in result.ignored_findings
            ]
            st.dataframe(ig_rows, width="stretch", hide_index=True)

    st.caption(
        "O CodeGuard usa regras estáticas conhecidas (regex e AST). Ausência de alertas não "
        "garante ausência de falhas nem substitui revisão humana."
    )


def main() -> None:
    st.set_page_config(
        page_title="CodeGuard — Revisão de Código Seguro",
        page_icon="🛡️",
        layout="wide",
    )

    st.markdown(
        """
        <style>
        :root {
            --cg-nav-size: 1.15rem;                        /* botões de modo (Colar trecho etc.) */
            --cg-tab-size: var(--cg-nav-size);             /* abas, mesmo tamanho dos botões de modo */
            --cg-blue: light-dark(#1e40af, #1d4ed8);              /* azul */
            --cg-indigo: light-dark(#3730a3, #4338ca);            /* índigo (início do gradiente) */
            --cg-accent: light-dark(#5b21b6, #6d28d9);            /* roxo (fim do gradiente) */
            --cg-accent-soft: light-dark(#5b21b6, #8b5cf6);       /* roxo claro (texto da aba ativa) */
            --cg-indigo-hover: light-dark(#312e81, #3730a3);      /* índigo no hover */
            --cg-accent-hover: light-dark(#4c1d95, #5b21b6);      /* roxo no hover */
        }

        /* Degradê no topo: rola junto com o conteúdo e some ao descer */
        [data-testid="stMain"] {
            background-image:
                radial-gradient(ellipse 80% 22rem at 50% 0%,
                    light-dark(rgba(109, 40, 217, 0.15), rgba(91, 33, 182, 0.45)), transparent 100%),
                linear-gradient(180deg,
                    light-dark(rgba(91, 33, 182, 0.40), rgba(49, 46, 129, 0.55)) 0rem,
                    light-dark(rgba(91, 33, 182, 0.28), rgba(49, 46, 129, 0.38)) 8rem,
                    light-dark(rgba(91, 33, 182, 0.14), rgba(49, 46, 129, 0.23)) 15rem,
                    transparent 26rem);
            background-size: 100% 26rem;
            background-repeat: no-repeat;
            background-attachment: local;
        }
        [data-testid="stHeader"] {
            background: transparent !important;
        }
        [data-testid="stMainBlockContainer"] {
            padding-top: 3rem;
        }
        .st-key-app_header {
            padding: 1rem 1.5rem 0.5rem;
            margin-bottom: 0.5rem;
        }
        .st-key-app_header h1,
        .st-key-app_header [data-testid="stCaptionContainer"] {
            text-align: center;
            justify-content: center;
        }
        .st-key-app_header h1 {
            font-size: clamp(2rem, 4.4vw, 3.6rem) !important;
            line-height: 1.15;
            color: light-dark(#3b0764, #ffffff) !important;
            letter-spacing: 0.02em;
        }
        .st-key-app_header [data-testid="stCaptionContainer"],
        .st-key-app_header [data-testid="stCaptionContainer"] p {
            font-size: clamp(0.85rem, 1.3vw, 1.05rem) !important;
            line-height: 1.5;
            color: light-dark(rgba(59, 7, 100, 0.90), rgba(255, 255, 255, 0.88)) !important;
        }

        /* Abas centralizadas, em negrito */
        div[data-baseweb="tab-list"],
        div[role="tablist"] {
            justify-content: center;
            width: 100%;
            gap: 2.5rem;
        }
        div[data-baseweb="tab-list"] button,
        div[data-baseweb="tab-list"] button *,
        div[role="tablist"] button,
        div[role="tablist"] button * {
            font-size: var(--cg-tab-size, 1.15rem) !important;
            font-weight: 700 !important;
        }

        /* Aba selecionada e linha indicadora em roxo */
        div[role="tablist"] button[aria-selected="true"],
        div[role="tablist"] button[aria-selected="true"] * {
            color: var(--cg-accent-soft, #8b5cf6) !important;
        }
        div[data-baseweb="tab-highlight"] {
            background: linear-gradient(90deg, var(--cg-blue), var(--cg-accent)) !important;
        }

        /* Botões de modo de envio, no estilo do botão Deploy (sem borda) */
        .st-key-mode_selector button {
            min-height: 3.5rem;
            border: none !important;
            box-shadow: none !important;
            outline: none !important;
        }
        .st-key-mode_selector button[kind="secondary"],
        .st-key-mode_selector button[data-testid="stBaseButton-secondary"] {
            background: transparent !important;
        }
        .st-key-mode_selector button[kind="secondary"]:hover,
        .st-key-mode_selector button[data-testid="stBaseButton-secondary"]:hover {
            background: light-dark(rgba(91, 33, 182, 0.25), rgba(109, 40, 217, 0.18)) !important;
        }
        .st-key-mode_selector button p {
            font-size: var(--cg-nav-size);
            font-weight: 700;
        }

        /* Todos os botões primários (modo selecionado, Analisar Arquivos, Analisar Trecho, Carregar e Analisar Exemplo) */
        button[kind="primary"],
        button[data-testid="stBaseButton-primary"] {
            background: linear-gradient(135deg, var(--cg-indigo), var(--cg-accent)) !important;
            border-color: var(--cg-accent) !important;
            color: #ffffff !important;
        }
        button[kind="primary"]:hover,
        button[data-testid="stBaseButton-primary"]:hover {
            background: linear-gradient(135deg, var(--cg-indigo-hover), var(--cg-accent-hover)) !important;
            border-color: var(--cg-accent-hover) !important;
        }

        /* Texto dos botões primários em negrito */
        button[kind="primary"] p,
        button[data-testid="stBaseButton-primary"] p {
            font-weight: 700;
        }

        /* Botões de exportar: visual padrão, negrito e fundo roxo suave só no hover */
        [data-testid="stDownloadButton"] button p {
            font-weight: 700;
        }
        [data-testid="stDownloadButton"] button:hover {
            background: light-dark(rgba(91, 33, 182, 0.25), rgba(109, 40, 217, 0.18)) !important;
        }
        
        /* Texto explicativo do uploader menor */
        [data-testid="stFileUploader"] [data-testid="stWidgetLabel"] p {
            font-size: 0.8rem;
        }

        /* Métricas e títulos de seção em negrito */
        [data-testid="stMetricLabel"],
        [data-testid="stMetricLabel"] p,
        [data-testid="stMetricValue"] {
            font-weight: 700;
        }
        [data-testid="stHeading"] h3 {
            font-weight: 700;
        }

        /* Cartões de métrica e expanders com contorno roxo suave */
        [data-testid="stMetric"] {
            background: light-dark(rgba(91, 33, 182, 0.10), rgba(109, 40, 217, 0.08));
            border: 1px solid light-dark(rgba(91, 33, 182, 0.45), rgba(109, 40, 217, 0.30));
            border-radius: 0.75rem;
            padding: 0.75rem 1rem;
        }
        [data-testid="stExpander"] details {
            border-color: light-dark(rgba(91, 33, 182, 0.45), rgba(109, 40, 217, 0.30));
            border-radius: 0.75rem;
        }
        
        </style>
        """,
        unsafe_allow_html=True,
    )

    with st.container(key="app_header"):
        st.title("CodeGuard — Apoio à Revisão de Código Seguro")
        st.caption(
            "Revisor estático leve, transparente e extensível baseado em regras claras (YAML + Regex + AST). "
            "O código analisado nunca é executado."
        )

    try:
        all_rules = load_rules()
    except ValueError as exc:
        st.error(f"Erro ao carregar regras de segurança: {exc}")
        st.stop()

    # Barra lateral de configurações (RF-17, RF-34, RF-35, Módulo I)
    with st.sidebar:
        st.header("Configurações da Análise")
        min_sev_str = st.selectbox(
            "Severidade mínima (RF-34)",
            options=["low", "medium", "high", "critical"],
            index=0,
            format_func=lambda s: Severity.from_str(s).label_pt,
        )

        with st.expander("Ativar / Desativar Regras (RF-17)", expanded=False):
            enabled_ids: set[str] = set()
            for r in all_rules:
                if st.checkbox(f"{r.id} — {r.name}", value=True, key=f"rule_toggle_{r.id}"):
                    enabled_ids.add(r.id)

        extra_excluded = st.text_input(
            "Pastas excluídas (separadas por vírgula, RF-35)",
            value=format_excluded_dirs(ScanConfig().excluded_dirs),
        )

        st.divider()
        st.subheader("🤖 Apoio por IA (Opcional)")
        ai_enabled = st.checkbox("Habilitar explicação/sugestão assistida (RF-36/37)", value=False)
        ai_external = False
        ai_key = ""
        if ai_enabled:
            st.caption(
                "A detecção permanece **100% baseada em regras**. A camada assistida apenas explica "
                "achados já identificados."
            )
            ai_external = st.checkbox("Usar API externa compatível com OpenAI", value=False)
            if ai_external:
                st.warning(PRIVACY_NOTICE)
                ai_key = st.text_input("OPENAI_API_KEY", type="password")

    config = ScanConfig(
        min_severity=Severity.from_str(min_sev_str),
        enabled_rule_ids=enabled_ids,
    )
    config.excluded_dirs = parse_excluded_dirs(extra_excluded)

    scanner = CodeGuardScanner(rules=all_rules, config=config)

    tab_scan, tab_catalog, tab_about = st.tabs(
        ["Analisar Código", f"Catálogo de Regras ({len(all_rules)})", "Limitações e Arquitetura"]
    )

    with tab_scan:
        st.write("Como deseja enviar o código?")
        if "input_mode" not in st.session_state:
            st.session_state["input_mode"] = MODE_UPLOAD
        with st.container(key="mode_selector"):
            mode_cols = st.columns(3)
            for col, (mode_key, mode) in zip(
                mode_cols,
                (("upload", MODE_UPLOAD), ("paste", MODE_PASTE), ("demo", MODE_DEMO)),
            ):
                col.button(
                    mode,
                    key=f"mode_btn_{mode_key}",
                    type="primary" if st.session_state["input_mode"] == mode else "secondary",
                    width="stretch",
                    on_click=_set_input_mode,
                    args=(mode,),
                )
        input_mode = st.session_state["input_mode"]

        if input_mode == "Upload de Arquivo(s) ou Projeto (.zip)":
            uploaded = st.file_uploader(
                "Envie arquivos Python (.py), JavaScript/TypeScript (.js, .jsx, .ts, .tsx), "
                "manifestos (requirements.txt, package.json) ou um pacote .zip (máx. 1 MB por arquivo)",
                accept_multiple_files=True,
            )
            if st.button("Analisar Arquivos", type="primary", disabled=not uploaded):
                payload = [(uf.name, uf.getvalue()) for uf in uploaded]
                supported, ignored = classify_uploads([name for name, _ in payload])
                st.session_state["last_result"] = scanner.scan_uploaded_files(payload)
                st.session_state["last_upload_info"] = {"supported": len(supported), "ignored": ignored}

        elif input_mode == "Colar Trecho de Código":
            c_lang, _ = st.columns([1, 3])
            lang_choice = c_lang.selectbox(
                "Linguagem (RF-04)",
                options=["auto", "python", "javascript", "config"],
                format_func=lambda x: "Detectar automaticamente" if x == "auto" else x.capitalize(),
            )
            snippet_text = st.text_area(
                "Cole o trecho de código abaixo:",
                height=240,
                placeholder='Ex.: API_KEY = "sk-1234567890abcdef"',
            )
            if st.button("Analisar Trecho", type="primary"):
                if not snippet_text.strip():
                    st.warning("Cole um trecho de código antes de analisar.")
                else:
                    st.session_state["last_result"] = scanner.scan_snippet(
                        snippet_text,
                        language=None if lang_choice == "auto" else lang_choice,
                        virtual_filename=snippet_virtual_name(lang_choice, snippet_text),
                    )
                    st.session_state["last_upload_info"] = None

        else:
            sample_name = st.selectbox("Escolha um exemplo pronto (RF-06):", list(DEMO_SAMPLES.keys()))
            sample_lang, sample_code = DEMO_SAMPLES[sample_name]
            st.code(sample_code, language=sample_lang)
            if st.button("Carregar e Analisar Exemplo", type="primary"):
                ext = ".py" if sample_lang == "python" else ".js"
                st.session_state["last_result"] = scanner.scan_snippet(
                    sample_code,
                    language=sample_lang,
                    virtual_filename=f"demo_sample{ext}",
                )
                st.session_state["last_upload_info"] = None

        if "last_result" in st.session_state:
            st.divider()
            _render_findings_section(
                st.session_state["last_result"],
                ai_enabled=ai_enabled,
                ai_external=ai_external,
                ai_key=ai_key,
                upload_info=st.session_state.get("last_upload_info"),
            )

    with tab_catalog:
        st.subheader("Catálogo Navegável de Regras de Segurança (RF-15)")
        search_q = st.text_input("Filtrar regras por ID, nome, CWE ou categoria OWASP:", "")
        for rule in all_rules:
            haystack = f"{rule.id} {rule.name} {rule.category} {rule.cwe} {' '.join(rule.languages)}".lower()
            if search_q.strip().lower() not in haystack:
                continue
            with st.expander(
                f"{SEVERITY_BADGE_EMOJI[rule.severity]} | {rule.id} — {rule.name} "
                f"({', '.join(rule.languages)} • {rule.engine.upper()} • Fase: {rule.phase})"
            ):
                st.markdown(f"- **Categoria OWASP:** `{rule.category}`\n- **CWE:** `{rule.cwe}`")
                st.markdown(f"**Descrição:** {rule.description}")
                st.markdown(f"**Recomendação:** {rule.recommendation}")
                c1, c2 = st.columns(2)
                c1.markdown("❌ **Exemplo inseguro:**")
                c1.code(rule.bad_example)
                c2.markdown("✅ **Exemplo seguro:**")
                c2.code(rule.good_example)

    with tab_about:
        st.markdown(
            """
            ### Princípios e Limitações Assumidas (RNF-04, RNF-09)
            - **Explicabilidade total:** todo alerta aponta para uma regra legível em `codeguard/rules/**/*.yaml`.
            - **Execução zero:** o código enviado jamais é executado; apenas lido estaticamente via expressões regulares e árvore sintática (`ast.parse`).
            - **Falsos positivos e negativos:** análises locais sem fluxo de dados interprocedural (*taint analysis*) podem gerar falsos positivos ou não detectar vulnerabilidades espalhadas entre múltiplos módulos. Utilize `# codeguard:ignore` (ou `// codeguard:ignore`) para suprimir falsos positivos auditados.
            - **Extensibilidade em 1 minuto:** adicione um novo arquivo `.yaml` em `codeguard/rules/` e recarregue a página para ampliar o catálogo sem alterar o núcleo da ferramenta.
            """
        )


if __name__ == "__main__":
    main()