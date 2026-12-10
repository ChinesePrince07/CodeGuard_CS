"""Exportadores de relatório do CodeGuard em JSON, HTML, Markdown e SARIF (RF-28, RF-29)."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from codeguard import __version__
from codeguard.core.models import ScanResult
from codeguard.report.redaction import redact_result

try:
    import jinja2  # type: ignore[import-untyped]

    HAS_JINJA2 = True
except ImportError:
    jinja2 = None
    HAS_JINJA2 = False

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def export_json(result: ScanResult, indent: int = 2) -> str:
    """Exporta resultado completo estruturado em JSON (RF-28)."""
    payload = redact_result(result).to_dict()
    payload["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload["tool"] = {"name": "CodeGuard", "version": __version__}
    return json.dumps(payload, ensure_ascii=False, indent=indent)


def export_html(result: ScanResult) -> str:
    """Exporta relatório HTML autocontido e legível para leitura humana (RF-29)."""
    data = redact_result(result).to_dict()
    generated_at = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if HAS_JINJA2 and jinja2 is not None:
        env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=jinja2.select_autoescape(["html", "xml", "j2"]),
        )
        template = env.get_template("report.html.j2")
        return template.render(
            generated_at=generated_at,
            summary=data["summary"],
            findings=data["findings"],
            ignored_findings=data["ignored_findings"],
            errors=data["errors"],
            limitations_notice=data["limitations_notice"],
        )

    return _fallback_render_html(data, generated_at)


def _fallback_render_html(data: dict[str, Any], generated_at: str) -> str:
    """Renderizador HTML seguro com escape completo (html.escape) caso Jinja2 não esteja instalado."""
    def esc(s: object) -> str:
        return html.escape(str(s), quote=True)
    summary = data["summary"]
    by_sev = summary["by_severity"]

    cat_rows = "".join(
        f"<tr><td>{esc(cat)}</td><td><strong>{qty}</strong></td></tr>"
        for cat, qty in summary["by_category"].items()
    )
    cat_block = (
        f"""
        <div class="section-card">
          <h2>Resumo por Categoria OWASP Top 10</h2>
          <table><thead><tr><th>Categoria</th><th>Quantidade</th></tr></thead>
          <tbody>{cat_rows}</tbody></table>
        </div>
        """
        if cat_rows
        else ""
    )

    if not data["findings"]:
        findings_html = (
            '<p style="color:#16a34a;font-weight:600;">'
            "Nenhum padrão inseguro conhecido pelas regras ativas foi encontrado nos arquivos analisados."
            "</p>"
        )
    else:
        cards = []
        for f in data["findings"]:
            examples_block = ""
            if f.get("bad_example") or f.get("good_example"):
                examples_block = (
                    f'<div class="examples">'
                    f'<div><strong>Exemplo inseguro:</strong><pre><code>{esc(f.get("bad_example", ""))}</code></pre></div>'
                    f'<div><strong>Exemplo seguro:</strong><pre><code>{esc(f.get("good_example", ""))}</code></pre></div>'
                    f"</div>"
                )
            cards.append(
                f'<div class="finding">'
                f'<div class="finding-header">'
                f'<span class="badge sev-{esc(f["severity"])}">{esc(f["severity_pt"])}</span>'
                f'<strong>{esc(f["rule_id"])} — {esc(f["rule_name"])}</strong>'
                f'<span class="finding-loc">{esc(f["file_path"])}:{f["line"]}</span>'
                f'<span class="finding-loc">({esc(f["category"])} • {esc(f["cwe"])})</span>'
                f"</div>"
                f'<p><strong>Problema:</strong> {esc(f["description"])}</p>'
                f'<div><strong>Trecho identificado (linha {f["line"]}):</strong></div>'
                f'<pre><code>{esc(f["snippet"])}</code></pre>'
                f'<p><strong>Recomendação de correção:</strong> {esc(f["recommendation"])}</p>'
                f"{examples_block}"
                f"</div>"
            )
        findings_html = "\n".join(cards)

    ignored_block = ""
    if data["ignored_findings"]:
        ig_rows = "".join(
            f'<tr><td>{esc(ig["rule_id"])}</td><td>{esc(ig["file_path"])}:{ig["line"]}</td>'
            f'<td>{esc(ig["reason"])}</td><td><code>{esc(ig["snippet"])}</code></td></tr>'
            for ig in data["ignored_findings"]
        )
        ignored_block = (
            f'<div class="section-card">'
            f'<h2>Achados Suprimidos por codeguard:ignore ({len(data["ignored_findings"])})</h2>'
            f"<table><thead><tr><th>Regra</th><th>Arquivo:Linha</th><th>Diretiva</th><th>Trecho</th></tr></thead>"
            f"<tbody>{ig_rows}</tbody></table></div>"
        )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Relatório de Segurança - CodeGuard</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:2rem 1rem; line-height:1.5; }}
    .container {{ max-width:1080px; margin:0 auto; }}
    header {{ background:#0f172a; color:#f8fafc; padding:1.75rem 2rem; border-radius:12px; margin-bottom:1.5rem; }}
    header h1 {{ margin:0 0 0.35rem 0; font-size:1.65rem; }}
    header p {{ margin:0; color:#cbd5e1; font-size:0.95rem; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:1rem; margin-bottom:1.5rem; }}
    .metric-card {{ background:#fff; border:1px solid #e2e8f0; border-radius:10px; padding:1.1rem 1.25rem; }}
    .metric-card .label {{ font-size:0.82rem; color:#475569; text-transform:uppercase; }}
    .metric-card .value {{ font-size:1.8rem; font-weight:700; margin-top:0.2rem; }}
    .badge {{ display:inline-block; padding:0.2rem 0.65rem; border-radius:999px; font-size:0.78rem; font-weight:700; color:#fff; text-transform:uppercase; }}
    .sev-critical {{ background:#dc2626; }} .sev-high {{ background:#ea580c; }} .sev-medium {{ background:#ca8a04; }} .sev-low {{ background:#2563eb; }}
    .section-card {{ background:#fff; border:1px solid #e2e8f0; border-radius:10px; padding:1.5rem; margin-bottom:1.5rem; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.92rem; }}
    th, td {{ text-align:left; padding:0.65rem 0.75rem; border-bottom:1px solid #e2e8f0; }}
    th {{ background:#f1f5f9; }}
    .finding {{ border:1px solid #e2e8f0; border-radius:10px; padding:1.25rem; margin-bottom:1rem; }}
    .finding-header {{ display:flex; flex-wrap:wrap; align-items:center; gap:0.6rem; margin-bottom:0.75rem; }}
    .finding-loc {{ font-family:monospace; font-size:0.88rem; color:#475569; }}
    pre {{ background:#0f172a; color:#e2e8f0; padding:0.85rem 1rem; border-radius:8px; overflow-x:auto; font-size:0.86rem; }}
    .examples {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(300px, 1fr)); gap:1rem; margin-top:0.75rem; }}
    .notice {{ background:#eff6ff; border-left:4px solid #2563eb; padding:1rem 1.25rem; border-radius:6px; font-size:0.9rem; color:#1e3a8a; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>CodeGuard — Relatório de Revisão de Código Seguro</h1>
      <p>Gerado em {esc(generated_at)} • Arquivos analisados: {summary["scanned_files_count"]} • Tempo: {summary["duration_ms"]} ms</p>
    </header>
    <div class="grid">
      <div class="metric-card"><div class="label">Score de Risco</div><div class="value">{summary["risk_score"]}/100</div><div>{esc(summary["risk_level"])}</div></div>
      <div class="metric-card"><div class="label">Total de Achados</div><div class="value">{summary["total_findings"]}</div><div>Ignorados: {summary["total_ignored"]}</div></div>
      <div class="metric-card"><div class="label">Crítica / Alta</div><div class="value" style="color:#dc2626;">{by_sev["critical"]} / {by_sev["high"]}</div></div>
      <div class="metric-card"><div class="label">Média / Baixa</div><div class="value" style="color:#ca8a04;">{by_sev["medium"]} / {by_sev["low"]}</div></div>
    </div>
    {cat_block}
    <div class="section-card">
      <h2>Detalhamento dos Achados ({len(data["findings"])})</h2>
      {findings_html}
    </div>
    {ignored_block}
    <div class="notice"><strong>Nota de transparência e limitações (RNF-09):</strong> {esc(data["limitations_notice"])}</div>
  </div>
</body>
</html>"""


def export_markdown(result: ScanResult) -> str:
    """Exporta relatório legível em Markdown."""
    result = redact_result(result)
    data = result.to_dict()
    s = data["summary"]
    lines = [
        "# Relatório de Segurança — CodeGuard",
        "",
        f"- **Score de Risco:** {s['risk_score']}/100 ({s['risk_level']})",
        f"- **Arquivos analisados:** {s['scanned_files_count']}",
        f"- **Total de achados:** {s['total_findings']} (Ignorados: {s['total_ignored']})",
        f"- **Por severidade:** Crítica={s['by_severity']['critical']}, Alta={s['by_severity']['high']}, "
        f"Média={s['by_severity']['medium']}, Baixa={s['by_severity']['low']}",
        "",
        "## Achados",
        "",
    ]
    if not result.findings:
        lines.append("_Nenhum padrão inseguro detectado pelas regras ativas._")
    else:
        for idx, f in enumerate(result.findings, start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.severity.label_pt.upper()}] {f.rule_id} — {f.rule_name}",
                    f"- **Local:** {_md_code(f'{f.file_path}:{f.line}')}",
                    f"- **Categoria:** {f.category} ({f.cwe})",
                    f"- **Problema:** {f.description}",
                    f"- **Trecho:** {_md_code(f.snippet)}",
                    f"- **Recomendação:** {f.recommendation}",
                    "",
                ]
            )
    lines.extend(["---", f"> **Nota de limitações:** {data['limitations_notice']}"])
    return "\n".join(lines)


def _md_code(text: str) -> str:
    """Code span Markdown seguro: usa delimitador com mais crases do que o maior trecho presente."""
    longest = run = 0
    for ch in text:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def export_sarif(result: ScanResult) -> str:
    """Exportação extra no formato OASIS SARIF 2.1.0 (Seção 2.3)."""
    result = redact_result(result)
    sarif_level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    rules_seen: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_name,
                "shortDescription": {"text": f.rule_name},
                "fullDescription": {"text": f.description},
                "help": {"text": f.recommendation},
                "properties": {"category": f.category, "cwe": f.cwe, "severity": f.severity.value},
            }
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": sarif_level_map.get(f.severity.value, "warning"),
                "message": {"text": f"{f.description} Recomendação: {f.recommendation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(f.file_path, safe="/:@")},
                            "region": {"startLine": f.line, "startColumn": f.column},
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeGuard",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2)
