"""Interface de Linha de Comando (CLI) do CodeGuard (RF-31)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from codeguard.core.models import Rule, ScanConfig, ScanResult, Severity
from codeguard.core.rule_loader import load_rules
from codeguard.core.scanner import CodeGuardScanner
from codeguard.report.exporter import (
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from codeguard.report.metrics import evaluate_against_ground_truth


def _ensure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass


def _load_rules_or_none(rules_dir: Optional[str], include_disabled: bool = False) -> Optional[list[Rule]]:
    """Carrega o catálogo de regras; em caso de falha imprime mensagem clara em stderr e retorna None."""
    try:
        return load_rules(rules_dir, include_disabled=include_disabled)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Erro ao carregar as regras: {exc}", file=sys.stderr)
        return None


def _format_console_report(result: ScanResult) -> str:
    s = result.to_dict()["summary"]
    scanned_count = s["scanned_files_count"]
    lines = [
        "=" * 72,
        "CodeGuard — Revisão de Código Seguro Baseada em Regras",
        "=" * 72,
        f"Arquivos analisados : {scanned_count} (ignorados/pulados: {s['skipped_files_count']})",
        f"Tempo de análise    : {s['duration_ms']} ms",
    ]

    if scanned_count:
        if result.errors:
            lines.append("Análise incompleta: o resultado considera apenas os arquivos analisados.")
        lines.extend(
            [
                f"Score de Risco      : {s['risk_score']}/100 — {s['risk_level']}",
                f"Total de Achados    : {s['total_findings']} "
                f"[Crítica={s['by_severity']['critical']}, Alta={s['by_severity']['high']}, "
                f"Média={s['by_severity']['medium']}, Baixa={s['by_severity']['low']}]",
                f"Suprimidos (ignore) : {s['total_ignored']}",
            ]
        )
    else:
        lines.append("Nenhum arquivo foi analisado.")
    lines.append("-" * 72)

    if scanned_count and not (result.findings or result.errors):
        lines.append("Nenhum padrão inseguro foi detectado pelas regras ativas.")

    for idx, f in enumerate(result.findings, start=1):
        lines.extend(
            [
                f"[{idx}] [{f.severity.label_pt.upper()}] {f.rule_id} - {f.rule_name}",
                f"    Local        : {f.file_path}:{f.line}:{f.column}",
                f"    Categoria    : {f.category} ({f.cwe})",
                f"    Trecho       : {f.snippet}",
                f"    Problema     : {f.description}",
                f"    Recomendação : {f.recommendation}",
                "",
            ]
        )

    if result.errors:
        lines.append("Avisos / Erros durante a análise:")
        for err in result.errors:
            lines.append(f"  - {err.file_path} [{err.error_type}]: {err.message}")

    lines.extend(
        [
            "-" * 72,
            "Nota: Análise limitada ao catálogo de regras ativo; não substitui revisão humana.",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguard",
        description="CodeGuard — Ferramenta leve e explicável de apoio à revisão de código seguro.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # Subcomando: scan
    scan_p = subparsers.add_parser("scan", help="Analisa um arquivo, pasta ou pacote .zip")
    scan_p.add_argument("target", help="Caminho para o arquivo, pasta ou .zip a analisar")
    scan_p.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "html", "markdown", "sarif"],
        default="text",
        help="Formato de saída (padrão: text)",
    )
    scan_p.add_argument("-o", "--output", help="Salvar relatório no arquivo indicado")
    scan_p.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Severidade mínima exibida (RF-34)",
    )
    scan_p.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        help="Desativa uma regra específica (ex.: --disable-rule CG-008). Pode repetir.",
    )
    scan_p.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Diretório adicional a excluir da varredura (RF-35). Pode repetir.",
    )
    scan_p.add_argument(
        "--exclude-pattern",
        action="append",
        default=[],
        help="Padrão glob de arquivos a excluir (ex.: --exclude-pattern '*.min.js'). Pode repetir.",
    )
    scan_p.add_argument(
        "--rules-dir",
        help="Diretório alternativo com regras YAML (padrão: catálogo embutido do CodeGuard).",
    )
    scan_p.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Retorna código de saída 1 caso algum achado seja encontrado.",
    )

    # Subcomando: rules
    rules_p = subparsers.add_parser("rules", help="Lista o catálogo de regras carregadas (RF-15)")
    rules_p.add_argument("--format", choices=["text", "json"], default="text")
    rules_p.add_argument(
        "--rules-dir",
        help="Diretório alternativo com regras YAML (padrão: catálogo embutido do CodeGuard).",
    )

    # Subcomando: benchmark
    bench_p = subparsers.add_parser(
        "benchmark",
        help="Executa avaliação de precisão e recall contra projetos vulneráveis com gabarito",
    )
    bench_p.add_argument(
        "--samples-dir",
        default=str(Path(__file__).resolve().parent.parent / "tests" / "samples"),
        help="Diretório raiz contendo os projetos de teste com ground_truth.json",
    )
    bench_p.add_argument(
        "--min-precision",
        type=float,
        default=1.0,
        help="Precisão mínima aceitável (padrão: 1.0). Retorna 1 se ficar abaixo.",
    )
    bench_p.add_argument(
        "--min-recall",
        type=float,
        default=1.0,
        help="Recall mínimo aceitável (padrão: 1.0). Retorna 1 se ficar abaixo.",
    )
    bench_p.add_argument("-o", "--output", help="Arquivo Markdown opcional para gravar o relatório")
    bench_p.add_argument(
        "--rules-dir",
        help="Diretório alternativo com regras YAML (padrão: catálogo embutido do CodeGuard).",
    )

    # Subcomando: ui
    subparsers.add_parser("ui", help="Inicia a interface web Streamlit do CodeGuard")

    return parser


def _run_scan(args: argparse.Namespace) -> int:
    # Carrega o catálogo uma única vez (incluindo regras desativadas, para validar --disable-rule)
    # e o reaproveita no scanner, que já filtra as regras com enabled: false.
    all_rules = _load_rules_or_none(args.rules_dir, include_disabled=True)
    if all_rules is None:
        return 2

    config = ScanConfig(min_severity=Severity.from_str(args.min_severity))
    known_ids = {r.id.upper() for r in all_rules}
    for rid in args.disable_rule:
        normalized = rid.strip().upper()
        if normalized not in known_ids:
            print(f"Aviso: regra '{normalized}' não existe no catálogo (veja `codeguard rules`).", file=sys.stderr)
        config.disabled_rule_ids.add(normalized)
    for ex_dir in args.exclude_dir:
        config.excluded_dirs.add(ex_dir.strip())
    for pattern in args.exclude_pattern:
        if pattern.strip():
            config.excluded_patterns.append(pattern.strip())

    scanner = CodeGuardScanner(rules=all_rules, config=config)
    result = scanner.scan_path(args.target)

    if args.format == "json":
        rendered = export_json(result)
    elif args.format == "html":
        rendered = export_html(result)
    elif args.format == "markdown":
        rendered = export_markdown(result)
    elif args.format == "sarif":
        rendered = export_sarif(result)
    else:
        rendered = _format_console_report(result)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Relatório gravado com sucesso em: {out_path}")
    else:
        print(rendered)

    if args.fail_on_findings and result.findings:
        return 1
    # Houve erro e nada foi analisado (caminho inexistente, .zip invalido etc.): codigo 2
    if result.errors and not result.scanned_files:
        return 2
    return 0


def _run_rules(args: argparse.Namespace) -> int:
    rules = _load_rules_or_none(args.rules_dir)
    if rules is None:
        return 2
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in rules], ensure_ascii=False, indent=2))
        return 0

    print(f"Catálogo CodeGuard — {len(rules)} regras ativas:\n")
    for r in rules:
        langs = ", ".join(r.languages)
        print(
            f"  {r.id:<7} | {r.severity.label_pt:<7} | {r.engine:<6} | {r.cwe:<8} | "
            f"[{langs}] {r.name}"
        )
    return 0


def _run_benchmark(args: argparse.Namespace) -> int:
    samples_root = Path(args.samples_dir)
    if not samples_root.exists():
        print(f"Diretório de amostras não encontrado: {samples_root}", file=sys.stderr)
        return 2

    rules = _load_rules_or_none(args.rules_dir)
    if rules is None:
        return 2

    scanner = CodeGuardScanner(rules=rules)
    gt_files = sorted(samples_root.rglob("ground_truth.json"))
    if not gt_files:
        print(f"Nenhum arquivo ground_truth.json encontrado em {samples_root}", file=sys.stderr)
        return 2

    total_tp = total_fp = total_fn = total_safe_alerts = 0
    sections: list[str] = ["# Relatório Experimental de Qualidade — CodeGuard (Benchmark)", ""]

    for gt_file in gt_files:
        project_dir = gt_file.parent
        vuln_dir = project_dir / "vulnerable"
        safe_dir = project_dir / "safe"

        vuln_res = scanner.scan_path(vuln_dir if vuln_dir.exists() else project_dir)
        safe_res = scanner.scan_path(safe_dir) if safe_dir.exists() else None

        rep = evaluate_against_ground_truth(vuln_res, gt_file, safe_result=safe_res)
        total_tp += rep.tp
        total_fp += rep.fp
        total_fn += rep.fn
        total_safe_alerts += rep.safe_version_alerts
        sections.append(rep.to_markdown())
        sections.append("")

    precision = (total_tp / (total_tp + total_fp)) if (total_tp + total_fp) > 0 else 1.0
    recall = (total_tp / (total_tp + total_fn)) if (total_tp + total_fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    summary_md = "\n".join(
        [
            "## Consolidado Global",
            "",
            f"- **Total Verdadeiros Positivos (VP):** {total_tp}",
            f"- **Total Falsos Positivos (FP):** {total_fp}",
            f"- **Total Falsos Negativos (FN):** {total_fn}",
            f"- **Precisão Global:** {precision * 100:.1f}%",
            f"- **Recall Global:** {recall * 100:.1f}%",
            f"- **F1-Score Global:** {f1 * 100:.1f}%",
            f"- **Alertas indevidos nas versões seguras:** {total_safe_alerts}",
            "",
        ]
    )
    sections.insert(2, summary_md)
    full_md = "\n".join(sections)

    quality_ok = (
        precision >= args.min_precision
        and recall >= args.min_recall
        and total_safe_alerts == 0
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(full_md, encoding="utf-8")
        print(f"Relatório de benchmark salvo em: {out_path}")
    print(full_md)
    return 0 if quality_ok else 1


def main(argv: Optional[list[str]] = None) -> int:
    _ensure_utf8_stdout()
    raw_args = list(argv) if argv is not None else sys.argv[1:]

    # Atalho conveniente: `codeguard caminho/do/projeto` equivale a `codeguard scan caminho/do/projeto`
    if raw_args and raw_args[0] not in ("scan", "rules", "benchmark", "ui", "-h", "--help"):
        raw_args = ["scan"] + raw_args

    parser = build_parser()
    if not raw_args:
        parser.print_help()
        return 0

    args = parser.parse_args(raw_args)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "rules":
        return _run_rules(args)
    if args.command == "benchmark":
        return _run_benchmark(args)
    if args.command == "ui":
        import subprocess

        app_file = Path(__file__).resolve().parent / "ui" / "app.py"
        return subprocess.call([sys.executable, "-m", "streamlit", "run", str(app_file)])
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
