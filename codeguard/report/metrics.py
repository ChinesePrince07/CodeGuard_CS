"""Cálculo de métricas de qualidade (VP, FP, FN, Precisão, Recall e F1) sobre gabaritos (Seção 7)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from codeguard.core.models import ScanResult


@dataclass
class RuleMetrics:
    rule_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0


@dataclass
class BenchmarkReport:
    project_name: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    safe_version_alerts: int = 0
    by_rule: dict[str, RuleMetrics] = field(default_factory=dict)
    unmatched_findings: list[dict[str, Any]] = field(default_factory=list)
    missed_expected: list[dict[str, Any]] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "true_positives": self.tp,
            "false_positives": self.fp,
            "false_negatives": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1, 4),
            "safe_version_alerts": self.safe_version_alerts,
            "by_rule": {
                rid: {
                    "tp": m.tp,
                    "fp": m.fp,
                    "fn": m.fn,
                    "precision": round(m.precision, 4),
                    "recall": round(m.recall, 4),
                }
                for rid, m in sorted(self.by_rule.items())
            },
            "unmatched_findings": self.unmatched_findings,
            "missed_expected": self.missed_expected,
        }

    def to_markdown(self) -> str:
        lines = [
            f"### Projeto: {self.project_name}",
            "",
            f"- **Verdadeiros Positivos (VP):** {self.tp}",
            f"- **Falsos Positivos (FP):** {self.fp}",
            f"- **Falsos Negativos (FN):** {self.fn}",
            f"- **Precisão:** {self.precision * 100:.1f}%",
            f"- **Recall (Sensibilidade):** {self.recall * 100:.1f}%",
            f"- **F1-Score:** {self.f1 * 100:.1f}%",
            f"- **Alertas na versão corrigida (meta = 0):** {self.safe_version_alerts}",
            "",
            "| Regra | VP | FP | FN | Precisão | Recall |",
            "| :---- | :-: | :-: | :-: | :------: | :----: |",
        ]
        for rid, m in sorted(self.by_rule.items()):
            lines.append(
                f"| {rid} | {m.tp} | {m.fp} | {m.fn} | {m.precision * 100:.0f}% | {m.recall * 100:.0f}% |"
            )
        return "\n".join(lines)


def evaluate_against_ground_truth(
    vulnerable_result: ScanResult,
    ground_truth_path: Path | str,
    safe_result: ScanResult | None = None,
    line_tolerance: int = 2,
) -> BenchmarkReport:
    """
    Compara os achados do scanner contra o gabarito JSON do projeto vulnerável.
    Formato esperado do ground_truth.json:
    {
      "project_name": "...",
      "expected_findings": [
        {"file": "app.py", "line": 14, "rule_id": "CG-001", "description": "..."}
      ]
    }
    """
    gt_data = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
    project_name = gt_data.get("project_name", Path(ground_truth_path).parent.name)
    expected_list: list[dict[str, Any]] = gt_data.get("expected_findings", [])

    report = BenchmarkReport(
        project_name=project_name,
        safe_version_alerts=len(safe_result.findings) if safe_result is not None else 0,
    )

    matched_expected_indices: set[int] = set()

    for finding in vulnerable_result.findings:
        norm_file = finding.file_path.replace("\\", "/")
        rule_metric = report.by_rule.setdefault(finding.rule_id, RuleMetrics(rule_id=finding.rule_id))

        matched_idx = None
        for idx, exp in enumerate(expected_list):
            if idx in matched_expected_indices:
                continue
            exp_file = str(exp["file"]).replace("\\", "/")
            exp_rule = str(exp["rule_id"]).strip().upper()
            exp_line = int(exp["line"])

            file_matches = norm_file == exp_file or norm_file.endswith("/" + exp_file)
            if file_matches and finding.rule_id.upper() == exp_rule and abs(finding.line - exp_line) <= line_tolerance:
                matched_idx = idx
                break

        if matched_idx is not None:
            matched_expected_indices.add(matched_idx)
            report.tp += 1
            rule_metric.tp += 1
        else:
            report.fp += 1
            rule_metric.fp += 1
            report.unmatched_findings.append(
                {"file": norm_file, "line": finding.line, "rule_id": finding.rule_id}
            )

    for idx, exp in enumerate(expected_list):
        if idx not in matched_expected_indices:
            exp_rule = str(exp["rule_id"]).strip().upper()
            rule_metric = report.by_rule.setdefault(exp_rule, RuleMetrics(rule_id=exp_rule))
            report.fn += 1
            rule_metric.fn += 1
            report.missed_expected.append(exp)

    return report
