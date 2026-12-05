"""Exportação de relatórios e avaliação experimental (precisão/recall) do CodeGuard."""

from codeguard.report.exporter import (
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from codeguard.report.metrics import BenchmarkReport, evaluate_against_ground_truth

__all__ = [
    "BenchmarkReport",
    "evaluate_against_ground_truth",
    "export_html",
    "export_json",
    "export_markdown",
    "export_sarif",
]
