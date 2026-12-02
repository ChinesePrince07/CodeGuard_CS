"""Contrato de dados central do CodeGuard (Finding, Rule, Severity, ScanResult)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    """Níveis de severidade padronizados (RF-20)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def label_pt(self) -> str:
        mapping = {
            Severity.CRITICAL: "Crítica",
            Severity.HIGH: "Alta",
            Severity.MEDIUM: "Média",
            Severity.LOW: "Baixa",
        }
        return mapping[self]

    @property
    def rank(self) -> int:
        mapping = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }
        return mapping[self]

    @property
    def weight(self) -> int:
        """Peso documentado para cálculo da pontuação de risco (RF-30)."""
        mapping = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 7,
            Severity.LOW: 3,
        }
        return mapping[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = value.strip().lower()
        aliases = {
            "critical": cls.CRITICAL,
            "critica": cls.CRITICAL,
            "crítica": cls.CRITICAL,
            "high": cls.HIGH,
            "alta": cls.HIGH,
            "medium": cls.MEDIUM,
            "media": cls.MEDIUM,
            "média": cls.MEDIUM,
            "low": cls.LOW,
            "baixa": cls.LOW,
        }
        if normalized not in aliases:
            raise ValueError(f"Severidade inválida: '{value}'. Use critical, high, medium ou low.")
        return aliases[normalized]


@dataclass
class Rule:
    """Definição declarativa de uma regra de segurança (RF-13, RF-14, RF-24..27)."""

    id: str
    name: str
    languages: list[str]
    severity: Severity
    category: str
    cwe: str
    engine: str  # "regex" | "ast" | "hybrid"
    description: str
    recommendation: str
    bad_example: str = ""
    good_example: str = ""
    pattern: Optional[str] = None
    patterns: list[str] = field(default_factory=list)
    ast_check: Optional[str] = None
    phase: str = "MVP"
    references: list[str] = field(default_factory=list)
    enabled: bool = True
    source_file: Optional[str] = None

    def all_patterns(self) -> list[str]:
        result: list[str] = []
        if self.pattern:
            result.append(self.pattern)
        for p in self.patterns:
            if p and p not in result:
                result.append(p)
        return result

    def applies_to(self, language: str) -> bool:
        return language.lower() in [lang.lower() for lang in self.languages]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["severity_pt"] = self.severity.label_pt
        return data


@dataclass
class Finding:
    """Achado individual localizado no código analisado (RF-10, RF-18, RF-19)."""

    rule_id: str
    rule_name: str
    severity: Severity
    category: str
    cwe: str
    file_path: str
    line: int
    column: int = 1
    snippet: str = ""
    context_before: list[str] = field(default_factory=list)
    context_after: list[str] = field(default_factory=list)
    description: str = ""
    recommendation: str = ""
    bad_example: str = ""
    good_example: str = ""
    references: list[str] = field(default_factory=list)
    engine: str = "regex"
    language: str = ""
    ai_explanation: Optional[str] = None
    ai_fix_suggestion: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["severity_pt"] = self.severity.label_pt
        return data


@dataclass
class IgnoredFinding:
    """Registro de achado suprimido por comentário codeguard:ignore (RF-32, RF-33)."""

    rule_id: str
    rule_name: str
    severity: Severity
    file_path: str
    line: int
    snippet: str
    reason: str = "codeguard:ignore"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["severity_pt"] = self.severity.label_pt
        return data


@dataclass
class ScanError:
    """Falha parcial registrada sem interromper a análise global (RF-11)."""

    file_path: str
    error_type: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanConfig:
    """Configuração de execução, limites de entrada e filtros de escopo (RF-05, RF-17, RF-34, RF-35)."""

    min_severity: Severity = Severity.LOW
    enabled_rule_ids: Optional[set[str]] = None
    disabled_rule_ids: set[str] = field(default_factory=set)
    excluded_dirs: set[str] = field(
        default_factory=lambda: {
            ".git",
            "node_modules",
            "venv",
            ".venv",
            "env",
            "__pycache__",
            "dist",
            "build",
            ".pytest_cache",
            ".mypy_cache",
            "coverage",
        }
    )
    excluded_patterns: list[str] = field(default_factory=list)
    max_file_size_bytes: int = 1_048_576  # 1 MB por arquivo
    max_files_count: int = 200  # Máx. 200 arquivos por análise
    max_zip_uncompressed_bytes: int = 10_485_760  # 10 MB descompactados (anti-ZipBomb)


def calculate_risk_score(findings: list[Finding]) -> tuple[int, str]:
    """
    Calcula a pontuação de risco (0 a 100) e o nível qualitativo do projeto (RF-30).

    Regra documentada:
    - Soma ponderada por severidade: Crítica=25, Alta=15, Média=7, Baixa=3.
    - Limitada ao intervalo [0, 100].
    - Faixas:
      * 0: Baixo (Nenhum padrão detectado pelas regras ativas)
      * 1-24: Baixo
      * 25-49: Moderado
      * 50-74: Alto
      * 75-100: Crítico
    """
    if not findings:
        return 0, "Baixo (Nenhum padrão detectado)"

    raw_score = sum(f.severity.weight for f in findings)
    score = min(100, raw_score)

    if score >= 75 or any(f.severity == Severity.CRITICAL for f in findings) and score >= 50:
        level = "Crítico"
    elif score >= 50:
        level = "Alto"
    elif score >= 25:
        level = "Moderado"
    else:
        level = "Baixo"

    return score, level


@dataclass
class ScanResult:
    """Resultado consolidado de uma análise do CodeGuard."""

    findings: list[Finding] = field(default_factory=list)
    ignored_findings: list[IgnoredFinding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)
    duration_ms: float = 0.0
    risk_score: int = 0
    risk_level: str = "Baixo (Nenhum padrão detectado)"

    def finalize(self) -> "ScanResult":
        """Ordena achados por gravidade/arquivo/linha e atualiza o score de risco."""
        self.findings.sort(
            key=lambda f: (-f.severity.rank, f.file_path.lower(), f.line, f.rule_id)
        )
        self.risk_score, self.risk_level = calculate_risk_score(self.findings)
        return self

    def summary_by_severity(self) -> dict[str, int]:
        counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def summary_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.category] = counts.get(finding.category, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "total_findings": len(self.findings),
                "total_ignored": len(self.ignored_findings),
                "total_errors": len(self.errors),
                "scanned_files_count": len(self.scanned_files),
                "skipped_files_count": len(self.skipped_files),
                "duration_ms": round(self.duration_ms, 2),
                "risk_score": self.risk_score,
                "risk_level": self.risk_level,
                "by_severity": self.summary_by_severity(),
                "by_category": self.summary_by_category(),
            },
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "findings": [f.to_dict() for f in self.findings],
            "ignored_findings": [ig.to_dict() for ig in self.ignored_findings],
            "errors": [err.to_dict() for err in self.errors],
            "limitations_notice": (
                "O CodeGuard realiza análise estática leve baseada em regras conhecidas (regex e AST). "
                "Ausência de achados não garante ausência de vulnerabilidades nem substitui revisão humana ou SAST completo."
            ),
        }
