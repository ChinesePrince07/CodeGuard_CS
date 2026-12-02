"""Núcleo de análise do CodeGuard."""

from codeguard.core.models import (
    Finding,
    IgnoredFinding,
    Rule,
    ScanConfig,
    ScanError,
    ScanResult,
    Severity,
)
from codeguard.core.rule_loader import load_rules, validate_rule_dict
from codeguard.core.scanner import CodeGuardScanner, detect_language

__all__ = [
    "CodeGuardScanner",
    "Finding",
    "IgnoredFinding",
    "Rule",
    "ScanConfig",
    "ScanError",
    "ScanResult",
    "Severity",
    "detect_language",
    "load_rules",
    "validate_rule_dict",
]
