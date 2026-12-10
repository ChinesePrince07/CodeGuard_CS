"""Testes das funções auxiliares da interface (codeguard/ui/app.py): arquivos ignorados (RF-01, RF-05)
e nome do trecho colado (RF-02, RF-04)."""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from codeguard.ui.app import (
    classify_uploads,
    empty_state_kind,
    snippet_virtual_name,
)


def fake_detector(name, content=None):
    """Detector falso, para os testes não dependerem do scanner."""
    if name is None:
        if "const " in (content or ""):
            return "javascript"
        if "def " in (content or ""):
            return "python"
        return None
    if name.endswith(".py"):
        return "python"
    if name == "requirements.txt":
        return "config"
    return None


class TestClassifyUploads(unittest.TestCase):
    def test_supported_file_is_not_ignored(self) -> None:
        supported, ignored = classify_uploads(["app.py", "requirements.txt"], detector=fake_detector)
        self.assertEqual(supported, ["app.py", "requirements.txt"])
        self.assertEqual(ignored, [])

    def test_unsupported_files_are_ignored(self) -> None:
        supported, ignored = classify_uploads(["notas.txt", "planilha.xlsx"], detector=fake_detector)
        self.assertEqual(supported, [])
        self.assertEqual(ignored, ["notas.txt", "planilha.xlsx"])

    def test_zip_counts_as_supported(self) -> None:
        supported, ignored = classify_uploads(["projeto.ZIP"], detector=fake_detector)
        self.assertEqual(supported, ["projeto.ZIP"])
        self.assertEqual(ignored, [])

    def test_mixed_upload_separates_both_groups(self) -> None:
        supported, ignored = classify_uploads(["app.py", "notas.txt"], detector=fake_detector)
        self.assertEqual((supported, ignored), (["app.py"], ["notas.txt"]))

    def test_real_detector_known_cases(self) -> None:
        supported, ignored = classify_uploads(["app.py", "imagem.png"])
        self.assertEqual((supported, ignored), (["app.py"], ["imagem.png"]))

class TestSnippetVirtualName(unittest.TestCase):
    def test_explicit_language_choices(self) -> None:
        self.assertEqual(snippet_virtual_name("python", "x"), "trecho.py")
        self.assertEqual(snippet_virtual_name("javascript", "x"), "trecho.js")
        self.assertEqual(snippet_virtual_name("config", "x"), "requirements.txt")

    def test_auto_detects_python_and_javascript(self) -> None:
        self.assertEqual(snippet_virtual_name("auto", "def f(): pass", detector=fake_detector), "trecho.py")
        self.assertEqual(snippet_virtual_name("auto", "const a = 1", detector=fake_detector), "trecho.js")

    def test_auto_falls_back_when_language_unknown(self) -> None:
        self.assertEqual(snippet_virtual_name("auto", "???", detector=fake_detector), "trecho_colado")


class EmptyStateKindTests(unittest.TestCase):
    def test_clean_when_no_errors(self) -> None:
        result = SimpleNamespace(errors=[])
        self.assertEqual(empty_state_kind(result, None), "clean")

    def test_failed_when_there_are_errors(self) -> None:
        result = SimpleNamespace(errors=[object()])
        self.assertEqual(empty_state_kind(result, None), "failed")

    def test_no_supported_files_has_priority(self) -> None:
        result = SimpleNamespace(errors=[object()])
        info = {"supported": 0, "ignored": ["notas.txt"]}
        self.assertEqual(empty_state_kind(result, info), "no_supported")


if __name__ == "__main__":
    unittest.main()
