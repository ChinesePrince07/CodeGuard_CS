"""Orquestrador principal de análise do CodeGuard (RF-01 a RF-11, RF-32 a RF-35, RNF-04)."""

from __future__ import annotations

import fnmatch
import io
import lzma
import os
import re
import time
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Optional

from codeguard.core.ast_engine import apply_ast_rules
from codeguard.core.models import (
    Rule,
    ScanConfig,
    ScanError,
    ScanResult,
)
from codeguard.core.regex_engine import apply_regex_rules, extract_context
from codeguard.core.rule_loader import load_rules

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

CONFIG_FILENAMES: set[str] = {
    "requirements.txt",
    "requirements-dev.txt",
    "package.json",
}


def _strip_common_indent(code: str) -> tuple[str, str]:
    """
    Remove o recuo comum de um trecho colado, sem alterar a numeração das linhas.

    Diferente de textwrap.dedent, linhas só de comentário não entram no cálculo: um comentário
    na coluna 0 no meio de um bloco recuado é Python válido. Retorna (código, recuo removido).
    """
    lines = code.splitlines(keepends=True)
    indents = [
        line[: len(line) - len(line.lstrip(" \t"))]
        for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    ]
    margin = os.path.commonprefix(indents)
    if not margin:
        return code, ""
    return "".join(line.removeprefix(margin) for line in lines), margin


def detect_language(filename: Optional[str] = None, content: str = "") -> Optional[str]:
    """
    Detecta a linguagem pela extensão/nome do arquivo ou por heurística de conteúdo (RF-04).
    Retorna 'python', 'javascript', 'config' ou None quando não suportada.
    """
    if filename:
        base = os.path.basename(filename).lower()
        if base in CONFIG_FILENAMES or (base.startswith("requirements") and base.endswith(".txt")):
            return "config"
        _, ext = os.path.splitext(base)
        if ext in EXTENSION_LANGUAGE_MAP:
            return EXTENSION_LANGUAGE_MAP[ext]
        # Se há extensão explícita desconhecida, sinaliza como não suportada
        if ext:
            return None

    # Heurística por conteúdo para trechos colados sem extensão
    sample = content.strip()
    if not sample:
        return None

    js_signals = (
        r"\b(const|let|var)\s+[A-Za-z_$]",
        r"\bfunction\s+[A-Za-z_$]*\s*\(",
        r"=>\s*\{",
        r"\brequire\s*\(",
        r"\bmodule\.exports\b",
        r"\bconsole\.(log|error|warn)\s*\(",
        r"\bdocument\.(getElementById|write|querySelector)\b",
        r"\bres\.(send|json|status|cookie)\s*\(",
    )
    py_signals = (
        r"^\s*def\s+[A-Za-z_]\w*\s*\(",
        r"^\s*from\s+[A-Za-z0-9_.]+\s+import\s+",
        r"^\s*import\s+[A-Za-z0-9_.]+",
        r"@app\.(route|get|post|put|delete)",
        r"\bNone\b|\bTrue\b|\bFalse\b",
        r"\bos\.environ\b|\bsubprocess\.",
    )

    js_score = sum(1 for pat in js_signals if re.search(pat, sample, re.MULTILINE))
    py_score = sum(1 for pat in py_signals if re.search(pat, sample, re.MULTILINE))

    if js_score > py_score and js_score >= 1:
        return "javascript"
    if py_score >= 1:
        return "python"
    if sample.startswith("{") and '"dependencies"' in sample:
        return "config"
    # Fallback amigável em colagem curta (ex.: API_KEY = "sk-12345678")
    return "python"


def parse_excluded_dirs(text: str) -> set[str]:
    """Converte o texto do campo "Pastas excluídas" (separado por vírgulas) no conjunto exato de pastas.

    A configuração deve ser ATRIBUÍDA a partir deste resultado (não acrescentada ao padrão), para que
    remover uma pasta do texto (ex.: ``env``) realmente a reinclua na análise (RF-35).
    """
    return {part.strip() for part in text.split(",") if part.strip()}


def format_excluded_dirs(folders: set[str]) -> str:
    """Texto inicial do campo de pastas excluídas, montado a partir da configuração real."""
    return ", ".join(sorted(folders))


def _is_unsafe_archive_path(entry_name: str) -> bool:
    """Proteção contra Path Traversal / Zip Slip (RNF-04)."""
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return True
    parts = PurePosixPath(normalized).parts
    return ".." in parts


class CodeGuardScanner:
    """Scanner principal: aplica catálogo de regras sobre trechos, arquivos, diretórios ou .zip."""

    def __init__(
        self,
        rules: Optional[list[Rule]] = None,
        rules_dir: Optional[Path | str] = None,
        config: Optional[ScanConfig] = None,
    ) -> None:
        self.all_rules: list[Rule] = rules if rules is not None else load_rules(rules_dir)
        self.config: ScanConfig = config or ScanConfig()

    def active_rules(self) -> list[Rule]:
        """Filtra regras ativas conforme habilitação/desabilitação e severidade mínima (RF-17, RF-34)."""
        selected: list[Rule] = []
        for rule in self.all_rules:
            if not rule.enabled:
                continue
            if self.config.enabled_rule_ids is not None and rule.id not in self.config.enabled_rule_ids:
                continue
            if rule.id in self.config.disabled_rule_ids:
                continue
            if rule.severity.rank < self.config.min_severity.rank:
                continue
            selected.append(rule)
        return selected

    def _is_excluded_path(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/")
        parts = [p for p in norm.split("/") if p and p != "."]
        for part in parts[:-1]:
            if part in self.config.excluded_dirs:
                return True
        for pattern in self.config.excluded_patterns:
            if fnmatch.fnmatch(norm, pattern) or fnmatch.fnmatch(os.path.basename(norm), pattern):
                return True
        return False

    def _file_limit_reached(self, result: ScanResult) -> bool:
        """Limite GLOBAL de arquivos: conta tudo que já foi analisado nesta execução (uploads, zips e pastas)."""
        return len(result.scanned_files) >= self.config.max_files_count

    def _scan_single_text(
        self,
        content: str,
        display_path: str,
        language: Optional[str],
        rules: list[Rule],
        result: ScanResult,
    ) -> None:
        detected_lang = language or detect_language(filename=display_path, content=content)
        if not detected_lang:
            result.skipped_files.append(
                {"file": display_path, "reason": "Linguagem ou extensão não suportada"}
            )
            return

        result.scanned_files.append(display_path)

        regex_findings, regex_ignored = apply_regex_rules(
            content=content,
            file_path=display_path,
            language=detected_lang,
            rules=rules,
        )
        file_findings = list(regex_findings)
        file_ignored = list(regex_ignored)

        if detected_lang == "python":
            ast_findings, ast_ignored, ast_errors = apply_ast_rules(
                content=content,
                file_path=display_path,
                rules=rules,
            )
            file_findings.extend(ast_findings)
            file_ignored.extend(ast_ignored)
            result.errors.extend(ast_errors)

        # Deduplicação apenas dentro do arquivo atual: uma ocorrência por (linha, regra).
        # Arquivos distintos com mesmo nome/linha/regra nunca se anulam.
        seen: set[tuple[int, str]] = set()
        for finding in file_findings:
            key = (finding.line, finding.rule_id)
            if key not in seen:
                seen.add(key)
                result.findings.append(finding)
        seen_ignored: set[tuple[int, str]] = set()
        for ig in file_ignored:
            key = (ig.line, ig.rule_id)
            if key not in seen_ignored:
                seen_ignored.add(key)
                result.ignored_findings.append(ig)

    def scan_snippet(
        self,
        code: str,
        language: Optional[str] = None,
        virtual_filename: str = "trecho_colado",
    ) -> ScanResult:
        """Analisa um trecho de código colado diretamente pelo usuário (RF-02)."""
        t0 = time.perf_counter()
        result = ScanResult()

        if not code or not code.strip():
            result.errors.append(
                ScanError(
                    file_path=virtual_filename,
                    error_type="EmptyInput",
                    message="O trecho de código enviado está vazio.",
                )
            )
            result.duration_ms = (time.perf_counter() - t0) * 1000
            return result.finalize()

        encoded_len = len(code.encode("utf-8", errors="replace"))
        if encoded_len > self.config.max_file_size_bytes:
            result.errors.append(
                ScanError(
                    file_path=virtual_filename,
                    error_type="FileTooLarge",
                    message=(
                        f"Trecho excede o limite máximo permitido de "
                        f"{self.config.max_file_size_bytes // 1024} KB."
                    ),
                )
            )
            result.duration_ms = (time.perf_counter() - t0) * 1000
            return result.finalize()

        # Trecho copiado do meio de uma função vem recuado, o que seria erro de sintaxe em Python.
        source, margin = _strip_common_indent(code)
        chosen_lang = language.lower() if language and language != "auto" else detect_language(None, source)
        rules = self.active_rules()
        self._scan_single_text(source, virtual_filename, chosen_lang, rules, result)
        if margin:
            # Coluna e contexto voltam a corresponder ao texto que o usuário colou.
            original_lines = code.splitlines()
            for finding in result.findings:
                if original_lines[finding.line - 1].startswith(margin):
                    finding.column += len(margin)
                finding.context_before, finding.context_after = extract_context(original_lines, finding.line)
        result.duration_ms = (time.perf_counter() - t0) * 1000
        return result.finalize()

    def scan_uploaded_files(self, files: list[tuple[str, bytes]]) -> ScanResult:
        """
        Analisa um ou mais arquivos enviados por upload (incluindo arquivos .zip) em memória (RF-01, RF-03, RF-05).
        Nunca grava nem executa arquivos não confiáveis em disco (RNF-04).
        """
        t0 = time.perf_counter()
        result = ScanResult()
        rules = self.active_rules()

        name_counts: dict[str, int] = {}
        for filename, raw_bytes in files:
            if filename.lower().endswith(".zip"):
                self._scan_zip_bytes(raw_bytes, filename, rules, result)
                continue

            if self._file_limit_reached(result):
                result.skipped_files.append(
                    {"file": filename, "reason": "Limite máximo de arquivos atingido"}
                )
                continue

            if self._is_excluded_path(filename):
                result.skipped_files.append({"file": filename, "reason": "Pasta ou padrão excluído"})
                continue

            if len(raw_bytes) > self.config.max_file_size_bytes:
                result.errors.append(
                    ScanError(
                        file_path=filename,
                        error_type="FileTooLarge",
                        message=(
                            f"Arquivo ({len(raw_bytes) // 1024} KB) excede o limite de "
                            f"{self.config.max_file_size_bytes // 1024} KB."
                        ),
                    )
                )
                continue

            if b"\x00" in raw_bytes[:4096]:
                result.errors.append(
                    ScanError(
                        file_path=filename,
                        error_type="BinaryFile",
                        message="Arquivo binário não suportado para análise de código-fonte.",
                    )
                )
                continue

            try:
                text = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                # latin-1 decodifica qualquer sequência de bytes, então não há segunda falha possível.
                text = raw_bytes.decode("latin-1")

            lang = detect_language(filename=filename, content=text)
            if lang is None:
                # Não suportado: ignora sem consumir o limite de arquivos (Item 8)
                result.skipped_files.append({"file": filename, "reason": "Linguagem ou extensão não suportada"})
                continue
            # Nomes repetidos ganham sufixo de exibição (app.py, app.py (2)); a linguagem já foi
            # detectada pelo nome original, então o sufixo não afeta a análise.
            name_counts[filename] = name_counts.get(filename, 0) + 1
            display_name = filename if name_counts[filename] == 1 else f"{filename} ({name_counts[filename]})"
            self._scan_single_text(text, display_name, lang, rules, result)
        result.duration_ms = (time.perf_counter() - t0) * 1000
        return result.finalize()

    def _scan_zip_bytes(
        self,
        raw_bytes: bytes,
        archive_name: str,
        rules: list[Rule],
        result: ScanResult,
    ) -> None:
        """Inspeciona arquivo .zip em memória com defesas contra ZipSlip e ZipBomb (RF-03, RF-05, RNF-04)."""
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            # .zip truncado ou adulterado pode falhar com outras exceções além de BadZipFile (RF-11).
            result.errors.append(
                ScanError(
                    file_path=archive_name,
                    error_type="BadZipFile",
                    message="Arquivo .zip inválido ou corrompido.",
                )
            )
            return

        max_file = self.config.max_file_size_bytes

        with zf:
            infos = [info for info in zf.infolist() if not info.is_dir()]

            total_uncompressed = 0
            for info in infos:
                entry_path = info.filename
                if _is_unsafe_archive_path(entry_path):
                    result.errors.append(
                        ScanError(
                            file_path=f"{archive_name}:{entry_path}",
                            error_type="UnsafeArchivePath",
                            message="Caminho potencialmente malicioso (Path Traversal / Zip Slip) bloqueado.",
                        )
                    )
                    continue

                if self._is_excluded_path(entry_path):
                    result.skipped_files.append(
                        {"file": entry_path, "reason": "Pasta ou padrão excluído"}
                    )
                    continue

                # Extensão não suportada: ignora sem consumir o limite de arquivos (Itens 6 e 8)
                if detect_language(filename=entry_path, content="") is None:
                    result.skipped_files.append(
                        {"file": entry_path, "reason": "Linguagem ou extensão não suportada"}
                    )
                    continue

                # O limite é global e conta apenas arquivos realmente analisados (Item 6)
                if self._file_limit_reached(result):
                    result.skipped_files.append(
                        {"file": entry_path, "reason": "Limite máximo de arquivos atingido"}
                    )
                    continue

                # Tamanho declarado no cabeçalho: descarta cedo, sem ler nada (Item 7).
                # O cabeçalho pode ser falsificado, então a leitura abaixo também é limitada.
                if info.file_size > max_file:
                    result.errors.append(
                        ScanError(
                            file_path=entry_path,
                            error_type="FileTooLarge",
                            message=f"Arquivo interno excede o limite de {max_file // 1024} KB.",
                        )
                    )
                    continue

                # Leitura limitada: nunca descompacta mais que o limite por arquivo (anti-ZipBomb real).
                try:
                    with zf.open(info) as fh:
                        data = fh.read(max_file + 1)
                except (
                    RuntimeError,
                    ValueError,
                    EOFError,
                    OSError,
                    NotImplementedError,
                    zipfile.BadZipFile,
                    zlib.error,
                    lzma.LZMAError,
                ) as exc:
                    result.errors.append(
                        ScanError(
                            file_path=f"{archive_name}:{entry_path}",
                            error_type="ZipEntryError",
                            message=f"Não foi possível ler a entrada '{entry_path}': {exc}",
                        )
                    )
                    continue

                if len(data) > max_file:
                    result.errors.append(
                        ScanError(
                            file_path=entry_path,
                            error_type="FileTooLarge",
                            message=(
                                f"Arquivo interno excede o limite de {max_file // 1024} KB "
                                f"(tamanho real maior que o declarado no cabeçalho do .zip)."
                            ),
                        )
                    )
                    continue

                total_uncompressed += len(data)
                if total_uncompressed > self.config.max_zip_uncompressed_bytes:
                    result.errors.append(
                        ScanError(
                            file_path=archive_name,
                            error_type="ZipSizeLimitExceeded",
                            message=(
                                f"Tamanho total descompactado excede o limite de segurança de "
                                f"{self.config.max_zip_uncompressed_bytes // (1024 * 1024)} MB."
                            ),
                        )
                    )
                    break

                if b"\x00" in data[:4096]:
                    result.skipped_files.append(
                        {"file": entry_path, "reason": "Arquivo binário ignorado"}
                    )
                    continue

                try:
                    text = data.decode("utf-8-sig")
                except UnicodeDecodeError:
                    text = data.decode("latin-1", errors="replace")

                lang = detect_language(filename=entry_path, content=text)
                self._scan_single_text(text, entry_path, lang, rules, result)

    def scan_path(self, target_path: Path | str) -> ScanResult:
        """Analisa um arquivo individual, arquivo .zip ou diretório local via CLI/testes (RF-09, RF-31)."""
        t0 = time.perf_counter()
        result = ScanResult()
        path = Path(target_path)

        if not path.exists():
            result.errors.append(
                ScanError(
                    file_path=str(target_path),
                    error_type="FileNotFound",
                    message=f"Caminho não encontrado: {target_path}",
                )
            )
            result.duration_ms = (time.perf_counter() - t0) * 1000
            return result.finalize()

        rules = self.active_rules()

        if path.is_file():
            if path.suffix.lower() == ".zip":
                self._scan_zip_bytes(path.read_bytes(), str(path.name), rules, result)
            else:
                self._scan_disk_file(path, path.name, rules, result)
            result.duration_ms = (time.perf_counter() - t0) * 1000
            return result.finalize()

        # Percorre pasta recursivamente respeitando exclusões e limites
        collected_files: list[Path] = []
        for root, dirs, filenames in os.walk(path):
            dirs[:] = sorted([d for d in dirs if d not in self.config.excluded_dirs])
            for fname in sorted(filenames):
                fpath = Path(root) / fname
                rel = str(fpath.relative_to(path)).replace("\\", "/")
                if self._is_excluded_path(rel):
                    result.skipped_files.append({"file": rel, "reason": "Pasta ou padrão excluído"})
                    continue
                # Arquivo com extensão/linguagem não suportada: ignora sem consumir o limite (Item 8)
                if detect_language(filename=fname, content="") is None:
                    result.skipped_files.append({"file": rel, "reason": "Linguagem ou extensão não suportada"})
                    continue
                collected_files.append(fpath)

        for idx, fpath in enumerate(collected_files):
            rel = str(fpath.relative_to(path)).replace("\\", "/")
            if idx >= self.config.max_files_count:
                result.skipped_files.append(
                    {"file": rel, "reason": "Limite máximo de arquivos atingido"}
                )
                continue
            self._scan_disk_file(fpath, rel, rules, result)

        result.duration_ms = (time.perf_counter() - t0) * 1000
        return result.finalize()

    def _scan_disk_file(
        self,
        fpath: Path,
        display_path: str,
        rules: list[Rule],
        result: ScanResult,
    ) -> None:
        try:
            size = fpath.stat().st_size
            if size > self.config.max_file_size_bytes:
                result.errors.append(
                    ScanError(
                        file_path=display_path,
                        error_type="FileTooLarge",
                        message=(
                            f"Arquivo ({size // 1024} KB) excede o limite de "
                            f"{self.config.max_file_size_bytes // 1024} KB."
                        ),
                    )
                )
                return
            raw = fpath.read_bytes()
        except OSError as exc:
            result.errors.append(
                ScanError(
                    file_path=display_path,
                    error_type="OSError",
                    message=f"Erro ao ler arquivo: {exc}",
                )
            )
            return

        if b"\x00" in raw[:4096]:
            result.skipped_files.append({"file": display_path, "reason": "Arquivo binário ignorado"})
            return

        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="replace")

        lang = detect_language(filename=display_path, content=text)
        self._scan_single_text(text, display_path, lang, rules, result)