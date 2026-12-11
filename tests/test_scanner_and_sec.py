"""
Testes ponta a ponta de integração, segurança da própria ferramenta (RNF-04, RF-05),
supressão de falsos positivos (RF-32, RF-33), exportação (RF-28, RF-29), CLI (RF-31)
e benchmark sobre gabarito (Seção 7).
"""

from __future__ import annotations

import io
import json
import lzma
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from codeguard.cli import main as cli_main
from codeguard.core.ai_assistant import generate_ai_assistance
from codeguard.core.models import ScanConfig, Severity
from codeguard.core.scanner import CodeGuardScanner, detect_language
from codeguard.report.exporter import (
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from codeguard.report.metrics import evaluate_against_ground_truth

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"


class TestScannerSecurityAndFeatures(unittest.TestCase):
    def test_language_detection_by_extension_and_content(self) -> None:
        self.assertEqual(detect_language("app.py"), "python")
        self.assertEqual(detect_language("server.js"), "javascript")
        self.assertEqual(detect_language("requirements.txt"), "config")
        self.assertIsNone(detect_language("imagem.png"))
        self.assertEqual(detect_language(None, "const x = () => { console.log(1); };"), "javascript")
        self.assertEqual(detect_language(None, "def soma(a, b):\n    return a + b"), "python")

    def test_suppression_codeguard_ignore_all_and_specific(self) -> None:
        code = (
            'API_KEY = "sk-1234567890abcdef"  # codeguard:ignore CG-001\n'
            'OUTRA_API_KEY = "sk-abcdef1234567890"  # codeguard:ignore CG-999\n'
            "os.system('whoami')  # codeguard:ignore\n"
        )
        scanner = CodeGuardScanner()
        res = scanner.scan_snippet(code, language="python", virtual_filename="supressao.py")

        # Linha 1 e Linha 3 suprimidas; Linha 2 (ignorou só CG-999) continua gerando CG-001
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].line, 2)
        self.assertEqual(res.findings[0].rule_id, "CG-001")
        self.assertEqual(len(res.ignored_findings), 2)

    def _scan_rule(self, rule_id: str, code: str, language: str, filename: str):
        scanner = CodeGuardScanner(config=ScanConfig(enabled_rule_ids={rule_id}))
        return scanner.scan_snippet(code, language=language, virtual_filename=filename)

    def test_js_inline_block_comment_does_not_hide_code(self) -> None:
        res = self._scan_rule("CG-005", "/* nota */ eval(userInput);\n", "javascript", "a.js")
        self.assertEqual([f.line for f in res.findings], [1])

    def test_js_code_after_block_comment_end_is_analyzed(self) -> None:
        code = "/* inicio\n   meio */ eval(userInput);\n"
        res = self._scan_rule("CG-005", code, "javascript", "a.js")
        self.assertEqual([f.line for f in res.findings], [2])

    def test_js_comment_marker_inside_string_does_not_hide_code(self) -> None:
        res = self._scan_rule("CG-005", 'const s = "/*"; eval(x);\n', "javascript", "a.js")
        self.assertEqual(len(res.findings), 1)

    def test_js_commented_code_is_not_flagged(self) -> None:
        code = "// eval(x)\n/* eval(y)\n   eval(z) */\n"
        res = self._scan_rule("CG-005", code, "javascript", "a.js")
        self.assertEqual(res.findings, [])

    def test_mask_comments_preserves_columns_and_lines(self) -> None:
        from codeguard.core.source_utils import mask_comments

        code = 'x = "a # b"  # real\ny = 1  # outro\n'
        masked, comments = mask_comments(code, "python")
        self.assertEqual(len(masked), len(code))
        self.assertEqual(masked.splitlines()[0].rstrip(), 'x = "a # b"')
        self.assertEqual(comments, ["# real", "# outro"])

    def test_suppression_marker_inside_string_does_not_suppress_python(self) -> None:
        res = self._scan_rule("CG-005", 'eval(x + "codeguard:ignore")\n', "python", "a.py")
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.ignored_findings, [])

    def test_suppression_marker_inside_string_does_not_suppress_js(self) -> None:
        res = self._scan_rule("CG-005", 'eval(x + "codeguard:ignore");\n', "javascript", "a.js")
        self.assertEqual(len(res.findings), 1)

    def test_suppression_in_real_comment_still_works(self) -> None:
        py = self._scan_rule("CG-005", "eval(x)  # codeguard:ignore\n", "python", "a.py")
        js = self._scan_rule("CG-005", "eval(x); // codeguard:ignore\n", "javascript", "a.js")
        self.assertEqual((py.findings, len(py.ignored_findings)), ([], 1))
        self.assertEqual((js.findings, len(js.ignored_findings)), ([], 1))

    def test_suppression_on_previous_comment_line_in_regex_rules(self) -> None:
        for comment in ("// codeguard:ignore CG-005", "/* codeguard:ignore */"):
            res = self._scan_rule("CG-005", f"{comment}\neval(x);\n", "javascript", "a.js")
            self.assertEqual((res.findings, len(res.ignored_findings)), ([], 1), comment)

        xss = "# codeguard:ignore CG-007\nhtml = render_template_string(user_input)\n"
        res = self._scan_rule("CG-007", xss, "python", "a.py")
        self.assertEqual((res.findings, len(res.ignored_findings)), ([], 1))

    def test_suppression_beside_code_does_not_reach_next_line(self) -> None:
        code = "foo(); // codeguard:ignore CG-005\neval(x);\n"
        res = self._scan_rule("CG-005", code, "javascript", "a.js")
        self.assertEqual([f.line for f in res.findings], [2])
        self.assertEqual(res.ignored_findings, [])

    def test_indented_snippet_matches_unindented(self) -> None:
        flat = "x = 1\neval(x)\n"
        for indent in ("    ", "\t"):
            code = "".join(indent + ln for ln in flat.splitlines(keepends=True))
            res = self._scan_rule("CG-005", code, "python", "a.py")
            ref = self._scan_rule("CG-005", flat, "python", "a.py")
            self.assertEqual(res.errors, [])
            self.assertEqual([(f.rule_id, f.line) for f in res.findings], [(f.rule_id, f.line) for f in ref.findings])
            self.assertEqual(res.findings[0].column, ref.findings[0].column + len(indent))
            self.assertEqual(res.findings[0].context_before, [f"1: {indent}x = 1"])

    def test_indented_snippet_with_comment_at_column_zero(self) -> None:
        code = "    a = 1\n# nota\n    eval(a)\n"
        res = self._scan_rule("CG-005", code, "python", "a.py")
        self.assertEqual([f.line for f in res.findings], [3])

    def test_codeguard_ignore_on_decorated_routes(self) -> None:
        # 1. Marcador na linha do def
        on_def = self._scan_rule(
            "CG-013",
            '@app.route("/admin")\ndef admin():  # codeguard:ignore CG-013\n    return "ok"\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(on_def.findings), 0)
        self.assertEqual(len(on_def.ignored_findings), 1)
        self.assertEqual(on_def.ignored_findings[0].rule_id, "CG-013")

        # 2. Marcador na linha do decorador
        on_decorator = self._scan_rule(
            "CG-013",
            '@app.route("/admin")  # codeguard:ignore CG-013\ndef admin():\n    return "ok"\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(on_decorator.findings), 0)
        self.assertEqual(len(on_decorator.ignored_findings), 1)
        self.assertEqual(on_decorator.ignored_findings[0].rule_id, "CG-013")

        # 3. Marcador na linha imediatamente acima do primeiro decorador
        above_decorator = self._scan_rule(
            "CG-013",
            '# codeguard:ignore CG-013\n@app.route("/admin")\n@other_dec\ndef admin():\n    return "ok"\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(above_decorator.findings), 0)
        self.assertEqual(len(above_decorator.ignored_findings), 1)
        self.assertEqual(above_decorator.ignored_findings[0].rule_id, "CG-013")

        # 4. Também funciona para CG-014 (IDOR em rota decorada)
        idor_ignored = self._scan_rule(
            "CG-014",
            '@app.get("/users/<int:user_id>")  # codeguard:ignore CG-014\ndef get_user(user_id):\n    return User.query.get(user_id)\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(idor_ignored.findings), 0)
        self.assertEqual(len(idor_ignored.ignored_findings), 1)

        # 5. Ignore de outra regra (CG-001) não suprime CG-013
        wrong_rule = self._scan_rule(
            "CG-013",
            '@app.route("/admin")  # codeguard:ignore CG-001\ndef admin():\n    return "ok"\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(wrong_rule.findings), 1)
        self.assertEqual(len(wrong_rule.ignored_findings), 0)

        # 6. Marcador dentro de string não suprime
        in_string = self._scan_rule(
            "CG-013",
            'msg = "# codeguard:ignore CG-013"\n@app.route("/admin")\ndef admin():\n    return "# codeguard:ignore CG-013"\n',
            "python",
            "app.py",
        )
        self.assertEqual(len(in_string.findings), 1)
        self.assertEqual(len(in_string.ignored_findings), 0)

    def test_upload_homonym_files_get_distinct_display_names(self) -> None:
        res = CodeGuardScanner().scan_uploaded_files([("app.py", b"eval(a)"), ("app.py", b"eval(b)")])
        self.assertEqual(res.scanned_files, ["app.py", "app.py (2)"])
        self.assertEqual(sorted(f.file_path for f in res.findings), ["app.py", "app.py (2)"])

    def test_upload_many_unsupported_files_do_not_trigger_too_many_files(self) -> None:
        files = [(f"i{i}.png", b"x") for i in range(300)] + [("z.py", b"eval(a)")]
        res = CodeGuardScanner().scan_uploaded_files(files)
        self.assertFalse(any(e.error_type == "TooManyFiles" for e in res.errors))
        self.assertTrue(any(f.file_path == "z.py" for f in res.findings))

    def test_same_rule_same_line_is_reported_once_in_python_and_js(self) -> None:
        py = CodeGuardScanner().scan_snippet("os.system(a); os.system(b)\neval(x); eval(y)\n", language="python")
        self.assertEqual(sorted((f.rule_id, f.line) for f in py.findings), [("CG-005", 2), ("CG-006", 1)])
        js = CodeGuardScanner().scan_snippet("eval(x); eval(y)\n", language="javascript")
        self.assertEqual([(f.rule_id, f.line) for f in js.findings], [("CG-005", 1)])

    def test_cli_warns_about_unknown_disabled_rule(self) -> None:
        import contextlib
        import io as _io

        from codeguard.cli import main

        err = _io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(_io.StringIO()):
            code = main(["scan", str(Path(__file__).parent / "samples" / "flask_app" / "safe"), "--disable-rule", "CG-0088"])
        self.assertEqual(code, 0)
        self.assertIn("CG-0088", err.getvalue())

    def test_pathological_python_does_not_crash_scan(self) -> None:
        """RecursionError no ast.parse/checkers vira ScanError e não derruba o scan (nem os outros arquivos)."""
        deep = "x = " + "+".join(["1"] * 60000) + "\n"
        deep_attr = "x = a" + ".b" * 20000 + "\n"
        res = CodeGuardScanner().scan_uploaded_files(
            [("deep.py", deep.encode()), ("deep_attr.py", deep_attr.encode()), ("ok.py", b"eval(a)\n")]
        )
        self.assertTrue(any(f.file_path == "ok.py" for f in res.findings))
        failed = {e.file_path for e in res.errors if e.error_type in ("AstParseError", "SyntaxError")}
        self.assertEqual(failed, {"deep.py", "deep_attr.py"})

    def test_failing_ast_checker_is_reported_not_raised(self) -> None:
        from unittest import mock

        from codeguard.core import ast_engine

        def boom(tree, lines):
            raise RuntimeError("falha simulada")

        with mock.patch.dict(ast_engine.AST_CHECK_REGISTRY, {"command_injection": boom}):
            res = CodeGuardScanner().scan_snippet("eval(a)\nos.system(c)\n", language="python")
        self.assertTrue(any(e.error_type == "AstCheckError" for e in res.errors))
        self.assertTrue(any(f.rule_id == "CG-005" for f in res.findings))

    def test_sarif_uri_is_percent_encoded_and_markdown_code_span_is_safe(self) -> None:
        import json

        from codeguard.report.exporter import export_markdown, export_sarif

        res = CodeGuardScanner().scan_uploaded_files([("app.py", b"eval(a)"), ("app.py", b"eval(b)")])
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in json.loads(export_sarif(res))["runs"][0]["results"]]
        self.assertEqual(uris, ["app.py", "app.py%20%282%29"])

        res2 = CodeGuardScanner().scan_snippet("eval(`x`)\n", language="javascript")
        md = export_markdown(res2)
        self.assertIn("``eval(`x`)``", md)

    def test_zip_upload_and_zip_slip_protection(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("src/vuln.py", 'SECRET_KEY = "segredo-exposto-12345"\n')
            zf.writestr("../../etc/evil.py", 'SECRET_KEY = "tentativa-zip-slip"\n')
            zf.writestr("node_modules/pkg/index.js", 'const apiKey = "sk-1234567890abcdef";\n')

        scanner = CodeGuardScanner()
        res = scanner.scan_uploaded_files([("projeto.zip", buf.getvalue())])

        # src/vuln.py analisado; ../../etc/evil.py bloqueado com UnsafeArchivePath; node_modules ignorado
        self.assertEqual(res.scanned_files, ["src/vuln.py"])
        self.assertEqual(len(res.findings), 1)
        self.assertTrue(any(e.error_type == "UnsafeArchivePath" for e in res.errors))
        self.assertTrue(any("node_modules" in s["file"] for s in res.skipped_files))

    def test_file_with_bom_is_analyzed_in_upload_zip_and_path(self) -> None:
        raw = "eval(x)\n".encode("utf-8-sig")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("bom.py", raw)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "bom.py"
            path.write_bytes(raw)
            results = {
                "upload": CodeGuardScanner().scan_uploaded_files([("bom.py", raw)]),
                "zip": CodeGuardScanner().scan_uploaded_files([("projeto.zip", buffer.getvalue())]),
                "caminho": CodeGuardScanner().scan_path(path),
            }
        for origin, result in results.items():
            with self.subTest(origem=origin):
                self.assertEqual(result.errors, [])
                found = [(f.rule_id, f.line, f.column) for f in result.findings]
                self.assertEqual(found, [("CG-005", 1, 1)])

    def test_zip_encrypted_entry_does_not_abort_whole_archive(self) -> None:
        """Entrada criptografada (RuntimeError na leitura) gera ScanError e não impede as demais."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("vuln.py", 'SECRET_KEY = "sk-1234567890abcdef"\n')
            zf.writestr("encrypted.py", "conteudo qualquer\n")

        dados = buf.getvalue()
        original_open = zipfile.ZipFile.open

        def fake_open(self, name, *args, **kwargs):
            if getattr(name, "filename", name) == "encrypted.py":
                raise RuntimeError("Arquivo criptografado: senha requerida")
            return original_open(self, name, *args, **kwargs)

        with mock.patch("zipfile.ZipFile.open", fake_open):
            scanner = CodeGuardScanner()
            res = scanner.scan_uploaded_files([("projeto.zip", dados)])

        # vuln.py continua analisado (CG-001); encrypted.py vira ScanError, não exceção
        self.assertTrue(any(f.rule_id == "CG-001" for f in res.findings), "vuln.py deve continuar sendo analisado")
        self.assertTrue(
            any(e.error_type == "ZipEntryError" and "encrypted.py" in e.file_path for e in res.errors),
            "entrada criptografada deve gerar ZipEntryError",
        )

    def test_zip_bad_crc_entry_does_not_abort_whole_archive(self) -> None:
        """Entrada com CRC invalido (BadZipFile na leitura) gera ScanError e nao impede as demais."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("vuln.py", 'SECRET_KEY = "sk-1234567890abcdef"\n')
            zf.writestr("crc_bad.py", "x = 1\n")

        dados = bytearray(buf.getvalue())
        original_open = zipfile.ZipFile.open

        def fake_open(self, name, *args, **kwargs):
            if getattr(name, "filename", name) == "crc_bad.py":
                raise zipfile.BadZipFile("Bad CRC")
            return original_open(self, name, *args, **kwargs)

        with mock.patch("zipfile.ZipFile.open", fake_open):
            scanner = CodeGuardScanner()
            res = scanner.scan_uploaded_files([("projeto.zip", bytes(dados))])

        self.assertTrue(any(f.rule_id == "CG-001" for f in res.findings), "vuln.py deve continuar sendo analisado")
        self.assertTrue(
            any(e.error_type == "ZipEntryError" and "crc_bad.py" in e.file_path for e in res.errors),
            "entrada com CRC invalido deve gerar ZipEntryError",
        )

    def test_zip_excluded_dirs_do_not_count_toward_file_limit(self) -> None:
        """Pastas excluídas (node_modules) não contam no limite: app.py continua analisado."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("app.py", 'SECRET_KEY = "sk-1234567890abcdef"\n')
            for i in range(250):
                zf.writestr(f"node_modules/pkg_{i}/mod.js", 'const apiKey = "sk-1234567890abcdef";\n')

        scanner = CodeGuardScanner()
        res = scanner.scan_uploaded_files([("projeto.zip", buf.getvalue())])

        # app.py analisado (CG-001); node_modules excluídos, não contam no limite
        self.assertTrue(any(f.rule_id == "CG-001" for f in res.findings), "app.py deve ser analisado")
        self.assertFalse(
            any(e.error_type == "TooManyFilesInZip" for e in res.errors),
            "node_modules excluídos não devem disparar TooManyFilesInZip",
        )
        self.assertTrue(any("node_modules" in s["file"] for s in res.skipped_files))

    def test_zip_large_file_before_app_does_not_abort_archive(self) -> None:
        """Arquivo acima de max_file_size_bytes antes de app.py não impede app.py (Item 7)."""
        cfg = ScanConfig(max_file_size_bytes=100, max_zip_uncompressed_bytes=1000)
        scanner = CodeGuardScanner(config=cfg)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            # 2 arquivos de 600 bytes (excedem max_file_size=100 e somam 1200 > max_zip=1000)
            for i in range(2):
                zf.writestr(f"grande_{i}.py", "x = 1\n" * 120)  # ~600 bytes
            zf.writestr("app.py", 'SECRET_KEY = "sk-1234567890abcdef"\n')

        res = scanner.scan_uploaded_files([("projeto.zip", buf.getvalue())])

        # app.py deve ser analisado (CG-001); nenhum ZipSizeLimitExceeded por causa dos grandes
        self.assertTrue(any(f.rule_id == "CG-001" for f in res.findings), "app.py deve ser analisado")
        self.assertFalse(
            any(e.error_type == "ZipSizeLimitExceeded" for e in res.errors),
            "arquivos grandes individuais não devem disparar ZipSizeLimitExceeded",
        )

    def test_unsupported_files_do_not_consume_scan_limit(self) -> None:
        """Arquivos não suportados (imagens) não contam no limite: z.py continua analisado (Item 8)."""
        cfg = ScanConfig(max_files_count=3)
        scanner = CodeGuardScanner(config=cfg)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for i in range(200):
                (tmp / f"img_{i}.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 50)
            zpy = tmp / "z.py"
            zpy.write_text("eval(user_input)\n", encoding="utf-8")

            res = scanner.scan_path(tmp)

            # z.py deve ser analisado (CG-005), não pulado pelo limite de 3 arquivos
            self.assertTrue(any(f.rule_id == "CG-005" for f in res.findings), "z.py deve ser analisado")
            self.assertEqual(len(res.scanned_files), 1, "apenas z.py deve ser considerado analisado")
            self.assertTrue(any("png" in s["file"] for s in res.skipped_files))

    def test_homonym_files_keep_all_findings(self) -> None:
        """Dois arquivos com mesmo nome (app.py) geram dois achados, nao um (Item 9)."""
        scanner = CodeGuardScanner()
        res = scanner.scan_uploaded_files(
            [
                ("app.py", b"eval(user_input_a)\n"),
                ("app.py", b"eval(user_input_b)\n"),
            ]
        )
        cg005 = [f for f in res.findings if f.rule_id == "CG-005"]
        self.assertEqual(len(cg005), 2, "arquivos homonimos devem gerar achados separados")

    def test_oversized_file_limit_and_syntax_error_resilience(self) -> None:
        cfg = ScanConfig(max_file_size_bytes=200)
        scanner = CodeGuardScanner(config=cfg)

        oversized = b"x = 1\n" * 100  # 600 bytes > 200 bytes
        broken_py = b'API_KEY = "sk-1234567890abcdef"\ndef quebrado(:\n    pass\n'
        valid_js = b'const x = eval("2 + 2");\n'

        res = scanner.scan_uploaded_files(
            [
                ("grande.py", oversized),
                ("quebrado.py", broken_py),
                ("ok.js", valid_js),
            ]
        )

        error_types = {e.error_type for e in res.errors}
        self.assertIn("FileTooLarge", error_types)
        self.assertIn("SyntaxError", error_types)
        # Mesmo com erro em 2 arquivos, regex em quebrado.py e análise de ok.js continuam funcionando!
        found_rules = {f.rule_id for f in res.findings}
        self.assertIn("CG-001", found_rules)
        self.assertIn("CG-005", found_rules)

    def test_min_severity_and_rule_toggle(self) -> None:
        cfg = ScanConfig(min_severity=Severity.CRITICAL, disabled_rule_ids={"CG-005"})
        scanner = CodeGuardScanner(config=cfg)
        code = (
            'API_KEY = "sk-1234567890abcdef"\n'  # High -> filtrado por min_severity=CRITICAL
            "eval(user_code)\n"  # Critical -> desabilitado manualmente
            'os.system("id")\n'  # Critical -> deve permanecer!
        )
        res = scanner.scan_snippet(code, language="python")
        self.assertEqual([f.rule_id for f in res.findings], ["CG-006"])

    def test_exporters_escape_html_and_produce_valid_json_sarif(self) -> None:
        scanner = CodeGuardScanner()
        res = scanner.scan_snippet('el.innerHTML = "<script>alert(1)</script>" + userInput;', language="javascript")

        json_out = json.loads(export_json(res))
        self.assertEqual(json_out["summary"]["total_findings"], 1)

        html_out = export_html(res)
        # Garante que <script> literal do código analisado foi escapado no relatório HTML (RNF-04)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)

        md_out = export_markdown(res)
        self.assertIn("CG-007", md_out)

        sarif_out = json.loads(export_sarif(res))
        self.assertEqual(sarif_out["version"], "2.1.0")
        self.assertEqual(len(sarif_out["runs"][0]["results"]), 1)

    def test_optional_ai_assistant_local_mode(self) -> None:
        scanner = CodeGuardScanner()
        res = scanner.scan_snippet('API_KEY = "sk-1234567890abcdef"', language="python")
        ai_resp = generate_ai_assistance(res.findings[0], allow_external_api=False)
        self.assertIn("CG-001", ai_resp.explanation)
        self.assertIn("os.environ", ai_resp.suggested_fix)

    def test_extensibility_custom_yaml_rule_without_core_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_yaml = Path(tmpdir) / "cg_900_custom.yaml"
            custom_yaml.write_text(
                "id: CG-900\n"
                "name: Uso proibido de telnetlib\n"
                "languages: [python]\n"
                "severity: high\n"
                "category: A02:2021 - Cryptographic Failures\n"
                "cwe: CWE-319\n"
                "engine: regex\n"
                "pattern: '\\bimport\\s+telnetlib\\b'\n"
                "description: Telnet transmite credenciais sem criptografia.\n"
                "recommendation: Substitua Telnet por SSH (Paramiko).\n"
                "bad_example: 'import telnetlib'\n"
                "good_example: 'import paramiko'\n"
                "references:\n"
                "  - https://cwe.mitre.org/data/definitions/319.html\n",
                encoding="utf-8",
            )
            scanner = CodeGuardScanner(rules_dir=tmpdir)
            res = scanner.scan_snippet("import telnetlib\n", language="python")
            self.assertEqual([f.rule_id for f in res.findings], ["CG-900"])


class TestBenchmarkAndSampleProjects(unittest.TestCase):
    def test_all_sample_projects_match_ground_truth_and_safe_versions_have_zero_alerts(self) -> None:
        scanner = CodeGuardScanner()
        for project_name in ("flask_app", "express_app", "mixed_app"):
            proj_dir = SAMPLES_DIR / project_name
            vuln_res = scanner.scan_path(proj_dir / "vulnerable")
            safe_res = scanner.scan_path(proj_dir / "safe")
            gt_path = proj_dir / "ground_truth.json"

            self.assertEqual(
                len(safe_res.findings),
                0,
                f"Versão segura de {project_name} gerou alertas indevidos: {[f.to_dict() for f in safe_res.findings]}",
            )

            report = evaluate_against_ground_truth(vuln_res, gt_path, safe_result=safe_res, line_tolerance=0)
            self.assertEqual(
                report.fn,
                0,
                f"Falsos negativos em {project_name}: {report.missed_expected}",
            )
            self.assertEqual(
                report.fp,
                0,
                f"Falsos positivos inesperados em {project_name}: {report.unmatched_findings}",
            )
            self.assertGreaterEqual(report.precision, 0.95)
            self.assertGreaterEqual(report.recall, 0.95)

    def test_cli_commands_work_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "out.json"
            rc = cli_main(
                [
                    "scan",
                    str(SAMPLES_DIR / "flask_app" / "vulnerable"),
                    "--format",
                    "json",
                    "--output",
                    str(json_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json_out.exists())
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertGreater(parsed["summary"]["total_findings"], 10)

            rc_rules = cli_main(["rules"])
            self.assertEqual(rc_rules, 0)

    def test_cli_scan_missing_target_returns_2(self) -> None:
        """Caminho inexistente (ou --fail-on-findings com erro FileNotFound) retorna codigo 2."""
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "nao_existe" / "app.py"
            output = io.StringIO()
            with redirect_stdout(output):
                rc = cli_main(["scan", str(missing), "--fail-on-findings"])
            self.assertEqual(rc, 2, "caminho inexistente deve retornar 2")
            report = output.getvalue()
            self.assertIn("Nenhum arquivo foi analisado.", report)
            self.assertIn("FileNotFound", report)
            self.assertNotIn("Score de Risco", report)
            self.assertNotIn("Nenhum padrão inseguro foi detectado", report)

            # Caminho existente sem achados -> 0
            limpo = Path(tmpdir) / "limpo.py"
            limpo.write_text("x = 1\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                rc_ok = cli_main(["scan", str(limpo)])
            self.assertEqual(rc_ok, 0, "arquivo limpo sem --fail-on-findings deve retornar 0")
            self.assertIn("Score de Risco      : 0/100", output.getvalue())
            self.assertIn("Nenhum padrão inseguro foi detectado", output.getvalue())

    def test_cli_scan_directory_without_supported_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "notas.txt").write_text("Notas\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli_main(["scan", tmpdir]), 0)

        report = output.getvalue()
        self.assertIn("Nenhum arquivo foi analisado.", report)
        self.assertNotIn("Score de Risco", report)
        self.assertNotIn("Nenhum padrão inseguro foi detectado", report)

    def test_cli_scan_warns_when_some_files_could_not_be_analyzed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "limpo.py").write_text("x = 1\n", encoding="utf-8")
            (root / "grande.py").write_bytes(b"#" * (ScanConfig().max_file_size_bytes + 1))
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli_main(["scan", tmpdir]), 0)

        report = output.getvalue()
        self.assertIn("Arquivos analisados : 1", report)
        self.assertIn("Análise incompleta", report)
        self.assertIn("Score de Risco      : 0/100", report)
        self.assertIn("grande.py [FileTooLarge]", report)
        self.assertNotIn("Nenhum padrão inseguro foi detectado", report)

    def test_cli_scan_corrupted_zip_returns_2(self) -> None:
        """Pacote .zip corrompido retorna codigo 2, com ou sem --fail-on-findings."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ruim = Path(tmpdir) / "ruim.zip"
            ruim.write_bytes(b"lixo")
            self.assertEqual(cli_main(["scan", str(ruim)]), 2)
            self.assertEqual(cli_main(["scan", str(ruim), "--fail-on-findings"]), 2)

    def test_truncated_zip_does_not_abort_other_files(self) -> None:
        """.zip sem os primeiros bytes vira ScanError; os demais arquivos seguem analisados (RF-11)."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.py", "eval(x)\n")
        cut = buf.getvalue()[10:]

        res = CodeGuardScanner().scan_uploaded_files([("ruim.zip", cut), ("ok.py", b"eval(y)\n")])
        self.assertEqual(res.scanned_files, ["ok.py"])
        self.assertTrue(res.findings)
        self.assertEqual([e.error_type for e in res.errors], ["ZipEntryError"])

        with tempfile.TemporaryDirectory() as tmpdir:
            ruim = Path(tmpdir) / "ruim.zip"
            ruim.write_bytes(cut)
            self.assertEqual(cli_main(["scan", str(ruim), "--fail-on-findings"]), 2)

    def test_zip_open_and_read_failures_become_scan_errors(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.py", "eval(x)\n")
        data = buf.getvalue()

        cases = [("zipfile.ZipFile._RealGetContents", exc) for exc in (ValueError, NotImplementedError)]
        cases += [("zipfile.ZipFile.open", exc) for exc in (ValueError, EOFError, lzma.LZMAError)]
        for target, exc in cases:
            with self.subTest(target=target, exc=exc.__name__), mock.patch(target, side_effect=exc("x")):
                res = CodeGuardScanner().scan_uploaded_files([("t.zip", data), ("ok.py", b"eval(y)\n")])
                self.assertEqual(res.scanned_files, ["ok.py"])
                self.assertEqual(len(res.errors), 1)

    def test_benchmark_min_precision_quality_gate(self) -> None:
        """--min-precision acima da precisao atual (1.0) deve fazer o benchmark retornar 1."""
        rc = cli_main(["benchmark", "--min-precision", "1.1"])
        self.assertEqual(rc, 1, "precisao abaixo do minimo deve retornar 1")

        rc_ok = cli_main(["benchmark", "--min-precision", "1.0"])
        self.assertEqual(rc_ok, 0, "precisao igual ao minimo (padrao) deve retornar 0")


class TestRuleActivationRF17(unittest.TestCase):
    def test_yaml_enabled_false_excluded_by_default_and_included_when_requested(self) -> None:
        from codeguard.core.rule_loader import load_rules

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            (base / "cg_901_disabled.yaml").write_text(
                "id: CG-901\n"
                "name: Regra desativada\n"
                "languages: [python]\n"
                "severity: low\n"
                "category: A05:2021 - Security Misconfiguration\n"
                "cwe: CWE-16\n"
                "engine: regex\n"
                "enabled: false\n"
                "pattern: '\\bdebug_flag\\b'\n"
                "description: Desc.\n"
                "recommendation: Rec.\n"
                "bad_example: 'debug_flag = 1'\n"
                "good_example: 'debug_flag = 0'\n"
                "references:\n"
                "  - https://cwe.mitre.org/data/definitions/16.html\n",
                encoding="utf-8",
            )
            (base / "cg_902_enabled.yaml").write_text(
                "id: CG-902\n"
                "name: Regra ativa\n"
                "languages: [python]\n"
                "severity: high\n"
                "category: A05:2021 - Security Misconfiguration\n"
                "cwe: CWE-16\n"
                "engine: regex\n"
                "enabled: true\n"
                "pattern: '\\bprod_flag\\b'\n"
                "description: Desc.\n"
                "recommendation: Rec.\n"
                "bad_example: 'prod_flag = 1'\n"
                "good_example: 'prod_flag = 0'\n"
                "references:\n"
                "  - https://cwe.mitre.org/data/definitions/16.html\n",
                encoding="utf-8",
            )

            active = load_rules(base)
            self.assertEqual([r.id for r in active], ["CG-902"])

            all_rules = load_rules(base, include_disabled=True)
            self.assertEqual([r.id for r in all_rules], ["CG-901", "CG-902"])

            scanner = CodeGuardScanner(rules_dir=base)
            res = scanner.scan_snippet("debug_flag = 1\nprod_flag = 1\n", language="python")
            self.assertEqual([f.rule_id for f in res.findings], ["CG-902"])

    def test_disabled_and_enabled_rule_ids_and_min_severity_combination(self) -> None:
        sample = (
            'API_KEY = "sk-1234567890abcdef"\n'  # CG-001 (HIGH)
            "eval(user_expr)\n"  # CG-005 (CRITICAL)
            'os.system("id")\n'  # CG-006 (CRITICAL)
        )

        # disabled_rule_ids remove apenas CG-005
        res_disabled = CodeGuardScanner(config=ScanConfig(disabled_rule_ids={"CG-005"})).scan_snippet(
            sample, language="python"
        )
        self.assertEqual(sorted(f.rule_id for f in res_disabled.findings), ["CG-001", "CG-006"])

        # enabled_rule_ids restringe apenas a CG-001 e CG-006; min_severity=CRITICAL filtra CG-001
        res_combo = CodeGuardScanner(
            config=ScanConfig(enabled_rule_ids={"CG-001", "CG-006"}, min_severity=Severity.CRITICAL)
        ).scan_snippet(sample, language="python")
        self.assertEqual([f.rule_id for f in res_combo.findings], ["CG-006"])

    def test_disabled_rule_produces_neither_finding_nor_ignored_finding(self) -> None:
        code = 'API_KEY = "sk-1234567890abcdef"  # codeguard:ignore CG-001\n'
        res = CodeGuardScanner(config=ScanConfig(disabled_rule_ids={"CG-001"})).scan_snippet(
            code, language="python"
        )
        self.assertEqual(res.findings, [])
        self.assertEqual(res.ignored_findings, [])


if __name__ == "__main__":
    unittest.main()
