"""
Testes unitários do catálogo de regras (RNF-07, Seção 7, Seção 12):
- Valida metadados obrigatórios (RF-13, RF-14, RF-24..26) de todas as regras.
- Garante um caso POSITIVO (deve disparar) e um caso NEGATIVO (não deve disparar)
  para cada regra de CG-001 a CG-022.
"""

from __future__ import annotations

import re
import time
import unittest

from codeguard.core.models import ScanConfig
from codeguard.core.rule_loader import load_rules, validate_rule_dict
from codeguard.core.scanner import CodeGuardScanner


class TestCatalogMetadata(unittest.TestCase):
    def test_catalog_has_all_22_rules_with_complete_metadata(self) -> None:
        rules = load_rules()
        rule_ids = [r.id for r in rules]
        expected_ids = [f"CG-{i:03d}" for i in range(1, 23)]
        self.assertEqual(rule_ids, expected_ids)

        for r in rules:
            self.assertTrue(r.name, f"Nome vazio em {r.id}")
            self.assertTrue(r.description, f"Descrição vazia em {r.id}")
            self.assertTrue(r.recommendation, f"Recomendação vazia em {r.id}")
            self.assertTrue(r.bad_example, f"bad_example vazio em {r.id}")
            self.assertTrue(r.good_example, f"good_example vazio em {r.id}")
            self.assertTrue(r.category.startswith("A0"), f"Categoria OWASP inválida em {r.id}")
            self.assertTrue(r.cwe.startswith("CWE-"), f"CWE inválido em {r.id}")
            self.assertGreaterEqual(len(r.references), 1, f"Sem referências em {r.id}")

    def test_catalog_regex_patterns_resist_redos_inputs(self) -> None:
        """Smoke test anti-ReDoS: cada padrão contra 10 entradas hostis em < 0,5 s."""
        hostile_inputs = [
            # Formas específicas das regras de injeção/XSS (50k caracteres)
            "{{" + ("a|" * 25_000),
            "`SELECT " + ("${a}" * 12_500),
            ".innerHTML" + (" " * 50_000),
            '"SELECT \\' * 5_500,
            # Linha única e longa, como em código minificado (20 mil caracteres)
            "a_" * 10_240,
            "a." * 10_240,
            "a$" * 10_240,
            # Entradas clássicas de backtracking: repetição seguida de um terminador que nunca casa.
            # Mantidas curtas (25 repetições): um padrão catastrófico já estoura 0,5 s, sem travar o teste.
            "a" * 25 + "!",
            "a " * 25 + "!",
            "x=" + "'" * 25 + "!",
        ]
        for rule in load_rules(include_disabled=True):
            raw_patterns = ([rule.pattern] if rule.pattern else []) + list(rule.patterns)
            for idx, pat_str in enumerate(raw_patterns):
                compiled = re.compile(pat_str)
                for p_idx, payload in enumerate(hostile_inputs):
                    start = time.perf_counter()
                    compiled.search(payload)
                    elapsed = time.perf_counter() - start
                    self.assertLess(
                        elapsed,
                        0.5,
                        f"Possível ReDoS na regra {rule.id} (padrão #{idx}, entrada hostil #{p_idx}): {elapsed:.3f}s",
                    )


class TestStrictRuleValidation(unittest.TestCase):
    @staticmethod
    def _base_valid_rule() -> dict:
        return {
            "id": "CG-999",
            "name": "Regra de teste",
            "languages": ["python"],
            "severity": "high",
            "category": "A03:2021 - Injection",
            "cwe": "CWE-89",
            "engine": "regex",
            "pattern": r"\bfoo\b",
            "description": "Descrição de teste.",
            "recommendation": "Recomendação de teste.",
            "bad_example": "foo()",
            "good_example": "bar()",
            "references": ["https://cwe.mitre.org/data/definitions/89.html"],
        }

    def test_nested_quantifier_heuristic(self) -> None:
        from codeguard.core.rule_loader import has_nested_quantifier

        for pattern in ("(a+)+$", r"(\w+\s*)*x", r"(?:\s*\w+)*$", "(a*)*"):
            with self.subTest(perigoso=pattern):
                self.assertTrue(has_nested_quantifier(pattern))
        # Padrões legítimos já usados no catálogo não podem ser rejeitados
        for pattern in ("(a|b)+", r"(?:[^(){}]|\([^()]*\))+", r"(?:[\w$]*\.)*", "(?:foo|bar)+x", "(abc)+"):
            with self.subTest(seguro=pattern):
                self.assertFalse(has_nested_quantifier(pattern))

    def test_rejects_malformed_metadata_with_clear_message(self) -> None:
        invalid_cases = [
            ("id inválido XX-1", {"id": "XX-1"}),
            ("cwe inválido 798", {"cwe": "798"}),
            ("categoria fora do padrão OWASP", {"category": "Injection"}),
            ("linguagem não suportada cobol", {"languages": ["cobol"]}),
            ("good_example vazio", {"good_example": "   "}),
            ("sem good_example", {"good_example": None}),
            ("sem references", {"references": []}),
            ("references sem URL http(s)", {"references": ["OWASP Top 10"]}),
            ("regex catastrófica (a+)+$", {"pattern": "(a+)+$"}),
            ("regex catastrófica (\\w+\\s*)*", {"pattern": r"(\w+\s*)*x"}),
        ]
        for label, overrides in invalid_cases:
            with self.subTest(case=label):
                data = self._base_valid_rule()
                data.update(overrides)
                with self.assertRaises(ValueError) as ctx:
                    validate_rule_dict(data, source_file="rules/custom_bad.yaml")
                msg = str(ctx.exception)
                self.assertIn(data["id"] or "<sem-id>", msg)
                self.assertIn("custom_bad.yaml", msg)

class TestEveryRulePositiveAndNegative(unittest.TestCase):
    def _scan_only_rule(self, rule_id: str, code: str, language: str, filename: str) -> list[str]:
        cfg = ScanConfig(enabled_rule_ids={rule_id})
        scanner = CodeGuardScanner(config=cfg)
        res = scanner.scan_snippet(code, language=language, virtual_filename=filename)
        return [f.rule_id for f in res.findings]

    def _assert_rule_behavior(
        self,
        rule_id: str,
        vulnerable_code: str,
        safe_code: str,
        language: str = "python",
        filename: str = "sample.py",
    ) -> None:
        pos = self._scan_only_rule(rule_id, vulnerable_code, language, filename)
        self.assertIn(rule_id, pos, f"Regra {rule_id} deveria disparar no caso vulnerável.")

        neg = self._scan_only_rule(rule_id, safe_code, language, filename)
        self.assertNotIn(rule_id, neg, f"Regra {rule_id} NÃO deveria disparar no caso seguro.")

    def test_cg_001_hardcoded_secret(self) -> None:
        self._assert_rule_behavior(
            "CG-001",
            'API_KEY = "sk-1234567890abcdef"',
            'API_KEY = os.environ["API_KEY"]',
        )

    def test_cg_002_plaintext_password(self) -> None:
        self._assert_rule_behavior(
            "CG-002",
            'if password == "supersecret123":\n    pass',
            "if bcrypt.checkpw(password.encode(), user.password_hash):\n    pass",
        )

    def test_cg_003_weak_hash(self) -> None:
        self._assert_rule_behavior(
            "CG-003",
            "digest = hashlib.md5(senha.encode()).hexdigest()",
            "digest = bcrypt.hashpw(senha.encode(), bcrypt.gensalt())",
        )

    def test_cg_004_sql_injection(self) -> None:
        self._assert_rule_behavior(
            "CG-004",
            'cursor.execute(f"SELECT * FROM users WHERE email = \'{email}\'")',
            'cursor.execute("SELECT * FROM users WHERE email = ?", (email,))',
        )

    def test_cg_004_sql_triple_quoted_fstring(self) -> None:
        # f-string com aspas triplas (multilinha) + interpolar -> CG-004
        self._assert_rule_behavior(
            "CG-004",
            'q = f"""SELECT * FROM u WHERE n=\'{n}\'"""\n'
            "cur.execute(q)",
            'cur.execute("SELECT * FROM u WHERE n = ?", (n,))',
        )

    def test_cg_005_eval_exec(self) -> None:
        self._assert_rule_behavior(
            "CG-005",
            "valor = eval(entrada_usuario)",
            "valor = ast.literal_eval(entrada_usuario)",
        )

    def test_cg_006_command_injection(self) -> None:
        self._assert_rule_behavior(
            "CG-006",
            'subprocess.run(f"ls {pasta}", shell=True)',
            'subprocess.run(["ls", pasta], check=True)',
        )

    def test_cg_004_js_multiline_points_to_first_line_once(self) -> None:
        for newline in ("\n", "\r\n"):
            code = newline.join(
                [
                    "function f(db, id, nome) {",
                    "  db.query(`SELECT ${id}",
                    "    FROM users WHERE id = ${id}`);",
                    '  db.query("SELECT * FROM users " +',
                    """    "WHERE nome = '" + nome + "'");""",
                    '  db.query("DELETE FROM users " + // codeguard:ignore CG-004',
                    '    "WHERE id = " + id);',
                    "}",
                ]
            )
            scanner = CodeGuardScanner(config=ScanConfig(enabled_rule_ids={"CG-004"}))
            result = scanner.scan_snippet(code, language="javascript", virtual_filename="consulta.js")
            self.assertEqual([(f.line, f.column) for f in result.findings], [(2, 12), (4, 12)])
            self.assertEqual([i.line for i in result.ignored_findings], [6])

    def test_cg_006_command_injection_multiline_shell_true(self) -> None:
        self._assert_rule_behavior(
            "CG-006",
            "subprocess.run(cmd,\n    shell=True)\n",
            'subprocess.run(["ls", "-l"], shell=False)\n',
        )

    def test_cg_006_os_system_and_list_args(self) -> None:
        self._assert_rule_behavior(
            "CG-006",
            'os.system(f"ping {host}")\n',
            'subprocess.run(["ping", host], check=True)\n',
        )

    def test_cg_006_popen_shell_true_multiline(self) -> None:
        self._assert_rule_behavior(
            "CG-006",
            "subprocess.Popen(\n    cmd,\n    stdout=PIPE,\n    shell=True,\n)\n",
            "subprocess.Popen(\n    [cmd],\n    stdout=PIPE,\n)\n",
        )

    def test_cg_007_xss_rendering(self) -> None:
        self._assert_rule_behavior(
            "CG-007",
            "container.innerHTML = comentarioUsuario;",
            "container.textContent = comentarioUsuario;",
            language="javascript",
            filename="view.js",
        )

    def test_cg_007_innerhtml_empty_string_and_comparison_do_not_alert(self) -> None:
        for safe in ('el.innerHTML = "";', "el.innerHTML = '';", "if (el.innerHTML == x) {}", "if (el.innerHTML === x) {}"):
            self.assertNotIn("CG-007", self._scan_only_rule("CG-007", safe, "javascript", "a.js"), safe)

    def test_cg_007_innerhtml_assignments_with_data_alert(self) -> None:
        for vuln in ("el.innerHTML = x;", "el.innerHTML += x;", 'el.innerHTML = "" + x;'):
            self.assertIn("CG-007", self._scan_only_rule("CG-007", vuln, "javascript", "a.js"), vuln)

    def test_cg_008_debug_enabled(self) -> None:
        self._assert_rule_behavior(
            "CG-008",
            'app.run(host="0.0.0.0", debug=True)',
            'app.run(host="127.0.0.1", debug=False)',
        )

    def test_cg_009_unsafe_deserialization(self) -> None:
        self._assert_rule_behavior(
            "CG-009",
            "dados = yaml.load(conteudo_externo)",
            "dados = yaml.safe_load(conteudo_externo)",
        )

    def test_cg_009_yaml_load_with_safe_loader_does_not_alert(self) -> None:
        for safe in (
            "yaml.load(open(p), Loader=yaml.SafeLoader)",
            "yaml.load(open(p), yaml.SafeLoader)",
            "yaml.load(f, Loader=yaml.CSafeLoader)",
            "yaml.load(\n    open(p),\n    Loader=SafeLoader,\n)",
        ):
            self.assertNotIn("CG-009", self._scan_only_rule("CG-009", safe, "python", "a.py"), safe)

    def test_cg_009_unsafe_yaml_and_pickle_family_alert(self) -> None:
        for vuln in (
            "yaml.load(open(p))",
            "yaml.load(f, Loader=yaml.Loader)",
            "yaml.load(f, yaml.FullLoader)",
            "yaml.unsafe_load(f)",
            "pickle.loads(b)",
            "cPickle.load(f)",
            "marshal.loads(b)",
            "dill.load(f)",
        ):
            self.assertIn("CG-009", self._scan_only_rule("CG-009", vuln, "python", "a.py"), vuln)

    def test_cg_010_tls_disabled(self) -> None:
        self._assert_rule_behavior(
            "CG-010",
            'requests.get("https://exemplo.com", verify=False)',
            'requests.get("https://exemplo.com", verify=True)',
        )

    def test_cg_011_insecure_random(self) -> None:
        self._assert_rule_behavior(
            "CG-011",
            "reset_token = str(random.randint(1000, 9999))",
            "reset_token = secrets.token_urlsafe(32)",
        )

    def test_cg_012_open_cors(self) -> None:
        self._assert_rule_behavior(
            "CG-012",
            'app.use(cors({ origin: "*" }));',
            'app.use(cors({ origin: ["https://meudominio.com"] }));',
            language="javascript",
            filename="server.js",
        )

    def test_cg_013_unprotected_route_ast(self) -> None:
        vuln = (
            '@app.route("/admin/painel")\n'
            "def painel_admin():\n"
            '    return "dados restritos"\n'
        )
        safe = (
            '@app.route("/admin/painel")\n'
            "@login_required\n"
            "def painel_admin():\n"
            '    return "dados restritos"\n'
        )
        self._assert_rule_behavior("CG-013", vuln, safe)

    def test_cg_014_idor_route_ast(self) -> None:
        vuln = (
            '@app.route("/pedidos/<int:order_id>")\n'
            "@login_required\n"
            "def ver_pedido(order_id):\n"
            "    pedido = Order.query.get(order_id)\n"
            "    return pedido.to_dict()\n"
        )
        safe = (
            '@app.route("/pedidos/<int:order_id>")\n'
            "@login_required\n"
            "def ver_pedido(order_id):\n"
            "    pedido = Order.query.get_or_404(order_id)\n"
            "    if pedido.owner_id != current_user.id:\n"
            "        abort(403)\n"
            "    return pedido.to_dict()\n"
        )
        self._assert_rule_behavior("CG-014", vuln, safe)

    def test_cg_013_db_session_does_not_count_as_auth(self) -> None:
        """db.session.get(...) não é sessão de usuário: rota continua sem auth."""
        vuln = (
            '@app.route("/f/<int:invoice_id>", methods=["DELETE"])\n'
            "def f(invoice_id):\n"
            "    x = db.session.get(Invoice, invoice_id)\n"
            "    db.session.delete(x)\n"
            "    return 'ok'\n"
        )
        pos = self._scan_only_rule("CG-013", vuln, "python", "sample.py")
        self.assertIn("CG-013", pos, "Rota com db.session sem auth deve disparar CG-013.")

    def test_cg_014_db_session_does_not_count_as_ownership(self) -> None:
        """db.session.get(...) não prova propriedade: rota continua vulnerável a IDOR."""
        vuln = (
            '@app.route("/f/<int:invoice_id>", methods=["DELETE"])\n'
            "def f(invoice_id):\n"
            "    x = db.session.get(Invoice, invoice_id)\n"
            "    db.session.delete(x)\n"
            "    return 'ok'\n"
        )
        pos = self._scan_only_rule("CG-014", vuln, "python", "sample.py")
        self.assertIn("CG-014", pos, "Rota com db.session sem checar dono deve disparar CG-014.")

    def test_cg_013_docstring_does_not_protect_route(self) -> None:
        """Docstring com 'check current_user' não é proteção real: rota sem auth alerta CG-013."""
        vuln = (
            '@app.route("/admin")\n'
            "def f():\n"
            '    """TODO: check current_user"""\n'
            "    return db.all()\n"
        )
        pos = self._scan_only_rule("CG-013", vuln, "python", "sample.py")
        self.assertIn("CG-013", pos, "Rota apenas com docstring de auth deve disparar CG-013.")

    def test_cg_014_docstring_ownership_does_not_protect(self) -> None:
        """Docstring com owner_id não é checagem de propriedade: IDOR continua alertando CG-014."""
        vuln = (
            '@app.route("/pedidos/<int:order_id>")\n'
            "def ver_pedido(order_id):\n"
            '    """confere se pedido.owner_id == current_user.id"""\n'
            "    pedido = Order.query.get(order_id)\n"
            "    return pedido.to_dict()\n"
        )
        pos = self._scan_only_rule("CG-014", vuln, "python", "sample.py")
        self.assertIn("CG-014", pos, "Rota com apenas docstring de ownership deve disparar CG-014.")

    def test_cg_015_unvalidated_input(self) -> None:
        vuln = (
            "def processar():\n"
            '    limite = request.args["limite"]\n'
            "    return buscar(limite)\n"
        )
        safe = (
            "def processar():\n"
            '    limite = int(request.args.get("limite", "10"))\n'
            "    return buscar(limite)\n"
        )
        self._assert_rule_behavior("CG-015", vuln, safe)

    def test_cg_016_insecure_cookie(self) -> None:
        self._assert_rule_behavior(
            "CG-016",
            'resp.set_cookie("sid", token)',
            'resp.set_cookie("sid", token, httponly=True, secure=True, samesite="Lax")',
        )

    def test_cg_016_cookie_missing_secure(self) -> None:
        # Falta secure -> deve alertar (apenas httponly=True nao basta)
        self._assert_rule_behavior(
            "CG-016",
            'resp.set_cookie("sid", token, httponly=True)',
            'resp.set_cookie("sid", token, httponly=True, secure=True)',
        )

    def test_cg_016_cookie_missing_httponly(self) -> None:
        # Falta httponly -> deve alertar (apenas secure=True nao basta)
        self._assert_rule_behavior(
            "CG-016",
            'resp.set_cookie("sid", token, secure=True)',
            'resp.set_cookie("sid", token, httponly=True, secure=True)',
        )

    def test_cg_016_js_cookie_missing_secure(self) -> None:
        # JS: cookie sem objeto de opcoes -> alerta (falta secure e httpOnly)
        self._assert_rule_behavior(
            "CG-016",
            'res.cookie("sid", t)',
            'res.cookie("sid", t, {httpOnly: true, secure: true})',
            language="javascript",
            filename="server.js",
        )

    def test_cg_016_flask_config_subscript_and_update(self) -> None:
        for vuln in (
            'app.config["SESSION_COOKIE_SECURE"] = False',
            "app.config['SESSION_COOKIE_HTTPONLY'] = False",
            "app.config.update(SESSION_COOKIE_SECURE=False)",
        ):
            self.assertIn("CG-016", self._scan_only_rule("CG-016", vuln, "python", "a.py"), vuln)
        for safe in (
            'app.config["SESSION_COOKIE_SECURE"] = True',
            "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True)",
        ):
            self.assertNotIn("CG-016", self._scan_only_rule("CG-016", safe, "python", "a.py"), safe)

    def test_cg_016_js_missing_httponly_or_secure(self) -> None:
        for vuln in (
            "res.cookie('sid', t, {httpOnly: true});",
            "res.cookie('sid', t, {secure: true});",
            "res.cookie('sid', t, {httpOnly: true, secure: false});",
            "res.cookie('sid', t, {});",
        ):
            self.assertIn("CG-016", self._scan_only_rule("CG-016", vuln, "javascript", "a.js"), vuln)
        for safe in (
            "res.cookie('sid', t, {httpOnly: true, secure: true});",
            "res.cookie('sid', t, {secure: true, httpOnly: true, sameSite: 'lax'});",
        ):
            self.assertNotIn("CG-016", self._scan_only_rule("CG-016", safe, "javascript", "a.js"), safe)

    def test_cg_004_constant_concatenation_is_not_sql_injection(self) -> None:
        for safe in ("q = 'SELECT * FROM t WHERE ' + 'a = 1'", "q = 'SELECT a ' 'FROM t'"):
            self.assertNotIn("CG-004", self._scan_only_rule("CG-004", safe, "python", "a.py"), safe)
        self.assertIn("CG-004", self._scan_only_rule("CG-004", "q = 'SELECT * FROM t WHERE a=' + x", "python", "a.py"))

    def test_cg_006_and_cg_009_resolve_import_aliases(self) -> None:
        cases = (
            ("CG-006", "from subprocess import run\nrun(cmd, shell=True)"),
            ("CG-006", "import subprocess as sp\nsp.run(cmd, shell=True)"),
            ("CG-006", "from os import system\nsystem(cmd)"),
            ("CG-009", "from pickle import loads\nloads(b)"),
            ("CG-009", "import pickle as pk\npk.loads(b)"),
            ("CG-009", "from yaml import load\nload(f)"),
        )
        for rid, code in cases:
            self.assertIn(rid, self._scan_only_rule(rid, code, "python", "a.py"), code)
        safe_cases = (
            ("CG-006", "from subprocess import run\nrun(['ls'], shell=False)"),
            ("CG-009", "from yaml import load, SafeLoader\nload(f, Loader=SafeLoader)"),
            ("CG-009", "import yaml\nyaml.load(f, Loader=yaml.SafeLoader)"),
        )
        for rid, code in safe_cases:
            self.assertNotIn(rid, self._scan_only_rule(rid, code, "python", "a.py"), code)

    def test_cg_017_insecure_jwt(self) -> None:
        self._assert_rule_behavior(
            "CG-017",
            'claims = jwt.decode(token, options={"verify_signature": False})',
            'claims = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])',
        )

    def test_cg_018_exposed_exception(self) -> None:
        vuln = (
            "def endpoint():\n"
            "    try:\n"
            "        acao()\n"
            "    except Exception as e:\n"
            "        return str(e)\n"
        )
        safe = (
            "def endpoint():\n"
            "    try:\n"
            "        acao()\n"
            "    except Exception:\n"
            '        return {"erro": "Falha interna"}\n'
        )
        self._assert_rule_behavior("CG-018", vuln, safe)

    def test_cg_019_sensitive_log(self) -> None:
        self._assert_rule_behavior(
            "CG-019",
            'logger.info(f"Autenticando usuario com password={password}")',
            'logger.info("Autenticando usuario id=%s", user_id)',
        )

    def test_cg_019_literal_text_does_not_alert(self) -> None:
        for code, lang, fn in (
            ('print("Digite sua senha")', "python", "a.py"),
            ('logger.info("Token de acesso expirado, faca login")', "python", "a.py"),
            ('console.log("Digite sua senha");', "javascript", "a.js"),
            ("console.log('A senha deve ter 8 caracteres');", "javascript", "a.js"),
        ):
            self.assertNotIn("CG-019", self._scan_only_rule("CG-019", code, lang, fn), code)

    def test_cg_019_sensitive_identifiers_alert(self) -> None:
        for code, lang, fn in (
            ("print(password)", "python", "a.py"),
            ('print(f"{senha}")', "python", "a.py"),
            ('logger.info("login %s", api_key)', "python", "a.py"),
            ('logging.debug("t: " + access_token)', "python", "a.py"),
            ("print(user.password)", "python", "a.py"),
            ('print(data["secret_key"])', "python", "a.py"),
            ('console.log("password:", password);', "javascript", "a.js"),
            ("console.log(`senha ${senha}`);", "javascript", "a.js"),
            ('console.log("token: " + auth_token);', "javascript", "a.js"),
            ("console.log(password);", "javascript", "a.js"),
        ):
            self.assertIn("CG-019", self._scan_only_rule("CG-019", code, lang, fn), code)

    def test_cg_020_unvalidated_upload_ast(self) -> None:
        vuln = (
            '@app.post("/upload")\n'
            "def enviar():\n"
            '    f = request.files["arquivo"]\n'
            '    f.save("/uploads/" + f.filename)\n'
        )
        safe = (
            '@app.post("/upload")\n'
            "def enviar():\n"
            '    f = request.files["arquivo"]\n'
            "    if not allowed_file(f.filename):\n"
            "        abort(400)\n"
            "    nome = secure_filename(f.filename)\n"
            '    f.save("/uploads/" + nome)\n'
        )
        self._assert_rule_behavior("CG-020", vuln, safe)

    def test_cg_021_missing_csrf(self) -> None:
        self._assert_rule_behavior(
            "CG-021",
            'app.config["WTF_CSRF_ENABLED"] = False',
            'app.config["WTF_CSRF_ENABLED"] = True',
        )

    def test_cg_022_unpinned_dependency(self) -> None:
        self._assert_rule_behavior(
            "CG-022",
            "pyyaml==5.3\nrequests>=2.0",
            "PyYAML==6.0.2\nrequests==2.32.3",
            language="config",
            filename="requirements.txt",
        )


if __name__ == "__main__":
    unittest.main()
