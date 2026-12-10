"""Motor de análise estrutural por AST (Abstract Syntax Tree) para Python (RF-08)."""

from __future__ import annotations

import ast
import re
from typing import Callable, Optional

from codeguard.core.models import Finding, IgnoredFinding, Rule, ScanError
from codeguard.core.regex_engine import check_suppression, extract_context
from codeguard.core.source_utils import line_comment, mask_comments

ROUTE_HTTP_METHODS = {"route", "get", "post", "put", "delete", "patch"}

AUTH_DECORATOR_KEYWORDS = {
    "login_required",
    "jwt_required",
    "auth_required",
    "requires_auth",
    "token_required",
    "permission_required",
    "permissions_required",
    "roles_required",
    "admin_required",
    "authenticated",
}

AUTH_BODY_KEYWORDS = {
    "current_user",
    "get_current_user",
    "verify_token",
    "verify_jwt",
    "check_auth",
    "require_auth",
    "is_authenticated",
    "oauth2_scheme",
}

PUBLIC_ROUTE_NAMES = {
    "login",
    "logout",
    "register",
    "signup",
    "health",
    "healthcheck",
    "ping",
    "index",
    "home",
    "public",
    "docs",
    "openapi",
}


def _iter_code_leaves(node: ast.AST):
    """Yield nós de código (Name/Attribute/Call/Compare), ignorando literais e docstrings (Constant)."""
    for child in ast.walk(node):
        if isinstance(child, (ast.Name, ast.Attribute, ast.Call, ast.Compare)):
            yield child


def _is_user_session_node(node: ast.AST) -> bool:
    """True apenas para acesso à sessão do usuário: session.get(...) ou session[...].

    Nunca casa com db.session, requests.session ou qualquer atributo cujo base não seja o nome `session`.
    """
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id == "session":
            return node.attr in ("get",)
        return False
    if isinstance(node, ast.Subscript):
        return isinstance(node.value, ast.Name) and node.value.id == "session"
    return False


def _has_abort_401_403_or_redirect(func_node: ast.AST) -> bool:
    """Detecta abort(401)/abort(403), HTTPException(401/403) ou redirect(...) no corpo da rota."""
    for sub in _iter_code_leaves(func_node):
        if isinstance(sub, ast.Call):
            fname = sub.func
            func_id = (
                fname.id
                if isinstance(fname, ast.Name)
                else (fname.attr if isinstance(fname, ast.Attribute) else "")
            )
            if func_id in ("abort", "HTTPException"):
                if any(
                    isinstance(a, ast.Constant) and isinstance(a.value, int) and a.value in (401, 403)
                    for a in sub.args
                ):
                    return True
                for kw in sub.keywords:
                    if (
                        kw.arg == "status_code"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value in (401, 403)
                    ):
                        return True
            if isinstance(fname, ast.Attribute) and fname.attr == "redirect":
                return True
    return False


ID_PARAM_NAMES = {
    "id",
    "user_id",
    "account_id",
    "order_id",
    "doc_id",
    "document_id",
    "invoice_id",
    "profile_id",
    "item_id",
    "record_id",
}

DB_ACCESS_METHODS = {
    "get",
    "get_or_404",
    "filter",
    "filter_by",
    "execute",
    "find_one",
    "delete",
    "update",
    "select",
}


def _decorator_to_str(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


_ROUTE_CONSTRUCTORS = {"Flask", "Blueprint", "FastAPI", "APIRouter"}
_DEFAULT_ROUTE_RECEIVERS = {"app", "router", "bp", "blueprint", "api"}
_AUTH_DECORATOR_TOKENS = (
    "auth",
    "login",
    "jwt",
    "token",
    "permission",
    "role",
    "admin",
    "guard",
    "protect",
    "require",
)


def _collect_route_receivers(tree: ast.AST) -> set[str]:
    """Coleta nomes atribuídos a Flask/Blueprint/FastAPI/APIRouter mais convenções padrão."""
    receivers = set(_DEFAULT_ROUTE_RECEIVERS)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            ctor_name = _dotted_name(node.value.func).rpartition(".")[2]
            if ctor_name in _ROUTE_CONSTRUCTORS:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        receivers.add(target.id)
    return receivers


def _is_route_decorator(dec: ast.AST, receivers: set[str]) -> bool:
    """True se o decorador for @<receiver>.<http_method>(...) com receiver conhecido."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in ROUTE_HTTP_METHODS:
        if isinstance(target.value, ast.Name) and target.value.id in receivers:
            return True
    return False


def _is_route_function(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    receivers: Optional[set[str]] = None,
) -> tuple[bool, list[str]]:
    """Identifica se a função possui decorador de rota Flask/FastAPI/Blueprint válido."""
    valid_receivers = receivers if receivers is not None else _DEFAULT_ROUTE_RECEIVERS
    decorators_str = [_decorator_to_str(d) for d in func_node.decorator_list]
    for dec in func_node.decorator_list:
        if _is_route_decorator(dec, valid_receivers):
            return True, decorators_str
    return False, decorators_str


def _has_global_auth_protection(tree: ast.AST, receivers: set[str]) -> bool:
    """Detecta proteção global no módulo (before_request com abort/redirect ou FastAPI dependencies)."""
    for node in ast.walk(tree):
        # 1. Flask @app.before_request que aborta (401/403) ou redireciona
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_before_req = any(
                isinstance(d, ast.Attribute)
                and d.attr == "before_request"
                and isinstance(d.value, ast.Name)
                and d.value.id in receivers
                for d in node.decorator_list
            )
            if is_before_req and _has_abort_401_403_or_redirect(node):
                return True

        # 2. FastAPI(...) ou APIRouter(...) com dependencies=[Depends(...)/Security(...)]
        if isinstance(node, ast.Call):
            ctor_name = _dotted_name(node.func).rpartition(".")[2]
            if ctor_name in ("FastAPI", "APIRouter"):
                for kw in node.keywords:
                    if kw.arg == "dependencies":
                        dep_src = _decorator_to_str(kw.value)
                        if "Depends" in dep_src or "Security" in dep_src:
                            return True
    return False


def _decorator_indicates_auth(dec: ast.AST) -> bool:
    """True se um decorador não-rota possui identificador com palavra-chave de autenticação/autorização."""
    for sub in ast.walk(dec):
        if isinstance(sub, ast.Name):
            low = sub.id.lower()
            if any(tok in low for tok in _AUTH_DECORATOR_TOKENS):
                return True
        elif isinstance(sub, ast.Attribute):
            low = sub.attr.lower()
            if any(tok in low for tok in _AUTH_DECORATOR_TOKENS):
                return True
    return False


def _is_public_endpoint(func_node: ast.FunctionDef | ast.AsyncFunctionDef, decorators_str: list[str]) -> bool:
    name_low = func_node.name.lower()
    if name_low in PUBLIC_ROUTE_NAMES or name_low.startswith("public_"):
        return True
    for dec in decorators_str:
        dec_low = dec.lower()
        if any(f"'/{pub}'" in dec_low or f'"/{pub}"' in dec_low for pub in ("login", "health", "register", "signup", "ping")):
            return True
    return False


def _has_auth_protection(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    decorators_str: list[str],
    receivers: Optional[set[str]] = None,
) -> bool:
    valid_receivers = receivers if receivers is not None else _DEFAULT_ROUTE_RECEIVERS

    # 1. Decorador não-rota de autenticação/autorização (ex.: @login_required, @require_login, @auth_guard)
    for dec in func_node.decorator_list:
        if _is_route_decorator(dec, valid_receivers):
            continue
        if _decorator_indicates_auth(dec):
            return True

    # 2. FastAPI Depends(...) ou Security(...) nos parâmetros da função
    all_args = list(func_node.args.args) + list(func_node.args.kwonlyargs)
    defaults = list(func_node.args.defaults) + [d for d in func_node.args.kw_defaults if d is not None]
    for arg in all_args:
        arg_name = arg.arg.lower()
        if arg_name in ("current_user", "auth_user", "authenticated_user", "token_data"):
            return True
        if arg.annotation:
            ann_str = _decorator_to_str(arg.annotation)
            if "Depends" in ann_str or "Security" in ann_str:
                return True

    for default_node in defaults:
        def_str = _decorator_to_str(default_node)
        if "Depends(" in def_str or "Security(" in def_str:
            return True

    # 3. Checagem explícita de sessão/usuário no corpo da rota (somente nós de código)
    for sub in _iter_code_leaves(func_node):
        if isinstance(sub, ast.Name) and sub.id in AUTH_BODY_KEYWORDS:
            return True
        if _is_user_session_node(sub):
            return True

    # 4. abort(401)/abort(403), redirect(...) ou constante 401/403 protegem a rota
    if _has_abort_401_403_or_redirect(func_node):
        return True

    return False


def _check_unprotected_routes(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-013: Detecta rotas Flask/FastAPI sem proteção de autenticação."""
    receivers = _collect_route_receivers(tree)
    if _has_global_auth_protection(tree, receivers):
        return []

    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_route, decorators_str = _is_route_function(node, receivers)
            if not is_route:
                continue
            if _is_public_endpoint(node, decorators_str):
                continue
            if not _has_auth_protection(node, decorators_str, receivers):
                hits.append((node.lineno, node.col_offset + 1, None))
    return hits


_IDOR_QUERY_METHODS = {"get", "get_or_404", "filter", "filter_by", "where", "find_one", "delete", "update"}


def _extract_principals(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Coleta identificadores de usuário autenticado ('current_user' + parâmetros com Depends/Security)."""
    principals: set[str] = {"current_user"}
    args = func_node.args

    # Associa defaults aos parâmetros posicionais correspondentes
    pos_args = list(args.args)
    if args.defaults:
        offset = len(pos_args) - len(args.defaults)
        for arg, default in zip(pos_args[offset:], args.defaults):
            def_str = _decorator_to_str(default)
            if "Depends" in def_str or "Security" in def_str:
                principals.add(arg.arg)

    # Parâmetros keyword-only com defaults
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is not None:
            def_str = _decorator_to_str(default)
            if "Depends" in def_str or "Security" in def_str:
                principals.add(arg.arg)

    # Anotações com Depends/Security (ex.: Annotated[User, Depends(...)])
    for arg in pos_args + list(args.kwonlyargs):
        if arg.annotation is not None:
            ann_str = _decorator_to_str(arg.annotation)
            if "Depends" in ann_str or "Security" in ann_str:
                principals.add(arg.arg)

    return principals


def _node_references_principal(node: ast.AST, principals: set[str]) -> bool:
    """True se o nó referencia um principal (ex.: user, current_user.id, g.user) fora de literais."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in principals:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr == "user":
            if isinstance(sub.value, ast.Name) and sub.value.id in ("g", "request"):
                return True
    return False


def _has_ownership_evidence(func_node: ast.FunctionDef | ast.AsyncFunctionDef, principals: set[str]) -> bool:
    """Verifica evidência estrutural de autorização apenas dentro de func.body."""
    for stmt in func_node.body:
        for sub in ast.walk(stmt):
            # (a) Comparação explícita envolvendo um principal (ex.: doc.owner_id != user.id)
            if isinstance(sub, ast.Compare):
                operands = [sub.left] + list(sub.comparators)
                if any(_node_references_principal(op, principals) for op in operands):
                    return True

            # (b) Consulta filtrada por principal (ex.: filter_by(id=id, owner_id=current_user.id))
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if sub.func.attr in _IDOR_QUERY_METHODS:
                    call_args = list(sub.args) + [kw.value for kw in sub.keywords]
                    if any(_node_references_principal(a, principals) for a in call_args):
                        return True

            # (c) Chamada a helper de autorização explícito
            if isinstance(sub, ast.Call):
                cname = _dotted_name(sub.func).rpartition(".")[2]
                if cname in ("check_owner", "verify_owner", "authorize", "has_permission"):
                    return True

            # (d) Acesso à sessão do usuário (session['user_id'] / session.get('user_id'))
            if _is_user_session_node(sub):
                return True

        # (e) abort(401/403), HTTPException(401/403) ou redirect(...) no corpo
        if _has_abort_401_403_or_redirect(stmt):
            return True

    return False


def _check_idor_routes(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-014: Detecta rotas que recebem ID de recurso/usuário e acessam dados sem checar vínculo de dono."""
    receivers = _collect_route_receivers(tree)
    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_route, _ = _is_route_function(node, receivers)
        if not is_route:
            continue

        # Preserva o case original dos parâmetros para checar argumentos das chamadas
        param_map = {a.arg.lower(): a.arg for a in node.args.args}
        matched_orig_names = {
            orig for low, orig in param_map.items() if low in ID_PARAM_NAMES or low.endswith("_id")
        }
        if not matched_orig_names:
            continue

        # Verifica se há chamada de banco/recurso no corpo recebendo exatamente o identificador do parâmetro
        has_db_lookup = False
        lookup_line = node.lineno
        for stmt in node.body:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if sub.func.attr in DB_ACCESS_METHODS:
                        call_args = list(sub.args) + [kw.value for kw in sub.keywords]
                        uses_id_arg = any(
                            isinstance(n, ast.Name) and n.id in matched_orig_names
                            for arg in call_args
                            for n in ast.walk(arg)
                        )
                        if uses_id_arg:
                            has_db_lookup = True
                            lookup_line = getattr(sub, "lineno", node.lineno)
                            break
            if has_db_lookup:
                break

        if not has_db_lookup:
            continue

        principals = _extract_principals(node)
        if _has_ownership_evidence(node, principals):
            continue

        hits.append((lookup_line, 1, None))
    return hits


_REQUEST_ATTRS = {"args", "form", "json", "values", "data"}
_SAFE_COERCERS = {"int", "float", "bool", "UUID", "fullmatch", "match", "isinstance"}
_SAFE_STR_METHODS = {"isdigit", "isalnum", "isalpha"}
_NON_RISK_FUNCS = {
    "jsonify",
    "print",
    "info",
    "debug",
    "warning",
    "error",
    "critical",
    "exception",
    "log",
    "len",
    "str",
    "repr",
    "type",
} | _SAFE_COERCERS


def _contains_request_input(node: ast.AST) -> bool:
    """True se a expressão lê request.args/form/json/values/data ou request.get_json()."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in _REQUEST_ATTRS:
            if isinstance(sub.value, ast.Name) and sub.value.id == "request":
                return True
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "get_json":
            if isinstance(sub.func.value, ast.Name) and sub.func.value.id == "request":
                return True
    return False


def _expr_is_validated(node: ast.AST) -> bool:
    """True se o nó representa coerção/validação estrutural direta (ex.: int(request.args['n']))."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            cname = _dotted_name(sub.func).rpartition(".")[2]
            if cname in _SAFE_COERCERS or cname in _SAFE_STR_METHODS:
                return True
            # request.args.get('n', type=int): o conversor do próprio framework valida o tipo
            for kw in sub.keywords:
                if kw.arg == "type" and _dotted_name(kw.value).rpartition(".")[2] in _SAFE_COERCERS:
                    return True
    return False


def _is_risk_sink_call(call_node: ast.Call) -> bool:
    """True se a chamada representa consumo de negócio/persistência/I/O (exclui log, jsonify e coercers)."""
    dotted = _dotted_name(call_node.func)
    if not dotted:
        return False
    func_name = dotted.split(".")[-1]
    return func_name not in _NON_RISK_FUNCS


def _check_unvalidated_input(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-015: Detecta entrada HTTP (request.*) usada sem validação AST em operação relevante."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()

    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        # Ignora se a assinatura já recebe modelo Pydantic/Schema tipado
        has_schema_param = any(
            arg.annotation is not None
            and any(k in _decorator_to_str(arg.annotation) for k in ("Schema", "BaseModel", "In", "DTO", "Payload"))
            for arg in list(func.args.args) + list(func.args.kwonlyargs)
        )
        if has_schema_param:
            continue

        tainted_vars: dict[str, int] = {}
        validated_vars: set[str] = set()

        for stmt in func.body:
            for sub in ast.walk(stmt):
                # 1. Atribuição: x = request.args[...]
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                    var_name = sub.targets[0].id
                    if _contains_request_input(sub.value):
                        if _expr_is_validated(sub.value):
                            validated_vars.add(var_name)
                        else:
                            tainted_vars[var_name] = sub.lineno

                # 2. Uso da variável como argumento de conversor/validador (int(n), re.match(..., n), etc.)
                if isinstance(sub, ast.Call):
                    cname = _dotted_name(sub.func).rpartition(".")[2]
                    if cname in _SAFE_COERCERS:
                        for arg in sub.args:
                            for n in ast.walk(arg):
                                if isinstance(n, ast.Name) and n.id in tainted_vars:
                                    validated_vars.add(n.id)
                    # Chamada de método de validação na própria variável (n.isdigit(), n.isalnum(), n.isalpha())
                    if isinstance(sub.func, ast.Attribute) and sub.func.attr in _SAFE_STR_METHODS:
                        if isinstance(sub.func.value, ast.Name) and sub.func.value.id in tainted_vars:
                            validated_vars.add(sub.func.value.id)

                # 3. Verificação da variável em condição if ou assert
                if isinstance(sub, (ast.If, ast.Assert)):
                    for n in ast.walk(sub.test):
                        if isinstance(n, ast.Name) and n.id in tainted_vars:
                            validated_vars.add(n.id)

        # Verifica uso em operações relevantes dentro da função
        for stmt in func.body:
            for sub in ast.walk(stmt):
                if not isinstance(sub, ast.Call) or not _is_risk_sink_call(sub):
                    continue
                call_args = list(sub.args) + [kw.value for kw in sub.keywords]
                for arg in call_args:
                    if _expr_is_validated(arg):
                        continue
                    # Caso A: entrada direta inline (ex.: db.get(request.json['x']))
                    if _contains_request_input(arg):
                        ln = getattr(sub, "lineno", func.lineno)
                        if ln not in seen_lines:
                            seen_lines.add(ln)
                            hits.append((ln, getattr(sub, "col_offset", 0) + 1, None))
                    # Caso B: variável contaminada não validada -> reporta na linha da atribuição (gabarito)
                    for n in ast.walk(arg):
                        if isinstance(n, ast.Name) and n.id in tainted_vars and n.id not in validated_vars:
                            ln = tainted_vars[n.id]
                            if ln not in seen_lines:
                                seen_lines.add(ln)
                                hits.append((ln, 1, None))

    return hits


_TRACEBACK_FORMAT_FUNCS = {
    "traceback.format_exc",
    "traceback.format_exception",
    "traceback.format_exception_only",
    "traceback.format_tb",
    "traceback.format_stack",
    "format_exc",
    "format_exception",
}
_HTTP_EXCEPTION_CLASSES = {"HTTPException", "APIException"}
_HTTP_ABORT_FUNCS = {"abort", "flask.abort", "werkzeug.exceptions.abort"}
_SAFE_EXC_ATTRS = {"code", "status_code"}


def _expr_exposes_exception(
    expr: Optional[ast.AST],
    exc_var: Optional[str],
    tainted_vars: set[str],
    imports: dict[str, str],
) -> bool:
    """True se a expressão referencia traceback.*, a variável da exceção ou variável derivada."""
    if expr is None:
        return False
    stack: list[ast.AST] = [expr]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Constant):
            continue
        if isinstance(cur, ast.Call):
            if _resolved_name(cur.func, imports) in _TRACEBACK_FORMAT_FUNCS:
                return True
        if isinstance(cur, ast.Attribute):
            if (
                exc_var
                and isinstance(cur.value, ast.Name)
                and cur.value.id == exc_var
                and cur.attr in _SAFE_EXC_ATTRS
            ):
                continue
        if isinstance(cur, ast.Name):
            if cur.id in tainted_vars or (exc_var and cur.id == exc_var):
                return True
        stack.extend(ast.iter_child_nodes(cur))
    return False


_ERROR_HANDLER_DECORATORS = {"errorhandler", "exception_handler", "app_errorhandler"}


def _error_handler_exc_param(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> Optional[str]:
    """Retorna o nome do parâmetro de exceção se a função for decorada como error handler HTTP."""
    is_handler = False
    for dec in func_node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        dec_name = target.attr if isinstance(target, ast.Attribute) else (
            target.id if isinstance(target, ast.Name) else ""
        )
        if dec_name in _ERROR_HANDLER_DECORATORS:
            is_handler = True
            break
    if not is_handler or not func_node.args.args:
        return None
    # Flask @errorhandler(e): 1 param; FastAPI @exception_handler(request, exc): último param
    return func_node.args.args[-1].arg


def _check_exposed_exceptions(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-018: Detecta blocos except e error handlers expondo stack trace ou exceção ao cliente."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def scan_exc_block(stmts: list[ast.stmt], exc_var: Optional[str]) -> None:
        tainted_vars: set[str] = set()

        def walk_stmts(block: list[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue

                if isinstance(stmt, ast.Assign):
                    for raw_target in stmt.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, stmt.value):
                            if isinstance(sub_target, ast.Name):
                                if _expr_exposes_exception(
                                    sub_val, exc_var, tainted_vars, imports
                                ):
                                    tainted_vars.add(sub_target.id)
                                else:
                                    tainted_vars.discard(sub_target.id)

                elif isinstance(stmt, ast.AnnAssign):
                    if isinstance(stmt.target, ast.Name):
                        if _expr_exposes_exception(stmt.value, exc_var, tainted_vars, imports):
                            tainted_vars.add(stmt.target.id)
                        else:
                            tainted_vars.discard(stmt.target.id)

                elif isinstance(stmt, ast.Return):
                    if _expr_exposes_exception(stmt.value, exc_var, tainted_vars, imports):
                        add_hit(stmt)

                elif isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Call):
                    exc_cls = _resolved_name(stmt.exc.func, imports).rpartition(".")[2]
                    if exc_cls in _HTTP_EXCEPTION_CLASSES and _expr_exposes_exception(
                        stmt.exc, exc_var, tainted_vars, imports
                    ):
                        add_hit(stmt)

                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    if _resolved_name(stmt.value.func, imports) in _HTTP_ABORT_FUNCS:
                        if _expr_exposes_exception(stmt.value, exc_var, tainted_vars, imports):
                            add_hit(stmt.value)

                elif isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)

                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    walk_stmts(stmt.body)

                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                    walk_stmts(stmt.finalbody)

        walk_stmts(stmts)

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            scan_exc_block(node.body, node.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            exc_param = _error_handler_exc_param(node)
            if exc_param is not None:
                scan_exc_block(node.body, exc_param)

    return hits


_UPLOAD_NAME_SANITIZERS = {"secure_filename", "uuid", "uuid4", "uuid1"}
_UPLOAD_EXT_VALIDATORS = {"allowed_file", "allowed_extensions", "ALLOWED_EXTENSIONS", "splitext", "suffix"}
_UPLOAD_META_VALIDATORS = {"content_type", "mimetype", "content_length", "MAX_CONTENT_LENGTH", "max_size"}


def _func_receives_http_upload(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True apenas se a função recebe upload HTTP via request.files, UploadFile ou File(...)."""
    all_args = list(func_node.args.args) + list(func_node.args.kwonlyargs)
    defaults = list(func_node.args.defaults) + [d for d in func_node.args.kw_defaults if d is not None]
    for arg in all_args:
        if arg.annotation is not None:
            for sub in ast.walk(arg.annotation):
                if isinstance(sub, ast.Name) and sub.id == "UploadFile":
                    return True
                if isinstance(sub, ast.Attribute) and sub.attr == "UploadFile":
                    return True
    for default_node in defaults:
        if isinstance(default_node, ast.Call):
            cname = _dotted_name(default_node.func).rpartition(".")[2]
            if cname == "File":
                return True

    for stmt in func_node.body:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Attribute) and sub.attr == "files":
                if isinstance(sub.value, ast.Name) and sub.value.id == "request":
                    return True
            if isinstance(sub, ast.Call):
                cname = _dotted_name(sub.func).rpartition(".")[2]
                if cname == "File":
                    return True
    return False


def _has_upload_validation(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Valida upload via nós AST (nunca em comentários/literais): sanitização de nome ou allowlist/meta."""
    for stmt in func_node.body:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Name):
                if (
                    sub.id in _UPLOAD_NAME_SANITIZERS
                    or sub.id in _UPLOAD_EXT_VALIDATORS
                    or sub.id in _UPLOAD_META_VALIDATORS
                ):
                    return True
            elif isinstance(sub, ast.Attribute):
                if (
                    sub.attr in _UPLOAD_NAME_SANITIZERS
                    or sub.attr in _UPLOAD_EXT_VALIDATORS
                    or sub.attr in _UPLOAD_META_VALIDATORS
                ):
                    return True
    return False


def _check_unvalidated_uploads(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-020: Detecta upload de arquivos (request.files / UploadFile / File) sem validação AST."""
    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not _func_receives_http_upload(node):
            continue

        save_line: Optional[int] = None
        for stmt in node.body:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if sub.func.attr in ("save", "write"):
                        save_line = getattr(sub, "lineno", node.lineno)
                        break
            if save_line is not None:
                break

        if save_line is None:
            continue

        if not _has_upload_validation(node):
            hits.append((save_line, 1, None))

    return hits


_COOKIE_CONFIG_KEYS = {
    "SESSION_COOKIE_SECURE",
    "SESSION_COOKIE_HTTPONLY",
    "CSRF_COOKIE_SECURE",
    "CSRF_COOKIE_HTTPONLY",
    "REMEMBER_COOKIE_SECURE",
    "REMEMBER_COOKIE_HTTPONLY",
}

def _is_true_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


_COOKIE_HEADER_METHODS = {"send_header", "add", "set", "set_header", "add_header"}

def _is_falsy_cookie_config(node: Optional[ast.AST], false_vars: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant) and node.value in (False, 0, None):
        return True
    return isinstance(node, ast.Name) and node.id in false_vars


def _is_truthy_cookie_flag(node: Optional[ast.AST], true_vars: set[str]) -> bool:
    if node is None:
        return False
    if _is_true_constant(node):
        return True
    return isinstance(node, ast.Name) and node.id in true_vars


def _static_header_text(node: Optional[ast.AST], doc_ids: set[int]) -> Optional[str]:
    if node is None:
        return None
    raw = _const_str(node, doc_ids)
    if raw is not None:
        return raw
    if isinstance(node, ast.JoinedStr):
        parts = [
            v.value
            for v in node.values
            if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        return "".join(parts) if parts else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_header_text(node.left, doc_ids)
        right = _static_header_text(node.right, doc_ids)
        if left is not None or right is not None:
            return (left or "") + (right or "")
    return None


def _is_insecure_set_cookie_header(node: Optional[ast.AST], doc_ids: set[int]) -> bool:
    text = _static_header_text(node, doc_ids)
    if text is None:
        return False
    attrs = {seg.strip().lower() for seg in text.split(";")[1:]}
    return "httponly" not in attrs or "secure" not in attrs


def _check_insecure_cookie(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-016: cookie sem httponly/secure (set_cookie, config Flask/Django e Set-Cookie)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def inspect_expr(
        expr: Optional[ast.AST],
        true_vars: set[str],
        false_vars: set[str],
    ) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Dict):
                for k_node, v_node in zip(sub.keys, sub.values):
                    k_str = _const_str(k_node, doc_ids)
                    if (
                        k_str is not None
                        and k_str.strip().lower() == "set-cookie"
                        and _is_insecure_set_cookie_header(v_node, doc_ids)
                    ):
                        add_hit(sub)
                continue

            if not isinstance(sub, ast.Call) or not isinstance(sub.func, ast.Attribute):
                continue

            if sub.func.attr == "set_cookie":
                kw_map = {kw.arg: kw.value for kw in sub.keywords if kw.arg}
                http_ok = _is_truthy_cookie_flag(kw_map.get("httponly"), true_vars)
                sec_ok = _is_truthy_cookie_flag(kw_map.get("secure"), true_vars)
                if not http_ok or not sec_ok:
                    add_hit(sub)
            elif (
                sub.func.attr in ("update", "from_mapping")
                and _dotted_name(sub.func.value).endswith("config")
            ):
                bad = any(
                    kw.arg in _COOKIE_CONFIG_KEYS
                    and _is_falsy_cookie_config(kw.value, false_vars)
                    for kw in sub.keywords
                )
                for arg in sub.args:
                    if isinstance(arg, ast.Dict):
                        for key, val in zip(arg.keys, arg.values):
                            if (
                                _const_str(key, doc_ids) in _COOKIE_CONFIG_KEYS
                                and _is_falsy_cookie_config(val, false_vars)
                            ):
                                bad = True
                if bad:
                    add_hit(sub)
            elif sub.func.attr in _COOKIE_HEADER_METHODS and len(sub.args) >= 2:
                h_name = _const_str(sub.args[0], doc_ids)
                if (
                    h_name is not None
                    and h_name.strip().lower() == "set-cookie"
                    and _is_insecure_set_cookie_header(sub.args[1], doc_ids)
                ):
                    add_hit(sub)

    def handle_assign(
        target: ast.AST,
        val: Optional[ast.AST],
        owner_node: ast.AST,
        true_vars: set[str],
        false_vars: set[str],
    ) -> None:
        if isinstance(target, ast.Name):
            if _is_true_constant(val):
                true_vars.add(target.id)
                false_vars.discard(target.id)
            elif isinstance(val, ast.Constant) and val.value is False:
                false_vars.add(target.id)
                true_vars.discard(target.id)
            else:
                true_vars.discard(target.id)
                false_vars.discard(target.id)
            if target.id in _COOKIE_CONFIG_KEYS and _is_falsy_cookie_config(val, false_vars):
                add_hit(owner_node)
        elif isinstance(target, ast.Attribute):
            if target.attr in _COOKIE_CONFIG_KEYS and _is_falsy_cookie_config(val, false_vars):
                add_hit(owner_node)
        elif isinstance(target, ast.Subscript):
            key_str = _const_str(target.slice, doc_ids)
            if key_str is None:
                return
            if key_str in _COOKIE_CONFIG_KEYS and _is_falsy_cookie_config(val, false_vars):
                add_hit(owner_node)
            elif key_str.strip().lower() == "set-cookie":
                if _is_insecure_set_cookie_header(val, doc_ids):
                    add_hit(owner_node)

    def scan_scope(
        stmts: list[ast.stmt],
        inherited_true: set[str],
        inherited_false: set[str],
    ) -> None:
        true_vars = set(inherited_true)
        false_vars = set(inherited_false)

        def walk_stmts(block: list[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    scan_scope(stmt.body, true_vars, false_vars)
                    continue

                if isinstance(stmt, ast.Assign):
                    inspect_expr(stmt.value, true_vars, false_vars)
                    for raw_target in stmt.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, stmt.value):
                            handle_assign(sub_target, sub_val, stmt, true_vars, false_vars)
                elif isinstance(stmt, ast.AnnAssign):
                    inspect_expr(stmt.value, true_vars, false_vars)
                    handle_assign(stmt.target, stmt.value, stmt, true_vars, false_vars)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        inspect_expr(item.context_expr, true_vars, false_vars)
                    walk_stmts(stmt.body)
                elif isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    inspect_expr(
                        getattr(stmt, "test", None) or getattr(stmt, "iter", None),
                        true_vars,
                        false_vars,
                    )
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    for handler in stmt.handlers:
                        walk_stmts(handler.body)
                    walk_stmts(stmt.orelse)
                    walk_stmts(stmt.finalbody)
                else:
                    inspect_expr(stmt, true_vars, false_vars)

        walk_stmts(stmts)

    if isinstance(tree, ast.Module):
        scan_scope(tree.body, set(), set())
    return hits


_SQL_SHAPE = re.compile(
    r"^\s*(select\b.+\bfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b|with\b.+\bselect\b)",
    re.I | re.S,
)


def _strip_quotes(value: str) -> str:
    t = value.strip()
    if len(t) >= 2 and t[0] in ("'", '"') and t[-1] == t[0]:
        return t[1:-1]
    return value


def _static_sql_text(node: ast.AST) -> str:
    """Reconstrói o texto estático de uma expressão SQL substituindo partes dinâmicas por '?'."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _strip_quotes(node.value)
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("?")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return _strip_quotes(node.left.value) + "?"
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        return _strip_quotes(node.func.value.value) + "?"
    return ""


def _has_sql_shape(node: ast.AST) -> bool:
    """True se o texto estático reconstruído da expressão tiver forma estrutural de SQL."""
    text = _static_sql_text(node)
    return bool(text and _SQL_SHAPE.match(text))


def _is_dynamic(node: ast.AST) -> bool:
    """True se a expressão não for apenas texto/número literal (ou tupla/lista de literais / soma deles).

    Iterativo para não estourar a pilha em cadeias longas de ``+``.
    """
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Constant):
            continue
        if isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
        elif isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
            stack.extend((cur.left, cur.right))
        else:
            return True
    return False


def _check_sql_injection(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-004: SQL montado por interpolar/concatenar variáveis (f-string, +, %, .format)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()

    def add(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    for node in ast.walk(tree):
        # f-string (JoinedStr) com forma SQL e parte dinâmica interpolada
        if isinstance(node, ast.JoinedStr):
            has_interp = any(isinstance(v, ast.FormattedValue) for v in node.values)
            if has_interp and _has_sql_shape(node):
                add(node)
                continue

        # Concatenação: "SQL..." + var  (lado esquerdo com forma SQL)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if _has_sql_shape(node) and _is_dynamic(node.right):
                add(node)
                continue

        # Operador %: "SQL..." % var
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            if _has_sql_shape(node) and _is_dynamic(node.right):
                add(node)
                continue

        # "SQL...".format(...)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and _has_sql_shape(node)
            and any(_is_dynamic(a) for a in list(node.args) + [k.value for k in node.keywords])
        ):
            add(node)
            continue

    return hits


def _dotted_name(node: ast.AST) -> str:
    """Nome pontilhado de Name/Attribute (ex.: 'subprocess.run'); vazio se não for resolvível."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _import_map(tree: ast.AST) -> dict[str, str]:
    """Mapeia nome local -> nome qualificado a partir de import/from-import (inclui 'as')."""
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    mapping[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    mapping[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                mapping[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return mapping


def _resolved_name(func: ast.AST, imports: dict[str, str]) -> str:
    """Nome pontilhado da chamada com o primeiro componente resolvido pelos imports."""
    dotted = _dotted_name(func)
    if not dotted:
        return ""
    first, _, rest = dotted.partition(".")
    if first in imports:
        base = imports[first]
        return f"{base}.{rest}" if rest else base
    return dotted


_DYNAMIC_EXEC_FUNCS = {"eval", "exec", "builtins.eval", "builtins.exec"}


def _check_dynamic_exec(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-005: Detecta chamadas a eval/exec/builtins.eval/builtins.exec com argumento dinâmico."""
    hits: list[tuple[int, int, Optional[str]]] = []
    imports = _import_map(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _resolved_name(node.func, imports)
        if name not in _DYNAMIC_EXEC_FUNCS:
            continue
        if not node.args:
            continue
        if isinstance(node.args[0], ast.Constant):
            continue
        hits.append((node.lineno, node.col_offset + 1, None))
    return hits


_SUBPROCESS_SHELL_OPT_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
_SUBPROCESS_ALWAYS_SHELL_FUNCS = {"getoutput", "getstatusoutput"}


def _check_command_injection(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-006: os.system/os.popen, getoutput, create_subprocess_shell e subprocess.* com shell != False."""
    hits: list[tuple[int, int, Optional[str]]] = []
    imports = _import_map(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _resolved_name(node.func, imports)
        if name in ("os.system", "os.popen", "asyncio.create_subprocess_shell"):
            hits.append((node.lineno, node.col_offset + 1, None))
            continue
        prefix, _, func = name.rpartition(".")
        if prefix == "subprocess" and func in _SUBPROCESS_ALWAYS_SHELL_FUNCS:
            hits.append((node.lineno, node.col_offset + 1, None))
            continue
        if prefix == "subprocess" and func in _SUBPROCESS_SHELL_OPT_FUNCS:
            for kw in node.keywords:
                if kw.arg == "shell":
                    is_explicit_false = isinstance(kw.value, ast.Constant) and kw.value.value is False
                    if not is_explicit_false:
                        hits.append((node.lineno, node.col_offset + 1, None))
                    break
    return hits


_PICKLE_LIKE_MODULES = {"pickle", "cPickle", "marshal", "dill"}
_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader"}
_UNSAFE_DESERIALIZATION_CALLS = {
    ("pickle", "load"),
    ("pickle", "loads"),
    ("cPickle", "load"),
    ("cPickle", "loads"),
    ("marshal", "load"),
    ("marshal", "loads"),
    ("dill", "load"),
    ("dill", "loads"),
    ("jsonpickle", "decode"),
    ("shelve", "open"),
    ("pandas", "read_pickle"),
}

def _loader_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _check_unsafe_deserialization(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-009: pickle/cPickle/marshal/dill, jsonpickle.decode, shelve.open, pandas.read_pickle e yaml.load sem SafeLoader."""
    hits: list[tuple[int, int, Optional[str]]] = []
    imports = _import_map(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        module, _, func = _resolved_name(node.func, imports).rpartition(".")
        if (module, func) in _UNSAFE_DESERIALIZATION_CALLS:
            hits.append((node.lineno, node.col_offset + 1, None))
        elif module == "yaml" and func in ("unsafe_load", "unsafe_load_all"):
            hits.append((node.lineno, node.col_offset + 1, None))
        elif module == "yaml" and func in ("load", "load_all"):
            loader_node: Optional[ast.AST] = None
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_node = kw.value
            if loader_node is None and len(node.args) >= 2:
                loader_node = node.args[1]
            if loader_node is None or _loader_name(loader_node) not in _SAFE_YAML_LOADERS:
                hits.append((node.lineno, node.col_offset + 1, None))
    return hits


_SENSITIVE_SINGLE = {"password", "passwd", "senha", "passphrase", "authorization"}
_SENSITIVE_PAIRS = {
    "apikey",
    "secretkey",
    "privatekey",
    "clientsecret",
    "accesstoken",
    "authtoken",
    "jwttoken",
    "refreshtoken",
    "sessiontoken",
    "bearertoken",
    "apitoken",
}
_LOG_METHODS = {
    "debug",
    "info",
    "warning",
    "warn",
    "error",
    "critical",
    "exception",
    "fatal",
    "log",
}
_LOG_NON_SENSITIVE_PREFIXES = {
    "has",
    "is",
    "use",
    "require",
    "requires",
    "allow",
    "enable",
    "check",
    "min",
    "max",
}
_LOG_NON_SENSITIVE_PARTS = {"hash", "hashed", "digest", "masked", "redacted"}
_LOG_NON_SENSITIVE_SUFFIXES = {
    "id",
    "ids",
    "name",
    "names",
    "length",
    "len",
    "size",
    "ttl",
    "exp",
    "expiry",
    "timeout",
    "count",
    "type",
    "header",
    "env",
    "var",
    "path",
    "file",
    "url",
    "uri",
    "policy",
    "strength",
    "score",
    "status",
    "valid",
    "expired",
    "present",
    "configured",
    "hint",
    "label",
    "field",
    "salt",
}
_SAFE_LOG_WRAPPERS = {
    "len",
    "bool",
    "type",
    "id",
    "mask",
    "redact",
    "sanitize",
    "obfuscate",
    "anonymize",
}


def _is_sensitive_identifier(name: str) -> bool:
    """True se o identificador designa senha, chave de API, segredo ou token (sem metadados)."""
    parts = _split_identifier_parts(name)
    if not parts:
        return False
    if parts[0] in _LOG_NON_SENSITIVE_PREFIXES:
        return False
    if parts[-1] in _LOG_NON_SENSITIVE_SUFFIXES:
        return False
    if any(p in _LOG_NON_SENSITIVE_PARTS for p in parts):
        return False
    if any(p in _SENSITIVE_SINGLE for p in parts):
        return True
    if any(p in _SENSITIVE_PAIRS for p in parts):
        return True
    return any(parts[i] + parts[i + 1] in _SENSITIVE_PAIRS for i in range(len(parts) - 1))


def _is_safe_log_wrapper(call_node: ast.Call) -> bool:
    callee = _dotted_name(call_node.func).rpartition(".")[2].lower()
    return callee in _SAFE_LOG_WRAPPERS or callee.startswith(("mask_", "redact_", "sanitize_"))


def _expr_has_sensitive_identifier(node: Optional[ast.AST]) -> bool:
    """Procura identificador sensível em nós de código; ignora literais e wrappers de redação."""
    if node is None or isinstance(node, ast.Constant):
        return False
    if isinstance(node, ast.Name):
        return _is_sensitive_identifier(node.id)
    if isinstance(node, ast.Attribute):
        return _is_sensitive_identifier(node.attr) or _expr_has_sensitive_identifier(node.value)
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            if _is_sensitive_identifier(key.value):
                return True
        return _expr_has_sensitive_identifier(node.value) or _expr_has_sensitive_identifier(key)
    if isinstance(node, ast.Dict):
        for k_node, v_node in zip(node.keys, node.values):
            if (
                isinstance(k_node, ast.Constant)
                and isinstance(k_node.value, str)
                and _is_sensitive_identifier(k_node.value)
                and not isinstance(v_node, ast.Constant)
            ):
                return True
            if _expr_has_sensitive_identifier(v_node):
                return True
        return False
    if isinstance(node, ast.Call):
        if _is_safe_log_wrapper(node):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                if _is_sensitive_identifier(first.value):
                    return True
        return (
            _expr_has_sensitive_identifier(node.func)
            or any(_expr_has_sensitive_identifier(a) for a in node.args)
            or any(_expr_has_sensitive_identifier(kw.value) for kw in node.keywords)
        )
    return any(_expr_has_sensitive_identifier(child) for child in ast.iter_child_nodes(node))


def _is_log_call(func: ast.AST, imports: dict[str, str]) -> bool:
    if isinstance(func, ast.Name):
        return func.id == "print"
    if isinstance(func, ast.Attribute) and func.attr in _LOG_METHODS:
        resolved = _resolved_name(func, imports)
        prefix = resolved.rpartition(".")[0].lower()
        if prefix in ("logging", "structlog", "loguru.logger"):
            return True
        if isinstance(func.value, ast.Call):
            factory = _resolved_name(func.value.func, imports).lower()
            if "getlogger" in factory or "get_logger" in factory or factory.startswith("logging."):
                return True
            if isinstance(func.value.func, ast.Attribute):
                chained_base = _dotted_name(func.value.func.value).rpartition(".")[2].lower()
                if "log" in chained_base:
                    return True
        receiver = _dotted_name(func.value).rpartition(".")[2].lower()
        return "log" in receiver
    return False


def _check_sensitive_log(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-019: print/logger recebendo identificador sensível (ignora literais e metadados)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    imports = _import_map(tree)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_log_call(node.func, imports):
            continue
        flagged = any(_expr_has_sensitive_identifier(a) for a in node.args)
        if not flagged:
            for kw in node.keywords:
                if (
                    kw.arg
                    and _is_sensitive_identifier(kw.arg)
                    and not isinstance(kw.value, ast.Constant)
                ) or _expr_has_sensitive_identifier(kw.value):
                    flagged = True
                    break
        if flagged and node.lineno not in seen_lines:
            seen_lines.add(node.lineno)
            hits.append((node.lineno, node.col_offset + 1, None))
    return hits


_SECRET_TOKEN_PREFIX_RE = re.compile(
    r"(?:\b(?:"
    r"sk-(?:live-|test-|proj-)?(?![xX*0_-]{8,}\b)[A-Za-z0-9_-]{14,}"
    r"|[sr]k_(?:live|test)_(?![xX*0_-]{8,}\b)[A-Za-z0-9]{16,}"
    r"|gh[pousr]_(?![xX*0_-]{8,}\b)[A-Za-z0-9]{20,}"
    r"|github_pat_(?![xX*0_-]{8,}\b)[A-Za-z0-9_]{20,}"
    r"|glpat-(?![xX*0_-]{8,}\b)[A-Za-z0-9_-]{20,}"
    r"|npm_(?![xX*0_-]{8,}\b)[A-Za-z0-9]{20,}"
    r"|pypi-(?![xX*0_-]{8,}\b)[A-Za-z0-9_-]{20,}"
    r"|SG\.(?![xX*0_-]{8,}\b)[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|AKIA(?![X0]{8,}\b)[0-9A-Z]{16}"
    r"|AIza(?![xX*0_-]{8,}\b)[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-(?![xX*0_-]{8,}\b)[0-9A-Za-z-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")\b"
    r"|-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP)\s+)?PRIVATE KEY-----)"
)

_SECRET_URI_CREDENTIAL_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]*://[^:/\s\"'@]+:"
    r"(?!(?i:\$\{|\{\{|%24|<|changeme|password@|pass@|secret@|your[_-]))"
    r"[^@\s\"']{6,}@[A-Za-z0-9._-]+"
)

_SECRET_AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)

_NON_SECRET_URI_SCHEME_RE = re.compile(
    r"^(?:https?://|wss?://|ftp://|arn:aws:|vault://|gcp-secret://)",
    re.IGNORECASE,
)

_NON_SECRET_PATH_RE = re.compile(
    r"(?:^(?:[A-Za-z]:[\\/]+|\.\.?/|~/(?=[A-Za-z0-9._-]+/)"
    r"|/(?:etc|run|var|opt|usr|home|tmp|srv|app|config|secrets|certs|keys)/)"
    r"|\.(?:pem|key|p8|der|asc|gpg|kdbx|crt|cer|p12|pfx|jks|pub|env|ya?ml|json|toml|ini|cfg)$)",
    re.IGNORECASE,
)

_PURE_IDENTIFIER_VALUE_RE = re.compile(
    r"^(?:[a-z]+(?:_[a-z]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|\$[A-Za-z_][A-Za-z0-9_]*)$"
)

_SECRET_METADATA_SUFFIXES = {
    "env",
    "var",
    "header",
    "headers",
    "name",
    "field",
    "param",
    "url",
    "uri",
    "path",
    "file",
    "dir",
    "filename",
    "filepath",
    "location",
    "endpoint",
    "endpoints",
    "arn",
    "arns",
    "id",
    "ids",
    "ref",
    "alias",
    "scope",
    "scopes",
    "cookie",
    "prefix",
    "suffix",
    "encoding",
    "format",
    "issuer",
    "audience",
    "subject",
    "claim",
    "claims",
    "namespace",
    "mount",
    "version",
    "provider",
    "column",
    "table",
    "schema",
    "selector",
    "pattern",
    "regex",
    "msg",
    "message",
    "error",
    "label",
    "hint",
    "prompt",
    "help",
    "doc",
    "type",
    "alg",
    "algorithm",
    "length",
    "len",
    "size",
    "ttl",
    "exp",
    "timeout",
    "count",
}

_SECRET_KEY_PAIRS = {
    "apikey",
    "secretkey",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "clientsecret",
    "accesstoken",
    "authtoken",
    "bearertoken",
    "refreshtoken",
    "jwttoken",
    "apitoken",
    "sessiontoken",
    "webhooktoken",
    "bottoken",
    "slacktoken",
}

_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "<",
    "replace_",
    "replace-",
    "insert_",
    "insert-",
    "enter_",
    "put_",
    "todo",
    "fixme",
    "dummy",
    "mock",
    "fake",
    "sample",
    "example",
    "placeholder",
)

_PLACEHOLDER_EXACT_RE = re.compile(
    r"^(?:changeme|change[_-]?me|replace[_-]?me|none|null|undefined|empty|disabled|not[_-]?set)"
    r"[0-9!._-]*$",
    re.IGNORECASE,
)

_PLACEHOLDER_SUBSTRINGS = (
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "api_key_here",
    "api-key-here",
    "secret_here",
    "secret-here",
    "token_here",
    "token-here",
)


def _split_identifier_parts(name: str) -> list[str]:
    norm = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [p for p in re.split(r"[^A-Za-z0-9]+", norm.lower()) if p]


def _is_secret_key_name(name: str) -> bool:
    """True se o identificador/chave designa segredo, chave privada/API ou token de autenticação."""
    parts = _split_identifier_parts(name)
    if not parts:
        return False
    if parts[-1] in _SECRET_METADATA_SUFFIXES:
        return False
    if "secret" in parts:
        return True
    if any(p in _SECRET_KEY_PAIRS for p in parts):
        return True
    return any(parts[i] + parts[i + 1] in _SECRET_KEY_PAIRS for i in range(len(parts) - 1))


def _is_placeholder_secret(candidate: str) -> bool:
    low = candidate.lower()
    if len(set(candidate)) == 1 and candidate[0] in "*.-_xX?#0":
        return True
    if re.match(r"^(?:[a-z0-9]+[_-]){1,3}[xX*0]{6,}$", candidate):
        return True
    if (candidate.startswith("<") and candidate.endswith(">")) or (
        candidate.startswith("{") and candidate.endswith("}")
    ):
        return True
    if low.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if _PLACEHOLDER_EXACT_RE.match(low):
        return True
    return any(sub in low for sub in _PLACEHOLDER_SUBSTRINGS)


def _is_hardcoded_secret_value(raw: str) -> bool:
    """Valida se o literal atribuído a um identificador sensível parece um segredo real."""
    val = raw.strip()
    if not val:
        return False
    candidate = _SECRET_AUTH_SCHEME_RE.sub("", val, count=1)
    if len(candidate) < 8 or "${" in candidate or "{{" in candidate or "%(" in candidate:
        return False
    if any(ch.isspace() for ch in candidate):
        return False
    if _NON_SECRET_URI_SCHEME_RE.search(candidate) or _NON_SECRET_PATH_RE.search(candidate):
        return False
    if _PURE_IDENTIFIER_VALUE_RE.match(candidate):
        return False
    return not _is_placeholder_secret(candidate)


def _is_authorization_header_secret(key_name: str, val_str: str) -> bool:
    """True quando cabeçalho Authorization recebe credencial literal com Bearer/Basic/Token."""
    if key_name.strip().lower() != "authorization":
        return False
    if not _SECRET_AUTH_SCHEME_RE.match(val_str.strip()):
        return False
    return _is_hardcoded_secret_value(val_str)


def _is_env_lookup_call(call_node: ast.Call, imports: dict[str, str]) -> bool:
    resolved = _resolved_name(call_node.func, imports)
    if resolved in ("os.getenv", "os.environ.get", "os.environ.setdefault"):
        return True
    return isinstance(call_node.func, ast.Attribute) and call_node.func.attr in (
        "getenv",
        "get",
        "setdefault",
    )


def _is_field_spec_call(call_node: ast.Call) -> bool:
    """Reconhece Pydantic Field(...) e dataclasses.field(...)."""
    if isinstance(call_node.func, ast.Name):
        return call_node.func.id in ("Field", "field")
    if isinstance(call_node.func, ast.Attribute):
        return call_node.func.attr in ("Field", "field")
    return False


def _extract_secret_candidates(
    val_node: Optional[ast.AST],
    doc_ids: set[int],
    imports: dict[str, str],
) -> list[tuple[str, ast.AST]]:
    """Extrai literais candidatos (diretos, Field, fallback getenv/setdefault ou `or`)."""
    if val_node is None:
        return []
    direct = _const_str(val_node, doc_ids)
    if direct is not None:
        return [(direct, val_node)]

    if isinstance(val_node, ast.BoolOp) and isinstance(val_node.op, ast.Or):
        items: list[tuple[str, ast.AST]] = []
        for sub in val_node.values:
            items.extend(_extract_secret_candidates(sub, doc_ids, imports))
        return items

    if isinstance(val_node, ast.IfExp):
        return _extract_secret_candidates(val_node.body, doc_ids, imports) + (
            _extract_secret_candidates(val_node.orelse, doc_ids, imports)
        )

    if isinstance(val_node, ast.Call):
        if _is_env_lookup_call(val_node, imports):
            fallback_node: Optional[ast.AST] = None
            if len(val_node.args) >= 2:
                fallback_node = val_node.args[1]
            else:
                for kw in val_node.keywords:
                    if kw.arg == "default":
                        fallback_node = kw.value
                        break
            return _extract_secret_candidates(fallback_node, doc_ids, imports)

        if _is_field_spec_call(val_node):
            default_node: Optional[ast.AST] = None
            if val_node.args and not (
                isinstance(val_node.args[0], ast.Constant) and val_node.args[0].value is Ellipsis
            ):
                default_node = val_node.args[0]
            else:
                for kw in val_node.keywords:
                    if kw.arg == "default":
                        default_node = kw.value
                        break
            return _extract_secret_candidates(default_node, doc_ids, imports)

    return []


def _docstring_constant_ids(tree: ast.AST) -> set[int]:
    """Coleta IDs de nós ast.Constant que são docstrings de módulo, classe ou função."""
    doc_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                doc_ids.add(id(node.body[0].value))
    return doc_ids


def _extract_assign_key_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Attribute):
        return [target.attr]
    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
        if isinstance(target.slice.value, str):
            return [target.slice.value]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_extract_assign_key_names(elt))
        return names
    return []


def _iter_assign_pairs(
    target: ast.AST, value: Optional[ast.AST]
) -> list[tuple[ast.AST, Optional[ast.AST]]]:
    """Pareia alvos e valores em atribuições (incluindo desempacotamento de tuplas/listas)."""
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
    ):
        pairs: list[tuple[ast.AST, Optional[ast.AST]]] = []
        for t_elt, v_elt in zip(target.elts, value.elts):
            pairs.extend(_iter_assign_pairs(t_elt, v_elt))
        return pairs
    return [(target, value)]


def _const_str(node: Optional[ast.AST], doc_ids: set[int]) -> Optional[str]:
    if isinstance(node, ast.Constant) and id(node) not in doc_ids:
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes) and b"\x00" not in node.value:
            return node.value.decode("utf-8", errors="ignore")
    return None


def _check_hardcoded_secret(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-001: Segredo, chave de API ou token hardcoded em Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(lineno: int, col_offset: int) -> None:
        if lineno and lineno not in seen_lines:
            seen_lines.add(lineno)
            hits.append((lineno, col_offset + 1, None))

    for node in ast.walk(tree):
        # 1. Credenciais autoevidentes (prefixos sk-/ghp_/AKIA, PEM, JWT completo ou URI user:pass@)
        raw_const = _const_str(node, doc_ids)
        if raw_const is not None and (
            _SECRET_TOKEN_PREFIX_RE.search(raw_const) or _SECRET_URI_CREDENTIAL_RE.search(raw_const)
        ):
            add_hit(getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
            continue

        # 2. Atribuição simples / tupla / subscript (inclui fallback em os.getenv / or / Field)
        if isinstance(node, ast.Assign):
            for raw_target in node.targets:
                for sub_target, sub_val in _iter_assign_pairs(raw_target, node.value):
                    key_names = _extract_assign_key_names(sub_target)
                    cands = _extract_secret_candidates(sub_val, doc_ids, imports)
                    if any(_is_secret_key_name(k) for k in key_names):
                        for cand_str, cand_node in cands:
                            if _is_hardcoded_secret_value(cand_str):
                                add_hit(
                                    getattr(cand_node, "lineno", node.lineno),
                                    getattr(cand_node, "col_offset", node.col_offset),
                                )
                                break
                    elif any(k.strip().lower() == "authorization" for k in key_names):
                        for cand_str, cand_node in cands:
                            if _is_authorization_header_secret("authorization", cand_str):
                                add_hit(
                                    getattr(cand_node, "lineno", node.lineno),
                                    getattr(cand_node, "col_offset", node.col_offset),
                                )
                                break

        # 3. Atribuição tipada: api_key: str = "..." (ou fallback inseguro)
        elif isinstance(node, ast.AnnAssign):
            key_names = _extract_assign_key_names(node.target)
            if any(_is_secret_key_name(k) for k in key_names):
                for cand_str, cand_node in _extract_secret_candidates(node.value, doc_ids, imports):
                    if _is_hardcoded_secret_value(cand_str):
                        add_hit(
                            getattr(cand_node, "lineno", node.lineno),
                            getattr(cand_node, "col_offset", node.col_offset),
                        )
                        break

        # 4. Valores default em parâmetros de função / método (posicionais e keyword-only)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            n_def = len(node.args.defaults)
            paired_defaults: list[tuple[ast.arg, Optional[ast.AST]]] = []
            if n_def:
                paired_defaults.extend(zip(pos_args[-n_def:], node.args.defaults))
            paired_defaults.extend(zip(node.args.kwonlyargs, node.args.kw_defaults))
            for arg_node, def_node in paired_defaults:
                if def_node is not None and _is_secret_key_name(arg_node.arg):
                    cands = _extract_secret_candidates(def_node, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_hardcoded_secret_value(cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", arg_node.lineno),
                                getattr(cand_node, "col_offset", arg_node.col_offset),
                            )
                            break

        # 5. Dicionários (inclusive multilinhas e cabeçalhos Authorization / X-API-Key)
        elif isinstance(node, ast.Dict):
            for key_node, val_node in zip(node.keys, node.values):
                key_str = _const_str(key_node, doc_ids)
                if key_str is None:
                    continue
                for cand_str, cand_node in _extract_secret_candidates(val_node, doc_ids, imports):
                    if (
                        _is_secret_key_name(key_str) and _is_hardcoded_secret_value(cand_str)
                    ) or _is_authorization_header_secret(key_str, cand_str):
                        add_hit(
                            getattr(key_node, "lineno", getattr(cand_node, "lineno", node.lineno)),
                            getattr(key_node, "col_offset", node.col_offset),
                        )
                        break

        # 6. Argumentos nomeados e os.getenv("SECRET_KEY", "segredo-fallback") soltos
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg and _is_secret_key_name(kw.arg):
                    cands = _extract_secret_candidates(kw.value, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_hardcoded_secret_value(cand_str):
                            add_hit(
                                getattr(kw, "lineno", getattr(cand_node, "lineno", node.lineno)),
                                getattr(kw, "col_offset", node.col_offset),
                            )
                            break
            if _is_env_lookup_call(node, imports) and node.args:
                env_key = _const_str(node.args[0], doc_ids)
                if env_key is not None:
                    cands = _extract_secret_candidates(node, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if (
                            _is_secret_key_name(env_key) and _is_hardcoded_secret_value(cand_str)
                        ) or _is_authorization_header_secret(env_key, cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", node.lineno),
                                getattr(cand_node, "col_offset", node.col_offset),
                            )
                            break
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("set", "append", "set_header", "add_header")
                and len(node.args) >= 2
            ):
                hdr_key = _const_str(node.args[0], doc_ids)
                if hdr_key is not None:
                    cands = _extract_secret_candidates(node.args[1], doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if (
                            _is_secret_key_name(hdr_key) and _is_hardcoded_secret_value(cand_str)
                        ) or _is_authorization_header_secret(hdr_key, cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", node.lineno),
                                getattr(cand_node, "col_offset", node.col_offset),
                            )
                            break

    return hits


_PASSWORD_WORDS = {"password", "passwd", "pwd", "senha", "passphrase"}

_PASSWORD_HASH_PARTS = {
    "hash",
    "hashed",
    "digest",
    "encrypted",
    "cipher",
    "ciphertext",
    "salt",
    "bcrypt",
    "argon2",
    "pbkdf2",
    "scrypt",
    "hmac",
}

_PASSWORD_METADATA_SUFFIXES = _SECRET_METADATA_SUFFIXES | {
    "policy",
    "rules",
    "strength",
    "score",
    "validator",
    "validators",
    "min",
    "max",
}

_PASSWORD_CONFIRM_PARTS = {
    "confirm",
    "confirmation",
    "confirmar",
    "confirmacao",
    "repeat",
    "repeated",
    "retype",
    "again",
    "password2",
    "senha2",
    "pwd2",
}

_PASSWORD_HASH_VALUE_RE = re.compile(
    r"^(?:"
    r"\$2[abxy]\$\d{2}\$.{15,}"
    r"|\$argon2(?:i|d|id)\$"
    r"|\$(?:1|5|6|y)\$"
    r"|(?:pbkdf2|scrypt|bcrypt|argon2)[_:]"
    r"|sha(?:256|512)\$"
    r"|[0-9a-fA-F]{64}$|[0-9a-fA-F]{128}$"
    r")",
    re.IGNORECASE,
)

_PASSWORD_ENV_OR_UNIX_PATH_RE = re.compile(
    r"^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]*)$"
)

_PASSWORD_PLACEHOLDER_SUBSTRINGS = (
    "your_password",
    "your-password",
    "password_here",
    "password-here",
    "senha_aqui",
    "senha-aqui",
)


def _is_password_key_name(name: str) -> bool:
    """True se o identificador/chave designa senha em texto puro (e não hash ou metadado)."""
    parts = _split_identifier_parts(name)
    if not parts:
        return False
    if any(p in _PASSWORD_HASH_PARTS for p in parts):
        return False
    if parts[-1] in _PASSWORD_METADATA_SUFFIXES:
        return False
    return any(p in _PASSWORD_WORDS for p in parts)


def _is_password_placeholder(val: str) -> bool:
    low = val.lower()
    if len(set(val)) == 1 and val[0] in "*.-_xX?#0":
        return True
    if (val.startswith("<") and val.endswith(">")) or (
        val.startswith("{") and val.endswith("}")
    ):
        return True
    if low.startswith(("your_", "your-", "<", "insert_", "replace_")):
        return True
    if low in ("none", "null", "undefined", "empty", "disabled", "not_set"):
        return True
    return any(sub in low for sub in _PASSWORD_PLACEHOLDER_SUBSTRINGS)


def _is_plaintext_password_value(raw: str, *, min_len: int = 4) -> bool:
    """True se o literal atribuído/comparado representa uma senha em texto puro."""
    val = raw.strip()
    if len(val) < min_len or "${" in val or "{{" in val or "%(" in val:
        return False
    if any(ch.isspace() for ch in val):
        return False
    if _PASSWORD_HASH_VALUE_RE.search(val):
        return False
    if _NON_SECRET_URI_SCHEME_RE.search(val) or _NON_SECRET_PATH_RE.search(val):
        return False
    if _PASSWORD_ENV_OR_UNIX_PATH_RE.match(val):
        return False
    return not _is_password_placeholder(val)


def _password_expr_info(expr: ast.AST, doc_ids: set[int]) -> tuple[bool, list[str]]:
    """Analisa se `expr` referencia uma senha (desembrulhando .strip/.encode/.data)."""
    if isinstance(expr, ast.Name):
        return _is_password_key_name(expr.id), _split_identifier_parts(expr.id)
    if isinstance(expr, ast.Attribute):
        if expr.attr == "data" and isinstance(expr.value, ast.Attribute):
            return _password_expr_info(expr.value, doc_ids)
        return _is_password_key_name(expr.attr), _split_identifier_parts(expr.attr)
    if isinstance(expr, ast.Subscript):
        key = _const_str(expr.slice, doc_ids)
        if key is not None:
            return _is_password_key_name(key), _split_identifier_parts(key)
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute):
            if expr.func.attr == "get" and expr.args:
                key = _const_str(expr.args[0], doc_ids)
                if key is not None:
                    return _is_password_key_name(key), _split_identifier_parts(key)
            if expr.func.attr in ("strip", "lstrip", "rstrip", "encode", "decode"):
                return _password_expr_info(expr.func.value, doc_ids)
        elif isinstance(expr.func, ast.Name) and expr.func.id in ("str", "bytes") and expr.args:
            return _password_expr_info(expr.args[0], doc_ids)
    return False, []


def _is_form_confirmation_pair(left_parts: list[str], right_parts: list[str]) -> bool:
    """True para confirmação/troca de formulário (confirm_password ou new vs old/current)."""
    if any(p in _PASSWORD_CONFIRM_PARTS for p in left_parts + right_parts):
        return True
    new_words = {"new", "nova", "novo"}
    old_words = {"old", "antiga", "antigo", "current", "atual"}
    l_new = any(p in new_words for p in left_parts)
    r_new = any(p in new_words for p in right_parts)
    l_old = any(p in old_words for p in left_parts)
    r_old = any(p in old_words for p in right_parts)
    return (l_new and r_old) or (r_new and l_old)


def _is_http_request_container(node: ast.AST) -> bool:
    dotted = _dotted_name(node)
    if dotted in (
        "request.form",
        "request.json",
        "request.values",
        "request.args",
        "request.data",
        "req.body",
        "req.query",
        "req.params",
    ):
        return True
    return (
        isinstance(node, ast.Call)
        and _dotted_name(node.func) == "request.get_json"
    )


def _is_raw_http_password_input(expr: Optional[ast.AST]) -> bool:
    """True quando `expr` lê campo direto da requisição HTTP sem passar por função de hash."""
    cur = expr
    while isinstance(cur, ast.Call):
        if isinstance(cur.func, ast.Attribute) and cur.func.attr in (
            "strip",
            "lstrip",
            "rstrip",
            "encode",
            "decode",
        ):
            cur = cur.func.value
            continue
        if isinstance(cur.func, ast.Name) and cur.func.id == "str" and cur.args:
            cur = cur.args[0]
            continue
        break

    if isinstance(cur, ast.Subscript):
        return _is_http_request_container(cur.value)
    if isinstance(cur, ast.Attribute):
        return _is_http_request_container(cur.value)
    if (
        isinstance(cur, ast.Call)
        and isinstance(cur.func, ast.Attribute)
        and cur.func.attr == "get"
    ):
        return _is_http_request_container(cur.func.value)
    return False


_DTO_CLASS_SUFFIXES = (
    "Form",
    "Schema",
    "Request",
    "Input",
    "Payload",
    "DTO",
    "Dto",
    "Serializer",
    "Credentials",
    "Login",
    "Auth",
    "Validator",
    "Filter",
    "Query",
    "Params",
    "Error",
    "Exception",
)

_DB_WRITE_METHODS = {
    "create",
    "insert",
    "insert_one",
    "insert_many",
    "update",
    "update_one",
    "save",
    "add",
    "upsert",
}


def _is_persistence_or_entity_call(call_node: ast.Call) -> bool:
    """True para construtor de entidade ORM ou método explícito de escrita em banco."""
    func = call_node.func
    if isinstance(func, ast.Attribute) and func.attr in _DB_WRITE_METHODS:
        return True
    callee = ""
    if isinstance(func, ast.Name):
        callee = func.id
    elif isinstance(func, ast.Attribute):
        callee = func.attr
    if not callee or not callee[0].isupper() or callee == "Field":
        return False
    return not callee.endswith(_DTO_CLASS_SUFFIXES)


def _is_insecure_password_compare(node: ast.Compare, doc_ids: set[int]) -> bool:
    """Detecta comparação direta (`==` / `!=`) com senha em texto puro ou sem hash."""
    operands = [node.left] + list(node.comparators)
    for idx, op in enumerate(node.ops):
        if not isinstance(op, (ast.Eq, ast.NotEq)):
            continue
        lhs, rhs = operands[idx], operands[idx + 1]
        l_pwd, l_parts = _password_expr_info(lhs, doc_ids)
        r_pwd, r_parts = _password_expr_info(rhs, doc_ids)

        if l_pwd and r_pwd:
            if not _is_form_confirmation_pair(l_parts, r_parts):
                return True
            continue

        if l_pwd:
            lit = _const_str(rhs, doc_ids)
            if lit is not None and _is_plaintext_password_value(lit, min_len=1):
                return True
        elif r_pwd:
            lit = _const_str(lhs, doc_ids)
            if lit is not None and _is_plaintext_password_value(lit, min_len=1):
                return True

    return False


def _check_plaintext_password(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-002: Senha hardcoded em texto puro ou comparação direta insegura em Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(lineno: int, col_offset: int) -> None:
        if lineno and lineno not in seen_lines:
            seen_lines.add(lineno)
            hits.append((lineno, col_offset + 1, None))

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            if _is_insecure_password_compare(node, doc_ids):
                add_hit(node.lineno, node.col_offset)

        elif isinstance(node, ast.Assign):
            for raw_target in node.targets:
                for sub_target, sub_val in _iter_assign_pairs(raw_target, node.value):
                    key_names = _extract_assign_key_names(sub_target)
                    if any(_is_password_key_name(k) for k in key_names):
                        if (
                            isinstance(sub_target, ast.Attribute)
                            and _dotted_name(sub_target.value).split(".")[0]
                            not in ("req", "request", "form", "dto", "payload", "body")
                            and _is_raw_http_password_input(sub_val)
                        ):
                            add_hit(node.lineno, node.col_offset)
                            continue
                        cands = _extract_secret_candidates(sub_val, doc_ids, imports)
                        for cand_str, cand_node in cands:
                            if _is_plaintext_password_value(cand_str):
                                add_hit(
                                    getattr(cand_node, "lineno", node.lineno),
                                    getattr(cand_node, "col_offset", node.col_offset),
                                )
                                break

        elif isinstance(node, ast.AnnAssign):
            key_names = _extract_assign_key_names(node.target)
            if any(_is_password_key_name(k) for k in key_names):
                cands = _extract_secret_candidates(node.value, doc_ids, imports)
                for cand_str, cand_node in cands:
                    if _is_plaintext_password_value(cand_str):
                        add_hit(
                            getattr(cand_node, "lineno", node.lineno),
                            getattr(cand_node, "col_offset", node.col_offset),
                        )
                        break

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            n_def = len(node.args.defaults)
            paired_defaults: list[tuple[ast.arg, Optional[ast.AST]]] = []
            if n_def:
                paired_defaults.extend(zip(pos_args[-n_def:], node.args.defaults))
            paired_defaults.extend(zip(node.args.kwonlyargs, node.args.kw_defaults))
            for arg_node, def_node in paired_defaults:
                if def_node is not None and _is_password_key_name(arg_node.arg):
                    cands = _extract_secret_candidates(def_node, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_plaintext_password_value(cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", arg_node.lineno),
                                getattr(cand_node, "col_offset", arg_node.col_offset),
                            )
                            break

        elif isinstance(node, ast.Dict):
            for key_node, val_node in zip(node.keys, node.values):
                key_str = _const_str(key_node, doc_ids)
                if key_str is not None and _is_password_key_name(key_str):
                    cands = _extract_secret_candidates(val_node, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_plaintext_password_value(cand_str):
                            kn_line = getattr(key_node, "lineno", node.lineno)
                            add_hit(
                                kn_line,
                                getattr(key_node, "col_offset", node.col_offset),
                            )
                            break

        elif isinstance(node, ast.Call):
            is_persist = _is_persistence_or_entity_call(node)
            for kw in node.keywords:
                if kw.arg and _is_password_key_name(kw.arg):
                    if is_persist and _is_raw_http_password_input(kw.value):
                        kw_line = getattr(kw, "lineno", node.lineno)
                        add_hit(kw_line, getattr(kw, "col_offset", node.col_offset))
                        continue
                    cands = _extract_secret_candidates(kw.value, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_plaintext_password_value(cand_str):
                            kw_line = getattr(kw, "lineno", node.lineno)
                            add_hit(
                                kw_line,
                                getattr(kw, "col_offset", node.col_offset),
                            )
                            break
                elif (
                    kw.arg == "auth"
                    and isinstance(kw.value, (ast.Tuple, ast.List))
                    and len(kw.value.elts) >= 2
                ):
                    cands = _extract_secret_candidates(kw.value.elts[1], doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_plaintext_password_value(cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", node.lineno),
                                getattr(cand_node, "col_offset", node.col_offset),
                            )
                            break

            if is_persist:
                for arg in node.args:
                    if isinstance(arg, ast.Dict):
                        for k_node, v_node in zip(arg.keys, arg.values):
                            k_str = _const_str(k_node, doc_ids)
                            if (
                                k_str is not None
                                and _is_password_key_name(k_str)
                                and _is_raw_http_password_input(v_node)
                            ):
                                kn_line = getattr(k_node, "lineno", node.lineno)
                                add_hit(kn_line, getattr(k_node, "col_offset", node.col_offset))

            callee = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if callee in ("HTTPBasicAuth", "HTTPDigestAuth", "BasicAuth") and len(node.args) >= 2:
                cands = _extract_secret_candidates(node.args[1], doc_ids, imports)
                for cand_str, cand_node in cands:
                    if _is_plaintext_password_value(cand_str):
                        add_hit(
                            getattr(cand_node, "lineno", node.lineno),
                            getattr(cand_node, "col_offset", node.col_offset),
                        )
                        break

            if _is_env_lookup_call(node, imports) and node.args:
                env_key = _const_str(node.args[0], doc_ids)
                if env_key is not None and _is_password_key_name(env_key):
                    cands = _extract_secret_candidates(node, doc_ids, imports)
                    for cand_str, cand_node in cands:
                        if _is_plaintext_password_value(cand_str):
                            add_hit(
                                getattr(cand_node, "lineno", node.lineno),
                                getattr(cand_node, "col_offset", node.col_offset),
                            )
                            break

    return hits


_WEAK_HASH_ALGS = {"md2", "md4", "md5", "sha", "sha1"}

_PYCRYPTO_WEAK_NEW = {
    f"{pkg}.Hash.{alg}.new"
    for pkg in ("Crypto", "Cryptodome")
    for alg in ("MD2", "MD4", "MD5", "SHA", "SHA1")
}

_CRYPTOGRAPHY_WEAK_HASHES = {
    "cryptography.hazmat.primitives.hashes.MD5",
    "cryptography.hazmat.primitives.hashes.SHA1",
    "hashes.MD5",
    "hashes.SHA1",
}

_PASSLIB_WEAK_SCHEMES = {
    "md5_crypt",
    "sha1_crypt",
    "hex_md5",
    "hex_sha1",
    "ldap_md5",
    "ldap_sha1",
    "unsalted_md5",
    "apr_md5_crypt",
    "nthash",
    "lmhash",
    "bsd_nthash",
}

_DJANGO_WEAK_HASHERS = {
    "MD5PasswordHasher",
    "SHA1PasswordHasher",
    "UnsaltedMD5PasswordHasher",
    "UnsaltedSHA1PasswordHasher",
    "CryptPasswordHasher",
}


def _is_weak_hash_alg_str(raw: Optional[str]) -> bool:
    if not raw:
        return False
    norm = re.sub(r"[^a-z0-9]", "", raw.strip().lower())
    return norm in _WEAK_HASH_ALGS


def _has_usedforsecurity_false(call_node: ast.Call) -> bool:
    return any(
        kw.arg == "usedforsecurity"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is False
        for kw in call_node.keywords
    )


def _kw_or_pos_str(
    call_node: ast.Call,
    pos_idx: int,
    kw_names: tuple[str, ...],
    doc_ids: set[int],
) -> Optional[str]:
    if len(call_node.args) > pos_idx:
        return _const_str(call_node.args[pos_idx], doc_ids)
    for kw in call_node.keywords:
        if kw.arg in kw_names:
            return _const_str(kw.value, doc_ids)
    return None


def _check_weak_hash(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-003: Uso de algoritmos criptográficos de hash fracos (MD5 / SHA-1 / MD4)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)
    handled_func_ids: set[int] = set()

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        resolved = _resolved_name(node.func, imports)
        if not resolved:
            continue

        if resolved in ("hashlib.md5", "hashlib.sha1"):
            handled_func_ids.add(id(node.func))
            if not _has_usedforsecurity_false(node):
                add_hit(node)
            continue

        if resolved == "hashlib.new":
            if not _has_usedforsecurity_false(node):
                alg = _kw_or_pos_str(node, 0, ("name",), doc_ids)
                if _is_weak_hash_alg_str(alg):
                    add_hit(node)
            continue

        if resolved == "hashlib.pbkdf2_hmac":
            alg = _kw_or_pos_str(node, 0, ("hash_name",), doc_ids)
            if _is_weak_hash_alg_str(alg):
                add_hit(node)
            continue

        if resolved in ("hmac.new", "hmac.HMAC", "hmac.digest"):
            alg = _kw_or_pos_str(node, 2, ("digestmod", "digest"), doc_ids)
            if _is_weak_hash_alg_str(alg):
                add_hit(node)
            continue

        if resolved in _PYCRYPTO_WEAK_NEW or resolved in _CRYPTOGRAPHY_WEAK_HASHES:
            add_hit(node)
            continue

        prefix, _, method = resolved.rpartition(".")
        if method in ("hash", "encrypt", "genhash"):
            scheme = prefix.rpartition(".")[2] if "." in prefix else prefix
            if scheme in _PASSLIB_WEAK_SCHEMES and (
                prefix.startswith("passlib.hash.") or prefix in _PASSLIB_WEAK_SCHEMES
            ):
                add_hit(node)
                continue

        if resolved in ("werkzeug.security.generate_password_hash", "generate_password_hash"):
            method_arg = _kw_or_pos_str(node, 1, ("method",), doc_ids)
            if method_arg:
                low_m = method_arg.lower()
                if any(w in low_m for w in ("md5", "sha1", "sha-1", "md4")):
                    add_hit(node)
            continue

        cls_name = resolved.rpartition(".")[2] or resolved
        if cls_name in _DJANGO_WEAK_HASHERS:
            add_hit(node)

    # Referências não invocadas diretamente (ex.: fn = hashlib.md5 ou digestmod=hashlib.md5)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Attribute, ast.Name)) and id(node) not in handled_func_ids:
            if _resolved_name(node, imports) in ("hashlib.md5", "hashlib.sha1"):
                add_hit(node)

    return hits

_INSECURE_RANDOM_FUNCS = {
    "random",
    "randint",
    "randrange",
    "choice",
    "choices",
    "sample",
    "getrandbits",
    "randbytes",
    "shuffle",
    "uniform",
}

_NUMPY_RANDOM_FUNCS = _INSECURE_RANDOM_FUNCS | {
    "bytes",
    "rand",
    "randn",
    "integers",
    "random_sample",
    "permutation",
}

_INSECURE_RNG_CTORS = {
    "random.Random",
    "numpy.random.RandomState",
    "numpy.random.default_rng",
}

_RANDOM_SENSITIVE_SINGLE = {
    "tokens",
    "secrets",
    "otps",
    "pins",
    "nonces",
    "salts",
    "passwords",
    "senhas",
    "passcodes",
    "token",
    "secret",
    "otp",
    "pin",
    "nonce",
    "salt",
    "csrf",
    "xsrf",
    "password",
    "passwd",
    "pwd",
    "senha",
    "passcode",
    "passphrase",
    "mfa",
    "totp",
}

_RANDOM_SENSITIVE_PAIRS = {
    "apikeys",
    "sessionids",
    "resetcodes",
    "resettokens",
    "verificationcodes",
    "authcodes",
    "authtokens",
    "recoverycodes",
    "backupcode",
    "backupcodes",
    "apikey",
    "apitoken",
    "secretkey",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "sessionid",
    "sessionkey",
    "sessiontoken",
    "resetcode",
    "resettoken",
    "verificationcode",
    "verifycode",
    "authcode",
    "authtoken",
    "accesscode",
    "accesstoken",
    "refreshtoken",
    "recoverycode",
    "invitecode",
    "activationcode",
    "securitycode",
    "confirmcode",
    "confirmationcode",
    "otpcode",
    "pincode",
    "csrftoken",
    "xsrftoken",
    "temppassword",
    "tempsenha",
}

_RANDOM_NON_SENSITIVE_SUFFIXES = _SECRET_METADATA_SUFFIXES | {
    "index",
    "idx",
    "delay",
    "jitter",
    "backoff",
    "interval",
    "duration",
    "retry",
    "retries",
    "min",
    "max",
    "limit",
    "rate",
    "ratio",
    "score",
    "speed",
    "angle",
    "color",
    "width",
    "height",
    "offset",
    "pos",
    "position",
}


def _is_random_sensitive_name(name: str) -> bool:
    """True se o identificador/chave designa token, segredo, OTP, nonce, salt ou senha."""
    parts = _split_identifier_parts(name)
    if not parts:
        return False
    if len(parts) >= 2 and parts[-2] + parts[-1] in _RANDOM_SENSITIVE_PAIRS:
        return True
    if parts[-1] in _RANDOM_NON_SENSITIVE_SUFFIXES:
        return False
    if any(p in _RANDOM_SENSITIVE_SINGLE for p in parts):
        return True
    if any(p in _RANDOM_SENSITIVE_PAIRS for p in parts):
        return True
    return any(
        parts[i] + parts[i + 1] in _RANDOM_SENSITIVE_PAIRS for i in range(len(parts) - 1)
    )


def _is_insecure_random_call(
    call_node: ast.Call,
    imports: dict[str, str],
    insecure_rng_vars: set[str],
) -> bool:
    """True para chamadas a random.*, numpy.random.*, uuid.uuid1 ou random.Random()."""
    resolved = _resolved_name(call_node.func, imports)
    if resolved:
        if resolved == "uuid.uuid1":
            return True
        prefix, _, method = resolved.rpartition(".")
        if prefix == "random" and method in _INSECURE_RANDOM_FUNCS:
            return True
        if prefix == "numpy.random" and method in _NUMPY_RANDOM_FUNCS:
            return True

    if isinstance(call_node.func, ast.Attribute):
        method = call_node.func.attr
        owner = call_node.func.value
        if isinstance(owner, ast.Name) and owner.id in insecure_rng_vars:
            if method in _INSECURE_RANDOM_FUNCS or method in _NUMPY_RANDOM_FUNCS:
                return True
        if isinstance(owner, ast.Call):
            ctor = _resolved_name(owner.func, imports)
            if ctor in _INSECURE_RNG_CTORS:
                if method in _INSECURE_RANDOM_FUNCS or method in _NUMPY_RANDOM_FUNCS:
                    return True
    return False


def _find_insecure_random_call(
    node: Optional[ast.AST],
    imports: dict[str, str],
    insecure_rng_vars: set[str],
) -> Optional[ast.Call]:
    if node is None:
        return None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _is_insecure_random_call(sub, imports, insecure_rng_vars):
            return sub
    return None


def _find_tainted_random_var(
    node: Optional[ast.AST],
    tainted_vars: dict[str, ast.Call],
) -> Optional[ast.Call]:
    if node is None or not tainted_vars:
        return None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted_vars:
            return tainted_vars[sub.id]
    return None


def _iter_scope_nodes(stmt: ast.AST):
    """Percorre um statement sem entrar em FunctionDef/AsyncFunctionDef/ClassDef aninhados."""
    yield stmt
    for child in ast.iter_child_nodes(stmt):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield from _iter_scope_nodes(child)


def _iter_child_blocks(stmt: ast.stmt) -> list[list[ast.stmt]]:
    """Retorna sub-blocos de controle de fluxo (if/for/while/with/try/match) de um statement."""
    blocks: list[list[ast.stmt]] = []
    for attr in ("body", "orelse", "finalbody"):
        sub = getattr(stmt, attr, None)
        if isinstance(sub, list) and sub and all(isinstance(x, ast.stmt) for x in sub):
            blocks.append(sub)
    for handler in getattr(stmt, "handlers", []) or []:
        if getattr(handler, "body", None):
            blocks.append(handler.body)
    for case in getattr(stmt, "cases", []) or []:
        if getattr(case, "body", None):
            blocks.append(case.body)
    return blocks


def _check_insecure_random(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-011: Gerador pseudoaleatório inseguro (random / numpy.random / uuid1) em segredo."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def scan_stmts(
        stmts: list[ast.stmt],
        rng_vars: set[str],
        tainted_vars: dict[str, ast.Call],
        in_sensitive_func: bool,
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scan_stmts(
                    stmt.body,
                    set(rng_vars),
                    {},
                    _is_random_sensitive_name(stmt.name),
                )
                continue
            if isinstance(stmt, ast.ClassDef):
                scan_stmts(stmt.body, set(rng_vars), {}, False)
                continue

            child_blocks = _iter_child_blocks(stmt)
            if child_blocks:
                # Inspeciona cabeçalho do bloco (if/with/for) sem reprocessar body
                header_nodes: list[ast.AST] = []
                for field_name, field_val in ast.iter_fields(stmt):
                    if field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
                        continue
                    if isinstance(field_val, ast.AST):
                        header_nodes.extend(_iter_scope_nodes(field_val))
                    elif isinstance(field_val, list):
                        for item in field_val:
                            if isinstance(item, ast.AST):
                                header_nodes.extend(_iter_scope_nodes(item))
                for sub in header_nodes:
                    if isinstance(sub, ast.Call):
                        for kw in sub.keywords:
                            if kw.arg and _is_random_sensitive_name(kw.arg):
                                if (
                                    _find_insecure_random_call(kw.value, imports, rng_vars)
                                    is not None
                                    or _find_tainted_random_var(kw.value, tainted_vars) is not None
                                ):
                                    add_hit(kw)
                        if in_sensitive_func and _is_insecure_random_call(sub, imports, rng_vars):
                            add_hit(sub)
                for block in child_blocks:
                    scan_stmts(block, rng_vars, tainted_vars, in_sensitive_func)
                continue

            for sub in _iter_scope_nodes(stmt):
                if isinstance(sub, ast.Assign):
                    for raw_target in sub.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, sub.value):
                            if isinstance(sub_val, ast.Call):
                                ctor = _resolved_name(sub_val.func, imports)
                                if ctor in _INSECURE_RNG_CTORS:
                                    if isinstance(sub_target, ast.Name):
                                        rng_vars.add(sub_target.id)
                                        tainted_vars.pop(sub_target.id, None)
                                    continue

                            if isinstance(sub_target, ast.Name):
                                rng_vars.discard(sub_target.id)

                            rand_call = _find_insecure_random_call(sub_val, imports, rng_vars)
                            tainted_call = (
                                rand_call
                                if rand_call is not None
                                else _find_tainted_random_var(sub_val, tainted_vars)
                            )
                            key_names = _extract_assign_key_names(sub_target)
                            if tainted_call is not None:
                                if any(_is_random_sensitive_name(k) for k in key_names):
                                    add_hit(sub)
                                elif isinstance(sub_target, ast.Name):
                                    tainted_vars[sub_target.id] = tainted_call
                            elif isinstance(sub_target, ast.Name):
                                tainted_vars.pop(sub_target.id, None)
                    continue

                elif isinstance(sub, ast.AnnAssign):
                    if isinstance(sub.value, ast.Call):
                        ctor = _resolved_name(sub.value.func, imports)
                        if ctor in _INSECURE_RNG_CTORS:
                            if isinstance(sub.target, ast.Name):
                                rng_vars.add(sub.target.id)
                                tainted_vars.pop(sub.target.id, None)
                            continue
                    if isinstance(sub.target, ast.Name) and sub.value is not None:
                        rng_vars.discard(sub.target.id)

                    rand_call = _find_insecure_random_call(sub.value, imports, rng_vars)
                    tainted_call = (
                        rand_call
                        if rand_call is not None
                        else _find_tainted_random_var(sub.value, tainted_vars)
                    )
                    key_names = _extract_assign_key_names(sub.target)
                    if tainted_call is not None:
                        if any(_is_random_sensitive_name(k) for k in key_names):
                            add_hit(sub)
                        elif isinstance(sub.target, ast.Name):
                            tainted_vars[sub.target.id] = tainted_call
                    elif isinstance(sub.target, ast.Name) and sub.value is not None:
                        tainted_vars.pop(sub.target.id, None)
                    continue

                elif isinstance(sub, ast.Dict):
                    for key_node, val_node in zip(sub.keys, sub.values):
                        key_str = _const_str(key_node, doc_ids)
                        if key_str is not None and _is_random_sensitive_name(key_str):
                            if (
                                _find_insecure_random_call(val_node, imports, rng_vars) is not None
                                or _find_tainted_random_var(val_node, tainted_vars) is not None
                            ):
                                add_hit(key_node if key_node is not None else sub)

                elif isinstance(sub, ast.Call):
                    for kw in sub.keywords:
                        if kw.arg and _is_random_sensitive_name(kw.arg):
                            if (
                                _find_insecure_random_call(kw.value, imports, rng_vars) is not None
                                or _find_tainted_random_var(kw.value, tainted_vars) is not None
                            ):
                                add_hit(kw)
                    if (
                        in_sensitive_func
                        and not isinstance(stmt, (ast.Assign, ast.AnnAssign))
                        and _is_insecure_random_call(sub, imports, rng_vars)
                    ):
                        add_hit(sub)

                elif isinstance(sub, ast.Return) and in_sensitive_func:
                    ret_call = _find_insecure_random_call(
                        sub.value, imports, rng_vars
                    ) or _find_tainted_random_var(sub.value, tainted_vars)
                    if ret_call is not None:
                        add_hit(ret_call)

    if isinstance(tree, ast.Module):
        scan_stmts(tree.body, set(), {}, False)
    return hits

_JWT_DECODE_FUNCS = {
    "jwt.decode",
    "jwt.decode_complete",
    "jwt.api_jwt.decode",
    "jwt.api_jwt.decode_complete",
    "jose.jwt.decode",
}

_JWT_ENCODE_FUNCS = {
    "jwt.encode",
    "jwt.api_jwt.encode",
    "jose.jwt.encode",
}

_JWT_UNVERIFIED_FUNCS = {
    "jwt.get_unverified_claims",
    "jose.jwt.get_unverified_claims",
}

_JWT_INSTANCE_CTORS = {
    "PyJWT",
    "jwt.PyJWT",
    "jwt.api_jwt.PyJWT",
}


def _is_falsy_verify_const(node: ast.AST) -> bool:
    """True para literais falsy explícitos (False, 0, None) em flags de verificação JWT."""
    return isinstance(node, ast.Constant) and (
        node.value is False or node.value is None or (type(node.value) is int and node.value == 0)
    )


def _options_disables_signature(
    node: ast.AST,
    doc_ids: set[int],
    local_exprs: dict[str, ast.AST],
) -> bool:
    """True se options contém verify_signature falsy (dict literal, dict() ou variável local)."""
    target = local_exprs.get(node.id, node) if isinstance(node, ast.Name) else node
    if isinstance(target, ast.Dict):
        for key_node, val_node in zip(target.keys, target.values):
            key_str = _const_str(key_node, doc_ids)
            if key_str == "verify_signature" and _is_falsy_verify_const(val_node):
                return True
    elif isinstance(target, ast.Call) and _dotted_name(target.func) == "dict":
        for kw in target.keywords:
            if kw.arg == "verify_signature" and _is_falsy_verify_const(kw.value):
                return True
    return False


def _algs_contains_none(
    node: ast.AST,
    doc_ids: set[int],
    local_exprs: dict[str, ast.AST],
) -> bool:
    """True se algorithm/algorithms inclui 'none' (case-insensitive) em literal ou coleção."""
    target = local_exprs.get(node.id, node) if isinstance(node, ast.Name) else node
    raw_str = _const_str(target, doc_ids)
    if raw_str is not None:
        return raw_str.strip().lower() == "none"
    if isinstance(target, (ast.List, ast.Tuple, ast.Set)):
        for elt in target.elts:
            elt_str = _const_str(elt, doc_ids)
            if elt_str is not None and elt_str.strip().lower() == "none":
                return True
    return False


def _classify_jwt_call(
    call_node: ast.Call,
    imports: dict[str, str],
    jwt_instances: set[str],
) -> Optional[str]:
    """Classifica chamada JWT como 'decode', 'encode', 'unverified' ou None."""
    resolved = _resolved_name(call_node.func, imports)
    if resolved in _JWT_DECODE_FUNCS:
        return "decode"
    if resolved in _JWT_ENCODE_FUNCS:
        return "encode"
    if resolved in _JWT_UNVERIFIED_FUNCS:
        return "unverified"

    if isinstance(call_node.func, ast.Attribute):
        method = call_node.func.attr
        owner = call_node.func.value
        is_jwt_inst = False
        if isinstance(owner, ast.Name) and owner.id in jwt_instances:
            is_jwt_inst = True
        elif isinstance(owner, ast.Call):
            if _resolved_name(owner.func, imports) in _JWT_INSTANCE_CTORS:
                is_jwt_inst = True
        if is_jwt_inst:
            if method in ("decode", "decode_complete"):
                return "decode"
            if method == "encode":
                return "encode"
    return None


def _check_insecure_jwt(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-017: JWT sem verificação de assinatura ou com algoritmo 'none' em Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def scan_stmts(
        stmts: list[ast.stmt],
        local_exprs: dict[str, ast.AST],
        jwt_instances: set[str],
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scan_stmts(stmt.body, dict(local_exprs), set(jwt_instances))
                continue

            child_blocks = _iter_child_blocks(stmt)
            if child_blocks:
                header_nodes: list[ast.AST] = []
                for field_name, field_val in ast.iter_fields(stmt):
                    if field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
                        continue
                    if isinstance(field_val, ast.AST):
                        header_nodes.extend(_iter_scope_nodes(field_val))
                    elif isinstance(field_val, list):
                        for item in field_val:
                            if isinstance(item, ast.AST):
                                header_nodes.extend(_iter_scope_nodes(item))
                for sub in header_nodes:
                    if isinstance(sub, ast.Call):
                        _inspect_jwt_call(sub, local_exprs, jwt_instances)
                for block in child_blocks:
                    scan_stmts(block, local_exprs, jwt_instances)
                continue

            for sub in _iter_scope_nodes(stmt):
                if isinstance(sub, ast.Assign):
                    for raw_target in sub.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, sub.value):
                            if isinstance(sub_target, ast.Name) and sub_val is not None:
                                local_exprs[sub_target.id] = sub_val
                                if (
                                    isinstance(sub_val, ast.Call)
                                    and _resolved_name(sub_val.func, imports)
                                    in _JWT_INSTANCE_CTORS
                                ):
                                    jwt_instances.add(sub_target.id)
                                else:
                                    jwt_instances.discard(sub_target.id)

                elif isinstance(sub, ast.AnnAssign):
                    if isinstance(sub.target, ast.Name) and sub.value is not None:
                        local_exprs[sub.target.id] = sub.value
                        if (
                            isinstance(sub.value, ast.Call)
                            and _resolved_name(sub.value.func, imports) in _JWT_INSTANCE_CTORS
                        ):
                            jwt_instances.add(sub.target.id)
                        else:
                            jwt_instances.discard(sub.target.id)

                elif isinstance(sub, ast.Call):
                    _inspect_jwt_call(sub, local_exprs, jwt_instances)

    def _inspect_jwt_call(
        sub: ast.Call,
        local_exprs: dict[str, ast.AST],
        jwt_instances: set[str],
    ) -> None:
        kind = _classify_jwt_call(sub, imports, jwt_instances)
        if kind is None:
            return

        if kind == "unverified":
            add_hit(sub)
            return

        if kind == "encode":
            alg_unsafe = any(
                kw.arg == "algorithm" and _algs_contains_none(kw.value, doc_ids, local_exprs)
                for kw in sub.keywords
            )
            if not alg_unsafe and len(sub.args) >= 3:
                alg_unsafe = _algs_contains_none(sub.args[2], doc_ids, local_exprs)
            if alg_unsafe:
                add_hit(sub)
            return

        # kind == "decode"
        unsafe = False
        has_starargs = any(isinstance(a, ast.Starred) for a in sub.args)
        has_kwargs_unpack = any(kw.arg is None for kw in sub.keywords)
        kw_names = {kw.arg for kw in sub.keywords if kw.arg is not None}
        has_key = len(sub.args) >= 2 or "key" in kw_names or has_starargs or has_kwargs_unpack
        has_algs = (
            len(sub.args) >= 3
            or bool(kw_names & {"algorithms", "algorithm"})
            or has_starargs
            or has_kwargs_unpack
        )
        if not has_key and not has_algs:
            unsafe = True
        for kw in sub.keywords:
            if kw.arg == "verify" and _is_falsy_verify_const(kw.value):
                unsafe = True
            elif kw.arg == "options" and _options_disables_signature(
                kw.value, doc_ids, local_exprs
            ):
                unsafe = True
            elif kw.arg in ("algorithms", "algorithm") and _algs_contains_none(
                kw.value, doc_ids, local_exprs
            ):
                unsafe = True
        if not unsafe and len(sub.args) >= 3:
            if _algs_contains_none(sub.args[2], doc_ids, local_exprs):
                unsafe = True
        if unsafe:
            add_hit(sub)

    if isinstance(tree, ast.Module):
        scan_stmts(tree.body, {}, set())
    return hits

_DEBUG_WEB_CTORS = {"Flask", "Quart", "FastAPI", "Starlette", "Sanic"}
_DEBUG_DEFAULT_APPS = {"app", "application", "server", "api", "web"}
_DEBUG_RUN_METHODS = {"run", "run_server"}


def _is_truthy_debug_value(node: Optional[ast.AST], true_vars: set[str]) -> bool:
    if node is None:
        return False
    if _is_true_constant(node):
        return True
    return isinstance(node, ast.Name) and node.id in true_vars


def _check_debug_mode(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-008: Modo debug habilitado diretamente no código em frameworks web Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def handle_target_assign(
        target: ast.AST,
        value: Optional[ast.AST],
        owner_node: ast.AST,
        true_vars: set[str],
        web_apps: set[str],
    ) -> None:
        if isinstance(target, ast.Name):
            if _is_true_constant(value):
                true_vars.add(target.id)
            else:
                true_vars.discard(target.id)
            if isinstance(value, ast.Call):
                ctor_name = _resolved_name(value.func, imports).rpartition(".")[2]
                if ctor_name in _DEBUG_WEB_CTORS:
                    web_apps.add(target.id)
            if target.id == "DEBUG" and _is_truthy_debug_value(value, true_vars):
                add_hit(owner_node)
        elif isinstance(target, ast.Attribute):
            if target.attr == "DEBUG" and _is_truthy_debug_value(value, true_vars):
                add_hit(owner_node)
            elif (
                target.attr == "debug"
                and isinstance(target.value, ast.Name)
                and target.value.id in web_apps
                and _is_truthy_debug_value(value, true_vars)
            ):
                add_hit(owner_node)
        elif isinstance(target, ast.Subscript):
            key_str = _const_str(target.slice, doc_ids)
            if key_str == "DEBUG" and _is_truthy_debug_value(value, true_vars):
                add_hit(owner_node)

    def scan_stmts(
        stmts: list[ast.stmt],
        true_vars: set[str],
        web_apps: set[str],
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scan_stmts(stmt.body, set(true_vars), set(web_apps))
                continue

            child_blocks = _iter_child_blocks(stmt)
            if child_blocks:
                for block in child_blocks:
                    scan_stmts(block, true_vars, web_apps)
                continue

            for sub in _iter_scope_nodes(stmt):
                if isinstance(sub, ast.Assign):
                    for raw_target in sub.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, sub.value):
                            handle_target_assign(sub_target, sub_val, sub, true_vars, web_apps)

                elif isinstance(sub, ast.AnnAssign):
                    handle_target_assign(sub.target, sub.value, sub, true_vars, web_apps)

                elif isinstance(sub, ast.Call):
                    resolved = _resolved_name(sub.func, imports)
                    ctor_tail = resolved.rpartition(".")[2] or resolved

                    if ctor_tail in _DEBUG_WEB_CTORS or resolved == "uvicorn.run":
                        if any(
                            kw.arg == "debug" and _is_truthy_debug_value(kw.value, true_vars)
                            for kw in sub.keywords
                        ):
                            add_hit(sub)
                        continue

                    if resolved in ("werkzeug.serving.run_simple", "run_simple"):
                        if any(
                            kw.arg in ("use_debugger", "use_evalex")
                            and _is_truthy_debug_value(kw.value, true_vars)
                            for kw in sub.keywords
                        ):
                            add_hit(sub)
                        continue

                    if isinstance(sub.func, ast.Attribute):
                        if (
                            sub.func.attr in _DEBUG_RUN_METHODS
                            and isinstance(sub.func.value, ast.Name)
                            and sub.func.value.id in web_apps
                        ):
                            if any(
                                kw.arg in ("debug", "use_debugger", "use_evalex")
                                and _is_truthy_debug_value(kw.value, true_vars)
                                for kw in sub.keywords
                            ):
                                add_hit(sub)
                        elif (
                            sub.func.attr in ("update", "from_mapping")
                            and _dotted_name(sub.func.value).endswith("config")
                        ):
                            bad = any(
                                kw.arg == "DEBUG" and _is_truthy_debug_value(kw.value, true_vars)
                                for kw in sub.keywords
                            )
                            for arg in sub.args:
                                if isinstance(arg, ast.Dict):
                                    for k_node, v_node in zip(arg.keys, arg.values):
                                        if (
                                            _const_str(k_node, doc_ids) == "DEBUG"
                                            and _is_truthy_debug_value(v_node, true_vars)
                                        ):
                                            bad = True
                            if bad:
                                add_hit(sub)

    if isinstance(tree, ast.Module):
        scan_stmts(tree.body, set(), set(_DEBUG_DEFAULT_APPS))
    return hits

_HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}

_TLS_VERIFY_FUNCS = (
    {f"requests.{m}" for m in _HTTP_VERBS}
    | {f"httpx.{m}" for m in _HTTP_VERBS}
    | {"httpx.Client", "httpx.AsyncClient"}
)

_HTTP_CLIENT_CTORS = {"requests.Session", "httpx.Client", "httpx.AsyncClient"}
_AIOHTTP_SESSION_CTORS = {"aiohttp.ClientSession"}
_SSL_CONTEXT_CTORS = {"ssl.create_default_context", "ssl.SSLContext"}
_URLLIB3_POOL_CTORS = {
    "urllib3.PoolManager",
    "urllib3.ProxyManager",
    "urllib3.HTTPSConnectionPool",
    "urllib3.connectionpool.HTTPSConnectionPool",
}


def _is_false_value(node: Optional[ast.AST], false_vars: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant) and node.value is False:
        return True
    return isinstance(node, ast.Name) and node.id in false_vars


def _is_cert_none_value(
    node: Optional[ast.AST],
    imports: dict[str, str],
    doc_ids: set[int],
) -> bool:
    if node is None:
        return False
    if _resolved_name(node, imports) == "ssl.CERT_NONE":
        return True
    raw = _const_str(node, doc_ids)
    return raw is not None and raw.strip().upper() == "CERT_NONE"


def _check_insecure_tls(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-010: Verificação de certificado TLS/SSL desabilitada em clientes Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def register_var(
        target: Optional[ast.AST],
        val: Optional[ast.AST],
        false_vars: set[str],
        http_clients: set[str],
        aiohttp_sessions: set[str],
        ssl_contexts: set[str],
    ) -> None:
        key = _dotted_name(target) if isinstance(target, (ast.Name, ast.Attribute)) else ""
        if not key:
            return
        if isinstance(target, ast.Name):
            if isinstance(val, ast.Constant) and val.value is False:
                false_vars.add(key)
            else:
                false_vars.discard(key)
        if isinstance(val, ast.Call):
            ctor = _resolved_name(val.func, imports)
            if ctor in _HTTP_CLIENT_CTORS:
                http_clients.add(key)
            elif ctor in _AIOHTTP_SESSION_CTORS:
                aiohttp_sessions.add(key)
            elif ctor in _SSL_CONTEXT_CTORS:
                ssl_contexts.add(key)

    def inspect_expr(
        expr: Optional[ast.AST],
        false_vars: set[str],
        http_clients: set[str],
        aiohttp_sessions: set[str],
    ) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if not isinstance(sub, ast.Call):
                continue
            resolved = _resolved_name(sub.func, imports)

            if resolved == "ssl._create_unverified_context":
                add_hit(sub)
                continue

            if resolved in _TLS_VERIFY_FUNCS:
                if any(
                    kw.arg == "verify" and _is_false_value(kw.value, false_vars)
                    for kw in sub.keywords
                ):
                    add_hit(sub)
                continue

            if resolved == "aiohttp.TCPConnector":
                if any(
                    kw.arg in ("ssl", "verify_ssl") and _is_false_value(kw.value, false_vars)
                    for kw in sub.keywords
                ):
                    add_hit(sub)
                continue

            if resolved in _URLLIB3_POOL_CTORS:
                if any(
                    kw.arg == "cert_reqs" and _is_cert_none_value(kw.value, imports, doc_ids)
                    for kw in sub.keywords
                ):
                    add_hit(sub)
                continue

            if isinstance(sub.func, ast.Attribute):
                method = sub.func.attr
                owner_node = sub.func.value
                owner_key = (
                    _dotted_name(owner_node)
                    if isinstance(owner_node, (ast.Name, ast.Attribute))
                    else ""
                )
                inline_ctor = (
                    _resolved_name(owner_node.func, imports)
                    if isinstance(owner_node, ast.Call)
                    else ""
                )
                if (
                    owner_key in http_clients or inline_ctor in _HTTP_CLIENT_CTORS
                ) and method in _HTTP_VERBS:
                    if any(
                        kw.arg == "verify" and _is_false_value(kw.value, false_vars)
                        for kw in sub.keywords
                    ):
                        add_hit(sub)
                elif (
                    owner_key in aiohttp_sessions or inline_ctor in _AIOHTTP_SESSION_CTORS
                ) and method in _HTTP_VERBS:
                    if any(
                        kw.arg in ("ssl", "verify_ssl") and _is_false_value(kw.value, false_vars)
                        for kw in sub.keywords
                    ):
                        add_hit(sub)

    def check_attr_assign(
        target: ast.AST,
        val: Optional[ast.AST],
        owner_node: ast.AST,
        false_vars: set[str],
        http_clients: set[str],
        ssl_contexts: set[str],
    ) -> None:
        if val is not None and _resolved_name(val, imports) == "ssl._create_unverified_context":
            add_hit(owner_node)
            return
        if not isinstance(target, ast.Attribute):
            return
        owner_key = (
            _dotted_name(target.value)
            if isinstance(target.value, (ast.Name, ast.Attribute))
            else ""
        )
        if target.attr == "verify_mode" and _is_cert_none_value(val, imports, doc_ids):
            add_hit(owner_node)
        elif (
            target.attr == "check_hostname"
            and owner_key in ssl_contexts
            and _is_false_value(val, false_vars)
        ):
            add_hit(owner_node)
        elif (
            target.attr == "verify"
            and owner_key in http_clients
            and _is_false_value(val, false_vars)
        ):
            add_hit(owner_node)

    def scan_scope(
        stmts: list[ast.stmt],
        inherited_false: set[str],
        inherited_http: set[str],
        inherited_aio: set[str],
        inherited_ssl: set[str],
    ) -> None:
        false_vars = set(inherited_false)
        http_clients = set(inherited_http)
        aiohttp_sessions = set(inherited_aio)
        ssl_contexts = set(inherited_ssl)

        def walk_stmts(block: list[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    scan_scope(
                        stmt.body, false_vars, http_clients, aiohttp_sessions, ssl_contexts
                    )
                    continue

                if isinstance(stmt, ast.Assign):
                    inspect_expr(stmt.value, false_vars, http_clients, aiohttp_sessions)
                    for raw_target in stmt.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, stmt.value):
                            register_var(
                                sub_target,
                                sub_val,
                                false_vars,
                                http_clients,
                                aiohttp_sessions,
                                ssl_contexts,
                            )
                            check_attr_assign(
                                sub_target, sub_val, stmt, false_vars, http_clients, ssl_contexts
                            )
                elif isinstance(stmt, ast.AnnAssign):
                    inspect_expr(stmt.value, false_vars, http_clients, aiohttp_sessions)
                    register_var(
                        stmt.target,
                        stmt.value,
                        false_vars,
                        http_clients,
                        aiohttp_sessions,
                        ssl_contexts,
                    )
                    check_attr_assign(
                        stmt.target, stmt.value, stmt, false_vars, http_clients, ssl_contexts
                    )
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        inspect_expr(item.context_expr, false_vars, http_clients, aiohttp_sessions)
                        register_var(
                            item.optional_vars,
                            item.context_expr,
                            false_vars,
                            http_clients,
                            aiohttp_sessions,
                            ssl_contexts,
                        )
                    walk_stmts(stmt.body)
                elif isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    inspect_expr(
                        getattr(stmt, "test", None) or getattr(stmt, "iter", None),
                        false_vars,
                        http_clients,
                        aiohttp_sessions,
                    )
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    for handler in stmt.handlers:
                        walk_stmts(handler.body)
                    walk_stmts(stmt.orelse)
                    walk_stmts(stmt.finalbody)
                else:
                    inspect_expr(stmt, false_vars, http_clients, aiohttp_sessions)

        walk_stmts(stmts)

    if isinstance(tree, ast.Module):
        scan_scope(tree.body, set(), set(), set(), set())
    return hits

_CORS_BOOL_SETTINGS = {"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"}
_CORS_ORIGIN_SETTINGS = {"CORS_ALLOWED_ORIGINS", "CORS_ORIGIN_WHITELIST", "CORS_ORIGINS"}
_CORS_HEADER_METHODS = {"send_header", "add", "set", "set_header", "add_header"}
_CORS_PERMISSIVE_REGEXES = {".*", ".+", "^.*$", "^.+$", "https?://.*", "^https?://.*$"}


def _is_wildcard_origin(
    node: Optional[ast.AST],
    wildcard_vars: set[str],
    doc_ids: set[int],
) -> bool:
    if node is None:
        return False
    raw = _const_str(node, doc_ids)
    if raw is not None and raw.strip() == "*":
        return True
    if isinstance(node, ast.Name) and node.id in wildcard_vars:
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_is_wildcard_origin(el, wildcard_vars, doc_ids) for el in node.elts)
    return False


def _is_permissive_origin_regex(
    node: Optional[ast.AST],
    regex_vars: set[str],
    doc_ids: set[int],
) -> bool:
    if node is None:
        return False
    raw = _const_str(node, doc_ids)
    if raw is not None and raw.strip() in _CORS_PERMISSIVE_REGEXES:
        return True
    return isinstance(node, ast.Name) and node.id in regex_vars


def _resources_has_wildcard(
    node: Optional[ast.AST],
    wildcard_vars: set[str],
    doc_ids: set[int],
) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    for val in node.values:
        if _is_wildcard_origin(val, wildcard_vars, doc_ids):
            return True
        if isinstance(val, ast.Dict):
            for k_node, v_node in zip(val.keys, val.values):
                k_str = _const_str(k_node, doc_ids)
                if (
                    k_str is not None
                    and k_str.strip().lower() == "origins"
                    and _is_wildcard_origin(v_node, wildcard_vars, doc_ids)
                ):
                    return True
    return False


def _check_open_cors(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-012: Política de CORS excessivamente permissiva (*) em Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def is_truthy(node: Optional[ast.AST], true_vars: set[str]) -> bool:
        return _is_true_constant(node) or (isinstance(node, ast.Name) and node.id in true_vars)

    def inspect_expr(
        expr: Optional[ast.AST],
        wildcard_vars: set[str],
        regex_vars: set[str],
        cors_objs: set[str],
    ) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Dict):
                for k_node, v_node in zip(sub.keys, sub.values):
                    k_str = _const_str(k_node, doc_ids)
                    if (
                        k_str is not None
                        and k_str.strip().lower() == "access-control-allow-origin"
                        and _is_wildcard_origin(v_node, wildcard_vars, doc_ids)
                    ):
                        add_hit(sub)
                continue

            if not isinstance(sub, ast.Call):
                continue

            resolved = _resolved_name(sub.func, imports)
            tail = resolved.rpartition(".")[2] or resolved
            kw_map = {kw.arg: kw.value for kw in sub.keywords if kw.arg}
            has_kwargs_star = any(kw.arg is None for kw in sub.keywords)

            is_cors_init_app = (
                isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "init_app"
                and _dotted_name(sub.func.value) in cors_objs
            )
            if resolved in ("flask_cors.CORS", "CORS") or is_cors_init_app:
                # CORS() sem app (Application Factory) configura na chamada init_app(app, ...)
                if resolved in ("flask_cors.CORS", "CORS") and not sub.args and not sub.keywords:
                    continue
                if "origins" in kw_map:
                    if _is_wildcard_origin(kw_map["origins"], wildcard_vars, doc_ids):
                        add_hit(sub)
                elif "resources" in kw_map:
                    if _resources_has_wildcard(kw_map["resources"], wildcard_vars, doc_ids):
                        add_hit(sub)
                elif not has_kwargs_star and (sub.args or is_cors_init_app):
                    add_hit(sub)
                continue

            if resolved in ("flask_cors.cross_origin", "cross_origin"):
                if "origins" in kw_map:
                    if _is_wildcard_origin(kw_map["origins"], wildcard_vars, doc_ids):
                        add_hit(sub)
                elif not has_kwargs_star:
                    add_hit(sub)
                continue

            is_cors_mw = tail == "CORSMiddleware"
            if not is_cors_mw and sub.args:
                arg0_tail = _resolved_name(sub.args[0], imports).rpartition(".")[2]
                is_cors_mw = arg0_tail == "CORSMiddleware"
            if is_cors_mw:
                if _is_wildcard_origin(
                    kw_map.get("allow_origins"), wildcard_vars, doc_ids
                ) or _is_permissive_origin_regex(
                    kw_map.get("allow_origin_regex"), regex_vars, doc_ids
                ):
                    add_hit(sub)
                continue

            if (
                isinstance(sub.func, ast.Attribute)
                and sub.func.attr in _CORS_HEADER_METHODS
                and len(sub.args) >= 2
            ):
                h_name = _const_str(sub.args[0], doc_ids)
                if (
                    h_name is not None
                    and h_name.strip().lower() == "access-control-allow-origin"
                    and _is_wildcard_origin(sub.args[1], wildcard_vars, doc_ids)
                ):
                    add_hit(sub)

    def handle_assign(
        target: ast.AST,
        val: Optional[ast.AST],
        owner_node: ast.AST,
        true_vars: set[str],
        wildcard_vars: set[str],
        regex_vars: set[str],
        cors_objs: set[str],
    ) -> None:
        if isinstance(target, (ast.Name, ast.Attribute)) and isinstance(val, ast.Call):
            if _resolved_name(val.func, imports) in ("flask_cors.CORS", "CORS"):
                key = _dotted_name(target)
                if key:
                    cors_objs.add(key)

        if isinstance(target, ast.Name):
            if _is_true_constant(val):
                true_vars.add(target.id)
            else:
                true_vars.discard(target.id)
            if _is_wildcard_origin(val, wildcard_vars, doc_ids):
                wildcard_vars.add(target.id)
            else:
                wildcard_vars.discard(target.id)
            if _is_permissive_origin_regex(val, regex_vars, doc_ids):
                regex_vars.add(target.id)
            else:
                regex_vars.discard(target.id)

            if target.id in _CORS_BOOL_SETTINGS and is_truthy(val, true_vars):
                add_hit(owner_node)
            elif target.id in _CORS_ORIGIN_SETTINGS and _is_wildcard_origin(
                val, wildcard_vars, doc_ids
            ):
                add_hit(owner_node)
        elif isinstance(target, ast.Attribute):
            if target.attr in _CORS_BOOL_SETTINGS and is_truthy(val, true_vars):
                add_hit(owner_node)
            elif target.attr in _CORS_ORIGIN_SETTINGS and _is_wildcard_origin(
                val, wildcard_vars, doc_ids
            ):
                add_hit(owner_node)
        elif isinstance(target, ast.Subscript):
            key_str = _const_str(target.slice, doc_ids)
            if key_str is None:
                return
            low = key_str.strip().lower()
            if low in ("access-control-allow-origin", "cors_origins", "cors_allowed_origins"):
                if _is_wildcard_origin(val, wildcard_vars, doc_ids):
                    add_hit(owner_node)
            elif low in ("cors_allow_all_origins", "cors_origin_allow_all"):
                if is_truthy(val, true_vars):
                    add_hit(owner_node)

    def scan_scope(
        stmts: list[ast.stmt],
        inherited_true: set[str],
        inherited_wild: set[str],
        inherited_regex: set[str],
        inherited_cors: set[str],
    ) -> None:
        true_vars = set(inherited_true)
        wildcard_vars = set(inherited_wild)
        regex_vars = set(inherited_regex)
        cors_objs = set(inherited_cors)

        def walk_stmts(block: list[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for dec in stmt.decorator_list:
                        if isinstance(dec, (ast.Name, ast.Attribute)):
                            if _resolved_name(dec, imports) in (
                                "flask_cors.cross_origin",
                                "cross_origin",
                            ):
                                add_hit(dec)
                        else:
                            inspect_expr(dec, wildcard_vars, regex_vars, cors_objs)
                    scan_scope(stmt.body, true_vars, wildcard_vars, regex_vars, cors_objs)
                    continue

                if isinstance(stmt, ast.Assign):
                    inspect_expr(stmt.value, wildcard_vars, regex_vars, cors_objs)
                    for raw_target in stmt.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, stmt.value):
                            handle_assign(
                                sub_target,
                                sub_val,
                                stmt,
                                true_vars,
                                wildcard_vars,
                                regex_vars,
                                cors_objs,
                            )
                elif isinstance(stmt, ast.AnnAssign):
                    inspect_expr(stmt.value, wildcard_vars, regex_vars, cors_objs)
                    handle_assign(
                        stmt.target,
                        stmt.value,
                        stmt,
                        true_vars,
                        wildcard_vars,
                        regex_vars,
                        cors_objs,
                    )
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        inspect_expr(item.context_expr, wildcard_vars, regex_vars, cors_objs)
                    walk_stmts(stmt.body)
                elif isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    inspect_expr(
                        getattr(stmt, "test", None) or getattr(stmt, "iter", None),
                        wildcard_vars,
                        regex_vars,
                        cors_objs,
                    )
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    for handler in stmt.handlers:
                        walk_stmts(handler.body)
                    walk_stmts(stmt.orelse)
                    walk_stmts(stmt.finalbody)
                else:
                    inspect_expr(stmt, wildcard_vars, regex_vars, cors_objs)

        walk_stmts(stmts)

    if isinstance(tree, ast.Module):
        scan_scope(tree.body, set(), set(), set(), {"cors"})
    return hits

_CSRF_BOOL_SETTINGS = {"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"}
_CSRF_PROTECT_CTORS = {
    "CSRFProtect",
    "flask_wtf.CSRFProtect",
    "flask_wtf.csrf.CSRFProtect",
    "CsrfProtect",
}
_CSRF_EXEMPT_FUNCS = {
    "csrf_exempt",
    "django.views.decorators.csrf.csrf_exempt",
}


def _dict_has_csrf_false(
    node: Optional[ast.AST],
    false_vars: set[str],
    doc_ids: set[int],
) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    for k_node, v_node in zip(node.keys, node.values):
        k_str = _const_str(k_node, doc_ids)
        if k_str is not None and k_str.strip().lower() == "csrf":
            if _is_false_value(v_node, false_vars):
                return True
    return False


def _check_missing_csrf(
    tree: ast.AST, lines: list[str]
) -> list[tuple[int, int, Optional[str]]]:
    """CG-021: Proteção contra CSRF explicitamente desativada ou isenta em Python."""
    hits: list[tuple[int, int, Optional[str]]] = []
    seen_lines: set[int] = set()
    doc_ids = _docstring_constant_ids(tree)
    imports = _import_map(tree)

    def add_hit(node: ast.AST) -> None:
        ln = getattr(node, "lineno", 0)
        if ln and ln not in seen_lines:
            seen_lines.add(ln)
            hits.append((ln, getattr(node, "col_offset", 0) + 1, None))

    def is_exempt_ref(node: ast.AST, csrf_objs: set[str]) -> bool:
        resolved = _resolved_name(node, imports)
        if resolved in _CSRF_EXEMPT_FUNCS or resolved.endswith(".csrf_exempt"):
            return True
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "exempt"
            and isinstance(node.value, ast.Name)
            and node.value.id in csrf_objs
        )

    def is_csrf_form_or_config_call(call_node: ast.Call) -> bool:
        resolved = _resolved_name(call_node.func, imports)
        tail = resolved.rpartition(".")[2] or resolved
        if not tail:
            return False
        low = tail.lower()
        if "form" in low or "csrf" in low or "security" in low or "middleware" in low:
            return True
        return tail[0].isupper()

    def inspect_expr(
        expr: Optional[ast.AST],
        false_vars: set[str],
        csrf_objs: set[str],
    ) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            if not isinstance(sub, ast.Call):
                continue

            if is_exempt_ref(sub.func, csrf_objs):
                add_hit(sub)
                continue

            if any(is_exempt_ref(arg, csrf_objs) for arg in sub.args):
                add_hit(sub)
                continue

            for kw in sub.keywords:
                if kw.arg == "csrf_enabled" and _is_false_value(kw.value, false_vars):
                    add_hit(sub)
                elif (
                    kw.arg == "csrf"
                    and _is_false_value(kw.value, false_vars)
                    and is_csrf_form_or_config_call(sub)
                ):
                    add_hit(sub)
                elif kw.arg == "meta" and _dict_has_csrf_false(kw.value, false_vars, doc_ids):
                    add_hit(sub)

            if (
                isinstance(sub.func, ast.Attribute)
                and sub.func.attr in ("update", "from_mapping")
                and _dotted_name(sub.func.value).endswith("config")
            ):
                bad = any(
                    kw.arg in _CSRF_BOOL_SETTINGS and _is_false_value(kw.value, false_vars)
                    for kw in sub.keywords
                )
                for arg in sub.args:
                    if isinstance(arg, ast.Dict):
                        for k_node, v_node in zip(arg.keys, arg.values):
                            if (
                                _const_str(k_node, doc_ids) in _CSRF_BOOL_SETTINGS
                                and _is_false_value(v_node, false_vars)
                            ):
                                bad = True
                if bad:
                    add_hit(sub)

    def handle_assign(
        target: ast.AST,
        val: Optional[ast.AST],
        owner_node: ast.AST,
        false_vars: set[str],
        csrf_objs: set[str],
        in_meta_class: bool,
    ) -> None:
        if isinstance(target, ast.Name):
            if isinstance(val, ast.Constant) and val.value is False:
                false_vars.add(target.id)
            else:
                false_vars.discard(target.id)
            if isinstance(val, ast.Call):
                ctor = _resolved_name(val.func, imports)
                if ctor in _CSRF_PROTECT_CTORS or ctor.rpartition(".")[2] in _CSRF_PROTECT_CTORS:
                    csrf_objs.add(target.id)
            if target.id in _CSRF_BOOL_SETTINGS and _is_false_value(val, false_vars):
                add_hit(owner_node)
            elif in_meta_class and target.id == "csrf" and _is_false_value(val, false_vars):
                add_hit(owner_node)
        elif isinstance(target, ast.Attribute):
            if target.attr in _CSRF_BOOL_SETTINGS and _is_false_value(val, false_vars):
                add_hit(owner_node)
        elif isinstance(target, ast.Subscript):
            key_str = _const_str(target.slice, doc_ids)
            if key_str in _CSRF_BOOL_SETTINGS and _is_false_value(val, false_vars):
                add_hit(owner_node)

    def scan_scope(
        stmts: list[ast.stmt],
        inherited_false: set[str],
        inherited_csrf: set[str],
        in_meta_class: bool = False,
    ) -> None:
        false_vars = set(inherited_false)
        csrf_objs = set(inherited_csrf)

        def walk_stmts(block: list[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for dec in stmt.decorator_list:
                        if is_exempt_ref(dec, csrf_objs):
                            add_hit(dec)
                        else:
                            inspect_expr(dec, false_vars, csrf_objs)
                    is_meta = isinstance(stmt, ast.ClassDef) and stmt.name == "Meta"
                    scan_scope(stmt.body, false_vars, csrf_objs, in_meta_class=is_meta)
                    continue

                if isinstance(stmt, ast.Assign):
                    inspect_expr(stmt.value, false_vars, csrf_objs)
                    for raw_target in stmt.targets:
                        for sub_target, sub_val in _iter_assign_pairs(raw_target, stmt.value):
                            handle_assign(
                                sub_target, sub_val, stmt, false_vars, csrf_objs, in_meta_class
                            )
                elif isinstance(stmt, ast.AnnAssign):
                    inspect_expr(stmt.value, false_vars, csrf_objs)
                    handle_assign(
                        stmt.target, stmt.value, stmt, false_vars, csrf_objs, in_meta_class
                    )
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        inspect_expr(item.context_expr, false_vars, csrf_objs)
                    walk_stmts(stmt.body)
                elif isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    inspect_expr(
                        getattr(stmt, "test", None) or getattr(stmt, "iter", None),
                        false_vars,
                        csrf_objs,
                    )
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    for handler in stmt.handlers:
                        walk_stmts(handler.body)
                    walk_stmts(stmt.orelse)
                    walk_stmts(stmt.finalbody)
                else:
                    inspect_expr(stmt, false_vars, csrf_objs)

        walk_stmts(stmts)

    if isinstance(tree, ast.Module):
        scan_scope(tree.body, set(), {"csrf"})
    return hits

AST_CHECK_REGISTRY: dict[
    str, Callable[[ast.AST, list[str]], list[tuple[int, int, Optional[str]]]]
] = { 
    "insecure_random": _check_insecure_random,
    "insecure_jwt": _check_insecure_jwt,
    "debug_mode": _check_debug_mode,
    "hardcoded_secret": _check_hardcoded_secret,
    "plaintext_password": _check_plaintext_password,
    "weak_hash": _check_weak_hash,
    "insecure_tls": _check_insecure_tls,
    "open_cors": _check_open_cors,
    "missing_csrf": _check_missing_csrf,
    "unprotected_route": _check_unprotected_routes,
    "idor_route": _check_idor_routes,
    "unvalidated_input": _check_unvalidated_input,
    "exposed_exception": _check_exposed_exceptions,
    "unvalidated_upload": _check_unvalidated_uploads,
    "insecure_cookie": _check_insecure_cookie,
    "sql_injection": _check_sql_injection,
    "dynamic_exec": _check_dynamic_exec,
    "command_injection": _check_command_injection,
    "unsafe_deserialization": _check_unsafe_deserialization,
    "sensitive_log": _check_sensitive_log,
}

def _build_decorated_func_ranges(tree: ast.AST) -> dict[int, tuple[int, int]]:
    """Mapeia cada linha de uma função decorada para (linha_primeiro_decorador, linha_def)."""
    line_to_range: dict[int, tuple[int, int, int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.decorator_list:
            first_dec = min(d.lineno for d in node.decorator_list)
            def_line = node.lineno
            end_line = getattr(node, "end_lineno", def_line)
            span = end_line - first_dec
            for ln in range(first_dec, end_line + 1):
                prev = line_to_range.get(ln)
                if prev is None or span < prev[0]:
                    line_to_range[ln] = (span, first_dec, def_line)
    return {ln: (first_dec, def_line) for ln, (_, first_dec, def_line) in line_to_range.items()}


def apply_ast_rules(
    content: str,
    file_path: str,
    rules: list[Rule],
) -> tuple[list[Finding], list[IgnoredFinding], list[ScanError]]:
    """Analisa código Python via AST (sem jamais executá-lo) e aplica regras estruturais."""
    findings: list[Finding] = []
    ignored: list[IgnoredFinding] = []
    errors: list[ScanError] = []

    ast_rules = [
        r for r in rules if r.applies_to("python") and r.engine in ("ast", "hybrid") and r.ast_check
    ]
    if not ast_rules:
        return findings, ignored, errors

    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError as exc:
        errors.append(
            ScanError(
                file_path=file_path,
                error_type="SyntaxError",
                message=f"Erro de sintaxe Python na linha {exc.lineno}: {exc.msg}",
            )
        )
        if not exc.lineno or exc.lineno <= 1:
            return findings, ignored, errors
        prefix_src = "\n".join(content.splitlines()[: exc.lineno - 1])
        if not prefix_src.strip():
            return findings, ignored, errors
        try:
            tree = ast.parse(prefix_src, filename=file_path)
        except Exception:
            return findings, ignored, errors
    except (ValueError, RecursionError, MemoryError) as exc:
        # Entrada patológica (bytes nulos, aninhamento extremo): registra e segue, sem derrubar a análise.
        errors.append(
            ScanError(
                file_path=file_path,
                error_type="AstParseError",
                message=f"Não foi possível construir a AST ({type(exc).__name__}); arquivo não analisado por regras AST.",
            )
        )
        return findings, ignored, errors

    lines = content.splitlines()
    masked_text, comment_texts = mask_comments(content, "python")
    masked_lines = masked_text.splitlines()
    decorated_ranges = _build_decorated_func_ranges(tree)

    for rule in ast_rules:
        checker = AST_CHECK_REGISTRY.get(rule.ast_check or "")
        if checker is None:
            continue

        try:
            hits = checker(tree, lines)
        except Exception as exc:  # um checker defeituoso não pode interromper os demais (RF-11)
            errors.append(
                ScanError(
                    file_path=file_path,
                    error_type="AstCheckError",
                    message=f"Checker AST '{rule.ast_check}' (regra {rule.id}) falhou: {type(exc).__name__}.",
                )
            )
            continue
        for line_num, col_num, custom_snippet in hits:
            raw_line = lines[line_num - 1] if 1 <= line_num <= len(lines) else ""
            # Supressão só vale em comentário real: na própria linha, na linha anterior (somente
            # comentário) ou, para funções decoradas, em qualquer linha de [primeiro_decorador..def]
            # e na linha exclusivamente de comentário imediatamente acima do primeiro decorador.
            func_span = decorated_ranges.get(line_num)
            if func_span is not None:
                first_dec, def_line = func_span
                candidate_lines = list(range(first_dec, max(def_line, line_num) + 1))
                suppression_reason = None
                for cand_ln in candidate_lines:
                    suppression_reason = check_suppression(line_comment(comment_texts, cand_ln), rule.id)
                    if suppression_reason:
                        break
                if not suppression_reason and first_dec >= 2:
                    prev_masked = masked_lines[first_dec - 2] if first_dec - 2 < len(masked_lines) else ""
                    if not prev_masked.strip():
                        suppression_reason = check_suppression(line_comment(comment_texts, first_dec - 1), rule.id)
            else:
                suppression_reason = check_suppression(line_comment(comment_texts, line_num), rule.id)
                if not suppression_reason and line_num >= 2:
                    prev_masked = masked_lines[line_num - 2] if line_num - 2 < len(masked_lines) else ""
                    if not prev_masked.strip():
                        suppression_reason = check_suppression(line_comment(comment_texts, line_num - 1), rule.id)
            snippet_text = custom_snippet or raw_line.strip()

            if suppression_reason:
                ignored.append(
                    IgnoredFinding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        file_path=file_path,
                        line=line_num,
                        snippet=snippet_text,
                        reason=suppression_reason,
                    )
                )
                continue

            before, after = extract_context(lines, line_num)
            findings.append(
                Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line_num,
                    column=col_num,
                    snippet=snippet_text,
                    context_before=before,
                    context_after=after,
                    description=rule.description,
                    recommendation=rule.recommendation,
                    bad_example=rule.bad_example,
                    good_example=rule.good_example,
                    references=list(rule.references),
                    engine="ast",
                    language="python",
                )
            )

    return findings, ignored, errors