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


def _check_exposed_exceptions(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-018: Detecta blocos except que retornam stack trace ou mensagem bruta da exceção na resposta HTTP."""
    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        exc_var = node.name  # ex.: 'e' em 'except Exception as e:'
        for sub in ast.walk(node):
            if isinstance(sub, ast.Return) and sub.value is not None:
                ret_src = _decorator_to_str(sub.value)
                has_traceback = "traceback.format_exc" in ret_src or "format_exception" in ret_src
                has_raw_exc = bool(
                    exc_var
                    and (
                        f"str({exc_var})" in ret_src
                        or f"repr({exc_var})" in ret_src
                        or f"{{{exc_var}}}" in ret_src
                    )
                )
                if has_traceback or has_raw_exc:
                    hits.append((sub.lineno, sub.col_offset + 1, None))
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


def _cookie_kw_value(keywords: list[ast.keyword], name: str) -> Optional[bool]:
    """Retorna True/False se o keyword for um literal booleano, None se nao presente ou nao literal."""
    for kw in keywords:
        if kw.arg == name:
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                return kw.value.value
            return None
    return None


_COOKIE_CONFIG_KEYS = {"SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY"}


def _is_true_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _check_insecure_cookie(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-016: cookie sem httponly/secure (set_cookie e configuração de sessão do Flask; JS usa regex)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "set_cookie":
                http = _cookie_kw_value(node.keywords, "httponly")
                sec = _cookie_kw_value(node.keywords, "secure")
                if http is not True or sec is not True:
                    hits.append((node.lineno, node.col_offset + 1, None))
            elif node.func.attr in ("update", "from_mapping") and _dotted_name(node.func.value).endswith("config"):
                bad = any(kw.arg in _COOKIE_CONFIG_KEYS and not _is_true_constant(kw.value) for kw in node.keywords)
                for arg in node.args:
                    if isinstance(arg, ast.Dict):
                        for key, val in zip(arg.keys, arg.values):
                            if (
                                isinstance(key, ast.Constant)
                                and key.value in _COOKIE_CONFIG_KEYS
                                and not _is_true_constant(val)
                            ):
                                bad = True
                if bad:
                    hits.append((node.lineno, node.col_offset + 1, None))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                name = ""
                if isinstance(target, ast.Name):
                    name = target.id
                elif isinstance(target, ast.Attribute):
                    name = target.attr
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                    name = str(target.slice.value)
                if name in _COOKIE_CONFIG_KEYS and not _is_true_constant(node.value):
                    hits.append((node.lineno, node.col_offset + 1, None))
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


_SENSITIVE_SINGLE = {"password", "passwd", "senha"}
_SENSITIVE_PAIRS = {"apikey", "secretkey", "accesstoken", "authtoken", "jwttoken"}
_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}


def _is_sensitive_identifier(name: str) -> bool:
    """True se o identificador (snake_case/camelCase) designa senha, chave de API ou token."""
    parts = [p for p in re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().split("_") if p]
    if any(p in _SENSITIVE_SINGLE for p in parts):
        return True
    return any(parts[i] + parts[i + 1] in _SENSITIVE_PAIRS for i in range(len(parts) - 1)) or any(
        p in _SENSITIVE_PAIRS for p in parts
    )


def _expr_has_sensitive_identifier(node: ast.AST) -> bool:
    """Procura identificador sensível em nós de código; texto em ast.Constant nunca conta."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and _is_sensitive_identifier(sub.id):
            return True
        if isinstance(sub, ast.Attribute) and _is_sensitive_identifier(sub.attr):
            return True
        if isinstance(sub, ast.Subscript):
            key = sub.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and _is_sensitive_identifier(key.value):
                return True
    return False


def _is_log_call(func: ast.AST) -> bool:
    if isinstance(func, ast.Name):
        return func.id == "print"
    if isinstance(func, ast.Attribute) and func.attr in _LOG_METHODS:
        receiver = _dotted_name(func.value).rpartition(".")[2].lower()
        return "log" in receiver
    return False


def _check_sensitive_log(tree: ast.AST, lines: list[str]) -> list[tuple[int, int, Optional[str]]]:
    """CG-019: print/logger recebendo identificador sensível (e nunca por texto literal)."""
    hits: list[tuple[int, int, Optional[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_log_call(node.func):
            continue
        args: list[ast.AST] = list(node.args) + [kw.value for kw in node.keywords]
        if any(_expr_has_sensitive_identifier(a) for a in args):
            hits.append((node.lineno, node.col_offset + 1, None))
    return hits


AST_CHECK_REGISTRY: dict[str, Callable[[ast.AST, list[str]], list[tuple[int, int, Optional[str]]]]] = {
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