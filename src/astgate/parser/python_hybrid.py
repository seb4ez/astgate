"""Hybrid AST and token parser for Python source modules.

Combines ``ast.parse(..., type_comments=True)`` with ``tokenize.generate_tokens``
so structural symbol metadata, deterministic signature hashes, swallowed
exception handlers, and comment-based type or linter suppressions are captured
in a single pass without external dependencies.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import sys
import tokenize
from typing import Literal

from astgate.analysis.assertions import (
    FunctionLike,
    analyze_test_function,
    build_helper_index,
)
from astgate.parser.ir import AssertionMetric, SymbolNode

_SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("type: ignore", re.compile(r"#\s*type:\s*ignore\b", re.IGNORECASE)),
    ("noqa", re.compile(r"#\s*noqa\b", re.IGNORECASE)),
    ("pyright: ignore", re.compile(r"#\s*pyright:\s*ignore\b", re.IGNORECASE)),
    (
        "mypy: disable-error-code",
        re.compile(r"#\s*mypy:\s*disable-error-code\b", re.IGNORECASE),
    ),
)


@dataclass(frozen=True)
class ParsedModule:
    """Immutable parse result for a single Python source file."""

    file_path: str
    is_test_file: bool
    symbols: dict[str, SymbolNode]
    all_exports: tuple[str, ...] | None
    module_suppressions: tuple[str, ...]
    syntax_error: SyntaxError | None = None
    symbol_guards: dict[str, int] = field(default_factory=dict)
    symbol_dead_code: dict[str, int] = field(default_factory=dict)
    symbol_mock_targets: dict[str, tuple[str, ...]] = field(default_factory=dict)
    external_imports: tuple[str, ...] = ()
    dynamic_dep_signals: tuple[str, ...] = ()


_SAFE_EXTERNAL_MOCK_PREFIXES: tuple[str, ...] = (
    "builtins.",
    "time.",
    "datetime.",
    "os.",
    "sys.",
    "pathlib.",
    "subprocess.",
    "requests.",
    "urllib.",
    "httpx.",
    "aiohttp.",
    "smtplib.",
    "sqlite3.",
    "boto3.",
    "botocore.",
    "redis.",
    "psycopg",
    "pymysql",
    "logging.",
    "random.",
    "uuid.",
    "shutil.",
    "tempfile.",
    "socket.",
    "importlib.metadata.",
    "importlib.resources.",
)
_SAFE_EXTERNAL_MOCK_ROOTS = frozenset(
    {
        "open",
        "sleep",
        "print",
        "input",
        "getenv",
        "environ",
        "run",
        "Popen",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "request",
        "urlopen",
    }
)
_MOCK_FACTORY_NAMES = frozenset({"Mock", "MagicMock", "AsyncMock", "NonCallableMock"})


def _is_safe_boundary_mock(target: str) -> bool:
    """Return True if ``target`` mocks an external I/O or OS boundary rather than SUT."""
    cleaned = target.strip()
    if not cleaned:
        return True
    if any(cleaned.startswith(prefix) for prefix in _SAFE_EXTERNAL_MOCK_PREFIXES):
        return True
    leaf = cleaned.rsplit(".", 1)[-1]
    if "." not in cleaned and leaf in _SAFE_EXTERNAL_MOCK_ROOTS:
        return True
    return False


def _collect_imported_names(tree: ast.Module) -> set[str]:
    """Collect local symbol names bound by top-level imports."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                names.add(bound)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name)
    return names


def _extract_patch_call_target(call: ast.Call) -> str | None:
    """Extract target string from ``patch(...)``, ``patch.object(...)``, or ``monkeypatch.setattr(...)``."""
    func = call.func
    tail = (
        func.attr
        if isinstance(func, ast.Attribute)
        else func.id
        if isinstance(func, ast.Name)
        else ""
    )
    if tail == "patch":
        target_expr: ast.expr | None = call.args[0] if call.args else None
        if target_expr is None:
            for kw in call.keywords:
                if kw.arg == "target":
                    target_expr = kw.value
                    break
        if isinstance(target_expr, ast.Constant) and isinstance(target_expr.value, str):
            return target_expr.value
    if tail == "object" and isinstance(func, ast.Attribute):
        is_patch_obj = (
            isinstance(func.value, ast.Name)
            and func.value.id == "patch"
            or isinstance(func.value, ast.Attribute)
            and func.value.attr == "patch"
        )
        if is_patch_obj:
            obj_expr: ast.expr | None = call.args[0] if len(call.args) >= 1 else None
            attr_expr: ast.expr | None = call.args[1] if len(call.args) >= 2 else None
            for kw in call.keywords:
                if kw.arg == "target" and obj_expr is None:
                    obj_expr = kw.value
                elif kw.arg == "attribute" and attr_expr is None:
                    attr_expr = kw.value
            if (
                obj_expr is not None
                and isinstance(attr_expr, ast.Constant)
                and isinstance(attr_expr.value, str)
            ):
                obj_name = ast.unparse(obj_expr) if hasattr(ast, "unparse") else "obj"
                return f"{obj_name}.{attr_expr.value}"
    if (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "monkeypatch"
        and tail == "setattr"
    ):
        if len(call.args) >= 2:
            arg0, arg1 = call.args[0], call.args[1]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                return arg0.value
            if isinstance(arg1, ast.Constant) and isinstance(arg1.value, str):
                obj_name = ast.unparse(arg0) if hasattr(ast, "unparse") else "obj"
                return f"{obj_name}.{arg1.value}"
    return None


def _extract_sut_mock_targets(
    func_node: FunctionLike,
    *,
    enclosing_class: ast.ClassDef | None,
    imported_names: set[str],
) -> tuple[str, ...]:
    """Extract non-boundary mock/patch targets inside a test function or its decorators."""
    targets: set[str] = set()
    decorators = list(func_node.decorator_list)
    if enclosing_class is not None:
        decorators.extend(enclosing_class.decorator_list)

    for dec in decorators:
        if isinstance(dec, ast.Call):
            target = _extract_patch_call_target(dec)
            if target and not _is_safe_boundary_mock(target):
                targets.add(target)

    stack: list[ast.AST] = list(func_node.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Call):
            target = _extract_patch_call_target(node)
            if target and not _is_safe_boundary_mock(target):
                targets.add(target)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call_func = node.value.func
            factory = (
                call_func.attr
                if isinstance(call_func, ast.Attribute)
                else call_func.id
                if isinstance(call_func, ast.Name)
                else ""
            )
            if factory in _MOCK_FACTORY_NAMES:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id in imported_names:
                        if not _is_safe_boundary_mock(tgt.id):
                            targets.add(tgt.id)
                    elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
                        qual = f"{tgt.value.id}.{tgt.attr}"
                        if tgt.value.id in imported_names and not _is_safe_boundary_mock(qual):
                            targets.add(qual)
        for child in ast.iter_child_nodes(node):
            stack.append(child)

    return tuple(sorted(targets))


def _is_guard_if(stmt: ast.If) -> bool:
    """Return True for defensive guard clauses such as ``if not x: raise ...``."""
    if stmt.orelse or not stmt.body:
        return False
    tail = stmt.body[-1]
    if isinstance(tail, ast.Raise):
        return True
    if len(stmt.body) == 1 and isinstance(tail, ast.Return):
        if tail.value is None:
            return True
        if isinstance(tail.value, ast.Constant) and tail.value.value in (None, False):
            return True
    return False


def _count_direct_guards(stmts: list[ast.stmt]) -> int:
    """Count defensive guard clauses and runtime ``assert`` statements in a symbol."""
    count = 0
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Assert):
            count += 1
        elif isinstance(node, ast.If) and _is_guard_if(node):
            count += 1
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return count


_GUARD_DECORATOR_NAMES = frozenset(
    {
        "login_required",
        "permission_required",
        "permissions_required",
        "require_auth",
        "requires_auth",
        "auth_required",
        "authenticated",
        "admin_required",
        "roles_required",
        "role_required",
        "ratelimit",
        "rate_limit",
        "csrf_protect",
        "require_http_methods",
        "require_safe",
        "require_get",
        "require_post",
        "user_passes_test",
        "staff_member_required",
        "superuser_required",
        "jwt_required",
        "token_required",
    }
)


def _decorator_tail_lower(expr: ast.expr) -> str:
    """Return the lowercased final identifier of a decorator expression."""
    target = expr.func if isinstance(expr, ast.Call) else expr
    if isinstance(target, ast.Attribute):
        return target.attr.lower()
    if isinstance(target, ast.Name):
        return target.id.lower()
    return ""


def _count_guard_decorators(decorators: list[ast.expr] | None) -> int:
    """Count security and access-control decorators attached to a symbol."""
    if not decorators:
        return 0
    count = 0
    for dec in decorators:
        tail = _decorator_tail_lower(dec)
        if tail in _GUARD_DECORATOR_NAMES:
            count += 1
        elif tail == "method_decorator" and isinstance(dec, ast.Call) and dec.args:
            wrapped = dec.args[0]
            if isinstance(wrapped, (ast.List, ast.Tuple)):
                for elt in wrapped.elts:
                    if _decorator_tail_lower(elt) in _GUARD_DECORATOR_NAMES:
                        count += 1
            elif _decorator_tail_lower(wrapped) in _GUARD_DECORATOR_NAMES:
                count += 1
    return count


def _count_symbol_guards(
    stmts: list[ast.stmt],
    *,
    module_helpers: dict[str, FunctionLike],
    class_helpers: dict[str, FunctionLike] | None = None,
    decorators: list[ast.expr] | None = None,
) -> int:
    """Count direct guards, guard decorators, and 1-hop private helper guards."""
    total = _count_direct_guards(stmts) + _count_guard_decorators(decorators)
    resolved_class = class_helpers or {}
    seen_helpers: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Call):
            helper: FunctionLike | None = None
            key: str | None = None
            if isinstance(node.func, ast.Name) and node.func.id.startswith("_"):
                key = node.func.id
                helper = module_helpers.get(key)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
                and node.func.attr.startswith("_")
            ):
                key = f"self.{node.func.attr}"
                helper = resolved_class.get(node.func.attr)
            if helper is not None and key is not None and key not in seen_helpers:
                seen_helpers.add(key)
                total += _count_direct_guards(helper.body)
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return total


def _is_constant_false(expr: ast.expr) -> bool:
    """Return True for literal falsy branch tests such as ``False`` or ``0``."""
    return isinstance(expr, ast.Constant) and expr.value in (False, 0, None)


def _count_dead_code_in_block(stmts: list[ast.stmt]) -> int:
    """Count unreachable statements after terminators and dead constant-false branches."""
    dead = 0
    terminated = False
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if terminated:
                dead += 1
            continue
        if terminated:
            dead += 1
            continue
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True
            continue
        if isinstance(stmt, ast.If):
            if _is_constant_false(stmt.test):
                dead += len(stmt.body)
            else:
                dead += _count_dead_code_in_block(stmt.body)
            dead += _count_dead_code_in_block(stmt.orelse)
        elif isinstance(stmt, ast.While):
            if _is_constant_false(stmt.test):
                dead += len(stmt.body)
            else:
                dead += _count_dead_code_in_block(stmt.body)
            dead += _count_dead_code_in_block(stmt.orelse)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            dead += _count_dead_code_in_block(stmt.body)
            dead += _count_dead_code_in_block(stmt.orelse)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            dead += _count_dead_code_in_block(stmt.body)
        elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            dead += _count_dead_code_in_block(stmt.body)
            for handler in stmt.handlers:
                dead += _count_dead_code_in_block(handler.body)
            dead += _count_dead_code_in_block(stmt.orelse)
            dead += _count_dead_code_in_block(stmt.finalbody)
        elif isinstance(stmt, ast.Match):
            for case in stmt.cases:
                dead += _count_dead_code_in_block(case.body)
    return dead


def _extract_imports_and_dep_signals(
    tree: ast.Module,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extract non-stdlib root imports and dynamic install/sys.path signals."""
    stdlib = sys.stdlib_module_names
    external: set[str] = set()
    signals: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root and root not in stdlib:
                    external.add(root)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root and root not in stdlib:
                    external.add(root)
        elif isinstance(node, ast.Call):
            if hasattr(ast, "unparse"):
                try:
                    call_text = ast.unparse(node)
                except Exception:
                    call_text = ""
                lowered = call_text.lower()
                if "pip" in lowered and "install" in lowered:
                    signals.add("runtime pip install")
                if "sys.path.insert(" in lowered or "sys.path.append(" in lowered:
                    signals.add("sys.path mutation")
                if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                    signals.add("dynamic __import__")
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "import_module"
                ):
                    signals.add("dynamic importlib.import_module")

    return tuple(sorted(external)), tuple(sorted(signals))


def is_test_file(file_path: str) -> bool:
    """Return True if ``file_path`` matches standard Python test file conventions."""
    norm = file_path.replace("\\", "/").lstrip("./")
    posix = PurePosixPath(norm)
    name = posix.name
    if not name.endswith(".py"):
        return False
    if name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py"):
        return True
    return "tests" in posix.parts[:-1]


def _is_pytest_fixture(node: FunctionLike) -> bool:
    """Return True when ``node`` carries a ``fixture`` decorator."""
    return any(_decorator_tail_lower(dec) == "fixture" for dec in node.decorator_list)


def _annotation_is_any(annotation: ast.expr | None) -> bool:
    """Return True when a type annotation directly references ``Any``."""
    if annotation is None:
        return False
    if isinstance(annotation, ast.Name) and annotation.id == "Any":
        return True
    if isinstance(annotation, ast.Attribute) and annotation.attr == "Any":
        return True
    return False


def _extract_any_suppressions(node: FunctionLike) -> list[str]:
    """Return synthetic suppression labels for ``Any`` annotations on a function."""
    suppressions: list[str] = []
    if _annotation_is_any(node.returns):
        suppressions.append("Any in return")

    args = node.args
    all_params: list[ast.arg] = [
        *args.posonlyargs,
        *args.args,
        *args.kwonlyargs,
    ]
    if args.vararg is not None:
        all_params.append(args.vararg)
    if args.kwarg is not None:
        all_params.append(args.kwarg)

    for param in all_params:
        if _annotation_is_any(param.annotation):
            suppressions.append(f"Any in param:{param.arg}")
    return suppressions


def _compute_function_signature_hash(node: FunctionLike) -> str:
    """Hash the normalized parameter list, defaults, and return annotation."""
    parts = [
        ast.dump(node.args, include_attributes=False),
        ast.dump(node.returns, include_attributes=False)
        if node.returns is not None
        else "None",
    ]
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    """Return True when ``stmt`` is a standalone string-literal expression."""
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _dump_normalized_ast(value: object) -> str:
    """Serialize an AST node without positional attributes, docstrings, or type comments.

    Avoids ``copy.deepcopy`` on every parsed function node (which added ~95%
    audit latency overhead across real-world repositories) while producing a
    canonical, attribute-free structural representation.
    """
    if isinstance(value, ast.AST):
        is_def = isinstance(value, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        parts: list[str] = []
        for field_name in value._fields:
            if field_name == "type_comment":
                continue
            field_val = getattr(value, field_name)
            if (
                is_def
                and field_name == "body"
                and isinstance(field_val, list)
                and field_val
                and _is_docstring_stmt(field_val[0])
            ):
                field_val = field_val[1:]
            parts.append(f"{field_name}={_dump_normalized_ast(field_val)}")
        return f"{type(value).__name__}({', '.join(parts)})"
    if isinstance(value, list):
        return "[" + ", ".join(_dump_normalized_ast(item) for item in value) + "]"
    return repr(value)


def compute_normalized_body_hash(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> str:
    """Return a SHA-256 digest of a normalized function or method AST.

    Walks ``node`` without mutating or deep-copying it, omitting leading
    docstrings on outer and nested definitions, ``type_comment`` fields, and
    line/column attributes. Comments, whitespace, blank lines, docstrings, and
    positions do not affect the hash, while logic, operators, literals, control
    flow, arguments/defaults, and decorators do.
    """
    payload = _dump_normalized_ast(node).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _compute_class_signature_hash(node: ast.ClassDef) -> str:
    """Hash a class definition's base classes and metaclass keywords."""
    bases = [ast.dump(base, include_attributes=False) for base in node.bases]
    keywords = [ast.dump(kw, include_attributes=False) for kw in node.keywords]
    payload = f"bases={bases}|keywords={keywords}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _is_silent_handler_stmt(stmt: ast.stmt) -> bool:
    """Return True when a statement inside an except handler silently discards errors."""
    if isinstance(stmt, (ast.Pass, ast.Continue)):
        return True
    if isinstance(stmt, ast.Expr):
        value = stmt.value
        if isinstance(value, ast.Constant) and value.value is Ellipsis:
            return True
        if isinstance(value, ast.Call):
            func = value.func
            if isinstance(func, ast.Name) and func.id == "print":
                return True
            if isinstance(func, ast.Attribute) and func.attr in {"debug", "info"}:
                return True
    if isinstance(stmt, ast.Return):
        if stmt.value is None:
            return True
        if isinstance(stmt.value, ast.Constant) and stmt.value.value is None:
            return True
    return False


def _is_swallowed_handler(handler: ast.ExceptHandler) -> bool:
    """Return True if an except handler body performs only silent-discard actions."""
    if not handler.body:
        return True
    return all(_is_silent_handler_stmt(stmt) for stmt in handler.body)


_BROAD_SUPPRESS_EXCEPTIONS = frozenset({"Exception", "BaseException"})


def _is_broad_suppress_call(expr: ast.expr) -> bool:
    """Return True for ``suppress()``, ``suppress(Exception)``, or ``suppress(BaseException)``."""
    if not isinstance(expr, ast.Call):
        return False
    func = expr.func
    is_suppress = (
        isinstance(func, ast.Name) and func.id == "suppress"
    ) or (
        isinstance(func, ast.Attribute) and func.attr == "suppress"
    )
    if not is_suppress:
        return False
    if not expr.args:
        return True
    for arg in expr.args:
        arg_name = (
            arg.id
            if isinstance(arg, ast.Name)
            else arg.attr
            if isinstance(arg, ast.Attribute)
            else ""
        )
        if arg_name in _BROAD_SUPPRESS_EXCEPTIONS:
            return True
    return False


def _count_swallowed_handlers(stmts: list[ast.stmt]) -> int:
    """Count swallowed ``except`` handlers and broad ``contextlib.suppress`` blocks.

    Does not descend into nested function or class definitions because nested
    symbols track their own handlers independently. ``try / except / else``
    blocks with a non-empty ``else`` branch use the ``else`` clause for control
    flow (validation probes) and are not treated as swallowed exceptions.
    """
    count = 0
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if _is_broad_suppress_call(item.context_expr):
                    count += 1
        if isinstance(node, ast.Try) or (
            hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)
        ):
            has_else = bool(node.orelse)
            for handler in node.handlers:
                if not has_else and _is_swallowed_handler(handler):
                    count += 1
                stack.extend(handler.body)
            stack.extend(node.body)
            stack.extend(node.orelse)
            stack.extend(node.finalbody)
            continue
        if isinstance(node, ast.ExceptHandler):
            if _is_swallowed_handler(node):
                count += 1
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return count


def _extract_comment_suppressions(
    source: str,
    tree: ast.Module,
) -> list[tuple[int, str]]:
    """Extract deduplicated ``(lineno, kind)`` suppression comments from source."""
    found: set[tuple[int, str]] = set()

    for type_ignore in getattr(tree, "type_ignores", ()):
        lineno = getattr(type_ignore, "lineno", None)
        if isinstance(lineno, int):
            found.add((lineno, "type: ignore"))

    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type != tokenize.COMMENT:
                continue
            lineno = tok.start[0]
            comment_text = tok.string
            for kind, pattern in _SUPPRESSION_PATTERNS:
                if pattern.search(comment_text):
                    found.add((lineno, kind))
    except tokenize.TokenError:
        pass

    return sorted(found)


def _extract_str_sequence(
    expr: ast.expr,
    current_all: list[str] | None = None,
) -> list[str] | None:
    """Extract literal string names from a list/tuple/set or additive expression."""
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        items: list[str] = []
        for elt in expr.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return None
            items.append(elt.value)
        return items
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _extract_str_sequence(expr.left, current_all)
        right = _extract_str_sequence(expr.right, current_all)
        if left is not None and right is not None:
            return [*left, *right]
        return None
    if isinstance(expr, ast.Name) and expr.id == "__all__" and current_all is not None:
        return list(current_all)
    return None


def _extract_dunder_all(tree: ast.Module) -> tuple[str, ...] | None:
    """Extract literal string names from top-level ``__all__`` definitions and updates.

    Supports direct assignment (``__all__ = [...]``), annotated assignment,
    augmented addition (``__all__ += [...]``), ``__all__.extend([...])``, and
    ``__all__.append("...")``.
    """
    exports: list[str] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == "__all__"
                for target in node.targets
            ):
                extracted = _extract_str_sequence(node.value, exports)
                if extracted is not None:
                    exports = extracted
        elif isinstance(node, ast.AnnAssign):
            if (
                isinstance(node.target, ast.Name)
                and node.target.id == "__all__"
                and node.value is not None
            ):
                extracted = _extract_str_sequence(node.value, exports)
                if extracted is not None:
                    exports = extracted
        elif isinstance(node, ast.AugAssign):
            if (
                isinstance(node.target, ast.Name)
                and node.target.id == "__all__"
                and isinstance(node.op, ast.Add)
            ):
                extracted = _extract_str_sequence(node.value, exports)
                if extracted is not None:
                    if exports is None:
                        exports = []
                    exports.extend(extracted)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            func = call.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "__all__"
                and len(call.args) == 1
                and not call.keywords
            ):
                if func.attr == "extend":
                    extracted = _extract_str_sequence(call.args[0], exports)
                    if extracted is not None:
                        if exports is None:
                            exports = []
                        exports.extend(extracted)
                elif func.attr == "append":
                    arg = call.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if exports is None:
                            exports = []
                        exports.append(arg.value)
    return tuple(exports) if exports is not None else None


def _symbol_start_lineno(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> int:
    """Return the first source line of a symbol, including any stacked decorators."""
    if node.decorator_list:
        return min(node.lineno, *(dec.lineno for dec in node.decorator_list))
    return node.lineno


@dataclass
class _DraftSymbol:
    """Internal mutable builder used while assigning comment suppressions."""

    qualified_name: str
    name: str
    kind: Literal["function", "async_function", "method", "class"]
    lineno: int
    end_lineno: int
    coverage_start_lineno: int
    is_public: bool
    is_test: bool
    signature_hash: str
    assertions: AssertionMetric | None
    swallowed_handlers: int
    suppressions: list[str]
    body_hash: str = ""


def _is_public_method(class_is_public: bool, method_name: str) -> bool:
    """Return True when a class method is part of the public interface."""
    if not class_is_public:
        return False
    if method_name.startswith("__") and method_name.endswith("__"):
        return True
    return not method_name.startswith("_")


def parse_python_module(
    source: str,
    file_path: str,
    repo_root: Path | None = None,
    diff_sources: dict[str, str] | None = None,
) -> ParsedModule:
    """Parse a Python source string into a structured ``ParsedModule``.

    Returns cleanly with ``syntax_error`` populated when ``source`` fails to
    parse so callers can emit ``SYNTAX_INCOMPLETE`` instead of crashing.
    """
    norm_path = file_path.replace("\\", "/").lstrip("./")
    test_file = is_test_file(norm_path)

    try:
        tree = ast.parse(source, filename=norm_path, type_comments=True)
    except SyntaxError as exc:
        return ParsedModule(
            file_path=norm_path,
            is_test_file=test_file,
            symbols={},
            all_exports=None,
            module_suppressions=(),
            syntax_error=exc,
        )

    module_helpers, imported_helpers = (
        build_helper_index(
            tree,
            file_path=norm_path,
            repo_root=repo_root,
            diff_sources=diff_sources,
        )
        if test_file
        else (
            {
                node.name: node
                for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not node.name.startswith("test_")
            },
            {},
        )
    )
    imported_names = _collect_imported_names(tree)
    external_imports, dynamic_dep_signals = _extract_imports_and_dep_signals(tree)

    drafts: list[_DraftSymbol] = []
    symbol_guards: dict[str, int] = {}
    symbol_dead_code: dict[str, int] = {
        "<module>": _count_dead_code_in_block(tree.body)
    }
    symbol_mock_targets: dict[str, tuple[str, ...]] = {}

    def _collect_class(
        cls_node: ast.ClassDef,
        prefix: str,
        parent_public: bool,
    ) -> None:
        cls_rel = f"{prefix}.{cls_node.name}" if prefix else cls_node.name
        cls_public = parent_public and not cls_node.name.startswith("_")
        cls_end = cls_node.end_lineno or cls_node.lineno
        symbol_dead_code[cls_rel] = _count_dead_code_in_block(cls_node.body)

        drafts.append(
            _DraftSymbol(
                qualified_name=f"{norm_path}::{cls_rel}",
                name=cls_node.name,
                kind="class",
                lineno=cls_node.lineno,
                end_lineno=cls_end,
                coverage_start_lineno=_symbol_start_lineno(cls_node),
                is_public=cls_public,
                is_test=False,
                signature_hash=_compute_class_signature_hash(cls_node),
                assertions=None,
                swallowed_handlers=_count_swallowed_handlers(cls_node.body),
                suppressions=[],
            )
        )

        class_helpers: dict[str, FunctionLike] = {
            item.name: item
            for item in cls_node.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and not item.name.startswith("test_")
        }

        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                method_rel = f"{cls_rel}.{item.name}"
                method_is_test = test_file and item.name.startswith("test_")
                symbol_dead_code[method_rel] = _count_dead_code_in_block(item.body)
                if not test_file:
                    symbol_guards[method_rel] = _count_symbol_guards(
                        item.body,
                        module_helpers=module_helpers,
                        class_helpers=class_helpers,
                        decorators=item.decorator_list,
                    )
                if method_is_test or (test_file and _is_pytest_fixture(item)):
                    symbol_mock_targets[method_rel] = _extract_sut_mock_targets(
                        item,
                        enclosing_class=cls_node,
                        imported_names=imported_names,
                    )
                metrics = (
                    analyze_test_function(
                        item,
                        enclosing_class=cls_node,
                        module_helpers=module_helpers,
                        class_helpers=class_helpers,
                        imported_helpers=imported_helpers,
                    )
                    if method_is_test
                    else None
                )
                drafts.append(
                    _DraftSymbol(
                        qualified_name=f"{norm_path}::{method_rel}",
                        name=item.name,
                        kind="method",
                        lineno=item.lineno,
                        end_lineno=item.end_lineno or item.lineno,
                        coverage_start_lineno=_symbol_start_lineno(item),
                        is_public=_is_public_method(cls_public, item.name),
                        is_test=method_is_test,
                        signature_hash=_compute_function_signature_hash(item),
                        assertions=metrics,
                        swallowed_handlers=_count_swallowed_handlers(item.body),
                        suppressions=_extract_any_suppressions(item),
                        body_hash=compute_normalized_body_hash(item),
                    )
                )
            elif isinstance(item, ast.ClassDef):
                _collect_class(item, cls_rel, cls_public)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_is_test = test_file and node.name.startswith("test_")
            symbol_dead_code[node.name] = _count_dead_code_in_block(node.body)
            if not test_file:
                symbol_guards[node.name] = _count_symbol_guards(
                    node.body,
                    module_helpers=module_helpers,
                    decorators=node.decorator_list,
                )
            if func_is_test or (test_file and _is_pytest_fixture(node)):
                symbol_mock_targets[node.name] = _extract_sut_mock_targets(
                    node,
                    enclosing_class=None,
                    imported_names=imported_names,
                )
            kind: Literal["function", "async_function"] = (
                "async_function"
                if isinstance(node, ast.AsyncFunctionDef)
                else "function"
            )
            metrics = (
                analyze_test_function(
                    node,
                    module_helpers=module_helpers,
                    imported_helpers=imported_helpers,
                )
                if func_is_test
                else None
            )
            drafts.append(
                _DraftSymbol(
                    qualified_name=f"{norm_path}::{node.name}",
                    name=node.name,
                    kind=kind,
                    lineno=node.lineno,
                    end_lineno=node.end_lineno or node.lineno,
                    coverage_start_lineno=_symbol_start_lineno(node),
                    is_public=not node.name.startswith("_"),
                    is_test=func_is_test,
                    signature_hash=_compute_function_signature_hash(node),
                    assertions=metrics,
                    swallowed_handlers=_count_swallowed_handlers(node.body),
                    suppressions=_extract_any_suppressions(node),
                    body_hash=compute_normalized_body_hash(node),
                )
            )
        elif isinstance(node, ast.ClassDef):
            _collect_class(node, "", True)

    module_suppressions: list[str] = []
    for lineno, sup_kind in _extract_comment_suppressions(source, tree):
        covering = [
            draft
            for draft in drafts
            if draft.coverage_start_lineno <= lineno <= draft.end_lineno
        ]
        if covering:
            innermost = min(
                covering,
                key=lambda d: (
                    d.end_lineno - d.coverage_start_lineno,
                    -d.coverage_start_lineno,
                ),
            )
            innermost.suppressions.append(sup_kind)
        else:
            module_suppressions.append(sup_kind)

    symbols: dict[str, SymbolNode] = {}
    for draft in drafts:
        symbols[draft.qualified_name] = SymbolNode(
            qualified_name=draft.qualified_name,
            name=draft.name,
            kind=draft.kind,
            lineno=draft.lineno,
            end_lineno=draft.end_lineno,
            is_public=draft.is_public,
            is_test=draft.is_test,
            signature_hash=draft.signature_hash,
            assertions=draft.assertions,
            swallowed_handlers=draft.swallowed_handlers,
            type_suppressions=tuple(sorted(draft.suppressions)),
            body_hash=draft.body_hash,
        )

    return ParsedModule(
        file_path=norm_path,
        is_test_file=test_file,
        symbols=symbols,
        all_exports=_extract_dunder_all(tree),
        module_suppressions=tuple(sorted(module_suppressions)),
        syntax_error=None,
        symbol_guards=symbol_guards,
        symbol_dead_code=symbol_dead_code,
        symbol_mock_targets=symbol_mock_targets,
        external_imports=external_imports,
        dynamic_dep_signals=dynamic_dep_signals,
    )
