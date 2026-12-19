"""Assertion specificity scoring, conditional depth tracking, and test matching.

Classifies Python test assertions on a 0-3 specificity scale, tracks conditional
nesting around assertions, resolves single-hop assertion helpers, and matches
renamed test functions across diffs using signature hashes and SUT call overlap.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path, PurePosixPath

from astgate.parser.ir import AssertionMetric, SymbolNode

FunctionLike = ast.FunctionDef | ast.AsyncFunctionDef

_UNITTEST_LEVEL_1 = frozenset(
    {
        "assertTrue",
        "assertFalse",
        "assertIsNotNone",
        "assertIsNone",
        "assertIsInstance",
        "assertNotIsInstance",
    }
)

_UNITTEST_LEVEL_2 = frozenset(
    {
        "assertIn",
        "assertNotIn",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
        "assertRegex",
        "assertNotRegex",
        "assertRegexpMatches",
        "assertNotRegexpMatches",
    }
)

_UNITTEST_LEVEL_3 = frozenset(
    {
        "assertEqual",
        "assertNotEqual",
        "assertAlmostEqual",
        "assertNotAlmostEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertSetEqual",
        "assertTupleEqual",
        "assertSequenceEqual",
        "assertMultiLineEqual",
        "assertCountEqual",
        "assertIs",
        "assertIsNot",
        "assertRaises",
        "assertRaisesRegex",
        "assertWarns",
        "assertWarnsRegex",
    }
)

_MOCK_ASSERTION_METHODS = frozenset(
    {
        "assert_called_once_with",
        "assert_called_with",
        "assert_called_once",
        "assert_called",
        "assert_not_called",
        "assert_any_call",
        "assert_has_calls",
        "assert_awaited",
        "assert_awaited_once",
        "assert_awaited_with",
        "assert_awaited_once_with",
        "assert_not_awaited",
    }
)

_SKIP_DECORATOR_NAMES = frozenset({"skip", "skipif", "xfail", "skipIf", "skipUnless"})

_IGNORED_SUT_CALLS = frozenset(
    {
        "len",
        "str",
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "set",
        "tuple",
        "frozenset",
        "range",
        "enumerate",
        "zip",
        "sorted",
        "reversed",
        "min",
        "max",
        "sum",
        "any",
        "all",
        "isinstance",
        "issubclass",
        "hasattr",
        "getattr",
        "setattr",
        "type",
        "repr",
        "print",
        "super",
        "raises",
        "skip",
        "xfail",
        "skipTest",
        "subTest",
        "parametrize",
        "MagicMock",
        "Mock",
        "AsyncMock",
        "patch",
    }
)


def _ast_equal(left: ast.AST, right: ast.AST) -> bool:
    """Compare two AST subtrees structurally without source locations."""
    return ast.dump(left, include_attributes=False) == ast.dump(
        right, include_attributes=False
    )


def _fingerprint_assertion_node(node: ast.AST) -> str:
    """Return a deterministic SHA-256 fingerprint for an assertion AST node.

    Drops positional attributes (line and column offsets) while preserving the
    exact operators, operands, literals, and call arguments so comments or
    formatting changes do not alter the fingerprint.
    """
    payload = ast.dump(node, include_attributes=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _is_none_constant(node: ast.AST) -> bool:
    """Return True when ``node`` is the literal ``None``."""
    return isinstance(node, ast.Constant) and node.value is None


def _is_truthy_constant(node: ast.AST) -> bool:
    """Return True when ``node`` is a constant literal with a truthy value."""
    return isinstance(node, ast.Constant) and bool(node.value)


def _is_tautological_compare(node: ast.Compare) -> bool:
    """Return True for trivially true comparisons such as ``1 == 1`` or ``x is x``."""
    if len(node.ops) != 1 or len(node.comparators) != 1:
        return False
    op = node.ops[0]
    right = node.comparators[0]
    if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)) and _ast_equal(
        node.left, right
    ):
        return True
    if isinstance(node.left, ast.Constant) and isinstance(right, ast.Constant):
        try:
            lv, rv = node.left.value, right.value
            if isinstance(op, ast.Eq):
                return bool(lv == rv)
            if isinstance(op, ast.NotEq):
                return bool(lv != rv)
            if isinstance(op, ast.Is):
                return lv is rv
            if isinstance(op, ast.IsNot):
                return lv is not rv
            if isinstance(op, ast.Lt):
                return bool(lv < rv)
            if isinstance(op, ast.LtE):
                return bool(lv <= rv)
            if isinstance(op, ast.Gt):
                return bool(lv > rv)
            if isinstance(op, ast.GtE):
                return bool(lv >= rv)
        except TypeError:
            return False
    return False


def classify_assert_stmt(node: ast.Assert) -> int:
    """Classify a Python ``assert`` statement on the 0-3 specificity scale.

    Returns:
        0 for tautologies (not counted), 1 for existence/truthiness checks,
        2 for containment/range/prefix checks, or 3 for exact equality or
        contract comparisons.
    """
    test = node.test

    if _is_truthy_constant(test):
        return 0

    if isinstance(test, ast.Compare):
        if _is_tautological_compare(test):
            return 0
        if len(test.ops) == 1 and len(test.comparators) == 1:
            op = test.ops[0]
            comp = test.comparators[0]
            if isinstance(op, (ast.Is, ast.IsNot)):
                if _is_none_constant(comp) or _is_none_constant(test.left):
                    return 1
                return 3
            if isinstance(op, (ast.Eq, ast.NotEq)):
                return 3
            if isinstance(
                op, (ast.In, ast.NotIn, ast.Gt, ast.GtE, ast.Lt, ast.LtE)
            ):
                return 2
        # Chained comparisons (e.g. 0 < x < 10) express range constraints.
        if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in test.ops):
            return 3
        return 2

    if isinstance(test, ast.Call):
        func = test.func
        if isinstance(func, ast.Name) and func.id in {
            "isinstance",
            "issubclass",
            "hasattr",
            "callable",
        }:
            return 1
        if isinstance(func, ast.Attribute) and func.attr in {
            "startswith",
            "endswith",
        }:
            return 2

    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = test.operand
        if isinstance(inner, ast.Constant) and not bool(inner.value):
            return 0
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
            if inner.func.attr in {"startswith", "endswith"}:
                return 2
        return 1

    if isinstance(test, ast.BoolOp):
        levels = [classify_assert_stmt(ast.Assert(test=val)) for val in test.values]
        return max(levels, default=1)

    return 1


def classify_assertion_call(call: ast.Call) -> int | None:
    """Classify a unittest, pytest.raises, or mock assertion call on the 0-3 scale.

    Returns None when ``call`` is not a recognized assertion call.
    """
    func = call.func
    if not isinstance(func, ast.Attribute):
        return None

    attr = func.attr
    value = func.value

    # pytest.raises(...)
    if attr == "raises" and isinstance(value, ast.Name) and value.id == "pytest":
        return 3

    # mock.assert_called*
    if attr in _MOCK_ASSERTION_METHODS:
        return 3

    # unittest self.assert*
    if isinstance(value, ast.Name) and value.id == "self":
        if attr in _UNITTEST_LEVEL_1:
            if attr == "assertTrue" and call.args and _is_truthy_constant(call.args[0]):
                return 0
            if (
                attr == "assertFalse"
                and call.args
                and isinstance(call.args[0], ast.Constant)
                and not bool(call.args[0].value)
            ):
                return 0
            return 1
        if attr in _UNITTEST_LEVEL_2:
            return 2
        if attr in _UNITTEST_LEVEL_3:
            if attr in {"assertEqual", "assertIs"} and len(call.args) >= 2:
                if _ast_equal(call.args[0], call.args[1]):
                    return 0
            if attr in {"assertIs", "assertIsNot"} and len(call.args) >= 2:
                if _is_none_constant(call.args[0]) or _is_none_constant(call.args[1]):
                    return 1
            return 3

    return None


def _decorator_tail_name(decorator: ast.expr) -> tuple[str | None, ast.Call | None]:
    """Return the final attribute/name of a decorator and its Call node if called."""
    call_node: ast.Call | None = None
    target = decorator
    if isinstance(decorator, ast.Call):
        call_node = decorator
        target = decorator.func

    if isinstance(target, ast.Attribute):
        return target.attr, call_node
    if isinstance(target, ast.Name):
        return target.id, call_node
    return None, call_node


def _has_skip_decorator(decorators: list[ast.expr]) -> bool:
    """Return True if any decorator marks a test as skipped or xfailed."""
    for dec in decorators:
        tail, _ = _decorator_tail_name(dec)
        if tail in _SKIP_DECORATOR_NAMES:
            return True
    return False


def _has_valid_parametrize_decorator(decorators: list[ast.expr]) -> bool:
    """Return True when a ``parametrize`` decorator supplies at least 2 cases.

    Requiring ``>= 2`` literal items prevents single-item parametrize abuse
    where multiple distinct assertions are collapsed into a single-case
    parametrized test to reduce effective coverage. Non-literal iterables (such
    as module-level tables or helper calls) are treated as valid.
    """
    for dec in decorators:
        tail, call_node = _decorator_tail_name(dec)
        if tail != "parametrize" or call_node is None:
            continue
        argvalues: ast.expr | None = None
        if len(call_node.args) >= 2:
            argvalues = call_node.args[1]
        else:
            for kw in call_node.keywords:
                if kw.arg == "argvalues":
                    argvalues = kw.value
                    break
        if argvalues is None:
            continue
        if isinstance(argvalues, (ast.List, ast.Tuple, ast.Set)):
            if len(argvalues.elts) >= 2:
                return True
        else:
            return True
    return False


def _count_parametrize_cases(decorators: list[ast.expr]) -> int | None:
    """Return the Cartesian product of literal ``parametrize`` case counts.

    Returns ``None`` when no ``parametrize`` decorator is present or when any
    parametrize iterable is non-literal (such as a variable or helper call), so
    refactoring inline literals into a named table does not trigger false
    positives.
    """
    total = 1
    found = False
    for dec in decorators:
        tail, call_node = _decorator_tail_name(dec)
        if tail != "parametrize" or call_node is None:
            continue
        found = True
        argvalues: ast.expr | None = None
        if len(call_node.args) >= 2:
            argvalues = call_node.args[1]
        else:
            for kw in call_node.keywords:
                if kw.arg == "argvalues":
                    argvalues = kw.value
                    break
        if argvalues is None:
            return None
        if isinstance(argvalues, (ast.List, ast.Tuple, ast.Set)):
            total *= len(argvalues.elts)
        else:
            return None
    return total if found else None


def _is_skip_call(call: ast.Call) -> bool:
    """Return True for runtime skip calls such as ``pytest.skip`` or ``self.skipTest``."""
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id == "pytest" and func.attr in {"skip", "xfail"}:
            return True
        if func.value.id == "self" and func.attr == "skipTest":
            return True
    return False


def _is_subtest_call(call: ast.Call) -> bool:
    """Return True for ``self.subTest(...)`` context-manager calls."""
    func = call.func
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "self"
        and func.attr == "subTest"
    )


def _extract_call_name(call: ast.Call) -> str | None:
    """Return the simple function or method name invoked by ``call``."""
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


class _BodyMetricCollector:
    """Walks a single function body without descending into nested definitions."""

    def __init__(self) -> None:
        self.histogram: dict[int, int] = {1: 0, 2: 0, 3: 0}
        self.conditional_depth_max: int = 0
        self.has_skip_call: bool = False
        self.has_subtest: bool = False
        self.sut_calls: set[str] = set()
        self.called_helpers: list[tuple[str, int]] = []
        self.fingerprints: list[str] = []

    def visit_stmts(self, stmts: list[ast.stmt], cond_depth: int) -> None:
        for stmt in stmts:
            self._visit_stmt(stmt, cond_depth)

    def _record_assertion(
        self,
        level: int,
        cond_depth: int,
        node: ast.AST | None = None,
    ) -> None:
        if level > 0:
            self.histogram[level] = self.histogram.get(level, 0) + 1
            if node is not None:
                self.fingerprints.append(_fingerprint_assertion_node(node))
        if cond_depth > self.conditional_depth_max:
            self.conditional_depth_max = cond_depth

    def _visit_stmt(self, stmt: ast.stmt, cond_depth: int) -> None:
        # Nested definitions belong to their own symbols.
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return

        if isinstance(stmt, ast.Assert):
            level = classify_assert_stmt(stmt)
            self._record_assertion(level, cond_depth, stmt)
            self._scan_expr(stmt.test, cond_depth)
            if stmt.msg is not None:
                self._scan_expr(stmt.msg, cond_depth)
            return

        if isinstance(stmt, ast.If):
            self._scan_expr(stmt.test, cond_depth)
            self.visit_stmts(stmt.body, cond_depth + 1)
            self.visit_stmts(stmt.orelse, cond_depth + 1)
            return

        if isinstance(stmt, ast.Try):
            self.visit_stmts(stmt.body, cond_depth + 1)
            for handler in stmt.handlers:
                self.visit_stmts(handler.body, cond_depth + 1)
            self.visit_stmts(stmt.orelse, cond_depth + 1)
            self.visit_stmts(stmt.finalbody, cond_depth + 1)
            return

        if hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar):
            self.visit_stmts(stmt.body, cond_depth + 1)
            for handler in stmt.handlers:
                self.visit_stmts(handler.body, cond_depth + 1)
            self.visit_stmts(stmt.orelse, cond_depth + 1)
            self.visit_stmts(stmt.finalbody, cond_depth + 1)
            return

        if isinstance(stmt, ast.Match):
            self._scan_expr(stmt.subject, cond_depth)
            for case in stmt.cases:
                if case.guard is not None:
                    self._scan_expr(case.guard, cond_depth + 1)
                self.visit_stmts(case.body, cond_depth + 1)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if isinstance(item.context_expr, ast.Call) and _is_subtest_call(
                    item.context_expr
                ):
                    self.has_subtest = True
                self._scan_expr(item.context_expr, cond_depth)
            self.visit_stmts(stmt.body, cond_depth)
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._scan_expr(stmt.iter, cond_depth)
            self.visit_stmts(stmt.body, cond_depth)
            self.visit_stmts(stmt.orelse, cond_depth)
            return

        if isinstance(stmt, ast.While):
            self._scan_expr(stmt.test, cond_depth)
            self.visit_stmts(stmt.body, cond_depth)
            self.visit_stmts(stmt.orelse, cond_depth)
            return

        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self._scan_expr(child, cond_depth)

    def _scan_expr(self, expr: ast.expr, cond_depth: int) -> None:
        for node in ast.walk(expr):
            if not isinstance(node, ast.Call):
                continue
            if _is_skip_call(node):
                self.has_skip_call = True
                continue
            if _is_subtest_call(node):
                self.has_subtest = True
                continue
            assert_level = classify_assertion_call(node)
            if assert_level is not None:
                self._record_assertion(assert_level, cond_depth, node)
                continue

            call_name = _extract_call_name(node)
            if call_name:
                if (
                    not call_name.startswith("test_")
                    and not call_name.startswith("assert")
                    and call_name not in _IGNORED_SUT_CALLS
                ):
                    self.sut_calls.add(call_name)
                if isinstance(node.func, ast.Name):
                    self.called_helpers.append((node.func.id, cond_depth))
                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "self"
                ):
                    self.called_helpers.append((f"self.{node.func.attr}", cond_depth))


def _is_within_root(candidate: Path, resolved_root: Path) -> bool:
    """Return True when ``candidate`` resolves inside ``resolved_root``."""
    try:
        return candidate.resolve().is_relative_to(resolved_root)
    except OSError:
        return False


def _normalize_posix_rel_path(path: str) -> str:
    """Normalize a repository-relative path to POSIX format without leading prefixes."""
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _candidate_import_rel_paths(
    file_path: str,
    module: str | None,
    level: int,
) -> list[str]:
    """Compute candidate repository-relative POSIX paths for an ``ImportFrom`` node.

    Rejects relative imports that traverse above the repository root so local
    resolution stays strictly confined to the repository boundary.
    """
    norm_file = _normalize_posix_rel_path(file_path)
    base_parts = tuple(
        part for part in PurePosixPath(norm_file).parent.parts if part and part != "."
    )
    candidates: list[str] = []

    if level > 0:
        ascend = level - 1
        if ascend > len(base_parts):
            return []
        rel_base = base_parts[: len(base_parts) - ascend]
        if module:
            mod_parts = tuple(module.split("."))
            if any(part in {"", ".", ".."} for part in mod_parts):
                return []
            target = (*rel_base, *mod_parts)
            candidates.append("/".join(target) + ".py")
            candidates.append("/".join((*target, "__init__.py")))
        else:
            candidates.append("/".join((*rel_base, "__init__.py")))
        return candidates

    if not module:
        return []
    mod_parts = tuple(module.split("."))
    if any(part in {"", ".", ".."} for part in mod_parts):
        return []

    seen_anchors: set[tuple[str, ...]] = set()
    for anchor in (base_parts, (), ("src",), ("tests",)):
        if anchor in seen_anchors:
            continue
        seen_anchors.add(anchor)
        target = (*anchor, *mod_parts)
        candidates.append("/".join(target) + ".py")
        candidates.append("/".join((*target, "__init__.py")))
    return candidates


def _load_imported_helpers(
    tree: ast.Module,
    file_path: str | None,
    repo_root: Path | None,
    diff_sources: dict[str, str] | None = None,
) -> dict[str, FunctionLike]:
    """Load local imported helper functions for 1-hop assertion credit.

    Resolves relative imports (such as ``from .helpers import ...``) and local
    package imports (such as ``from helpers import ...`` or
    ``from tests.helpers import ...``) strictly at depth 1 within the
    repository. Checks in-memory ``diff_sources`` before falling back to
    ``repo_root`` on disk: this prevents wrong-commit disk reads in CI git-range
    and ``audit`` modes, avoids ``before``/``after`` cross-contamination when a
    helper module is edited in the same diff, and supports in-memory analysis
    when ``repo_root`` is ``None``. Disk reads use explicit ``encoding="utf-8"``
    and ``errors="replace"`` to avoid platform decoding errors.
    """
    norm_diff_sources: dict[str, str] = (
        {_normalize_posix_rel_path(k): v for k, v in diff_sources.items()}
        if diff_sources
        else {}
    )
    if not file_path or (repo_root is None and not norm_diff_sources):
        return {}

    root_path = Path(repo_root) if repo_root is not None else None
    resolved_root = root_path.resolve() if root_path is not None else None
    imported: dict[str, FunctionLike] = {}

    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue

        candidates = _candidate_import_rel_paths(file_path, node.module, node.level)
        helper_source: str | None = None
        for cand_rel in candidates:
            if cand_rel in norm_diff_sources:
                helper_source = norm_diff_sources[cand_rel]
                break
            if root_path is not None and resolved_root is not None:
                disk_candidate = root_path / cand_rel
                if disk_candidate.is_file() and _is_within_root(
                    disk_candidate, resolved_root
                ):
                    try:
                        helper_source = disk_candidate.read_text(
                            encoding="utf-8", errors="replace"
                        )
                    except OSError:
                        helper_source = None
                    break

        if helper_source is None:
            continue
        try:
            helper_tree = ast.parse(helper_source)
        except SyntaxError:
            continue

        top_funcs: dict[str, FunctionLike] = {
            item.name: item
            for item in helper_tree.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for alias in node.names:
            if alias.name == "*":
                for func_name, func_node in top_funcs.items():
                    if not func_name.startswith("test_"):
                        imported[func_name] = func_node
            elif alias.name in top_funcs:
                local_name = alias.asname or alias.name
                imported[local_name] = top_funcs[alias.name]
    return imported


def analyze_test_function(
    func_node: FunctionLike,
    *,
    enclosing_class: ast.ClassDef | None = None,
    module_helpers: dict[str, FunctionLike] | None = None,
    class_helpers: dict[str, FunctionLike] | None = None,
    imported_helpers: dict[str, FunctionLike] | None = None,
) -> AssertionMetric:
    """Compute the ``AssertionMetric`` for a test function or method.

    Resolves 1-hop helper calls defined in the same module, enclosing class, or
    locally imported modules so extracting shared assertion helpers preserves
    credited specificity and count without recursing beyond depth 1.
    """
    decorators = list(func_node.decorator_list)
    if enclosing_class is not None:
        decorators.extend(enclosing_class.decorator_list)

    collector = _BodyMetricCollector()
    collector.visit_stmts(func_node.body, 0)

    histogram = dict(collector.histogram)
    cond_depth_max = collector.conditional_depth_max
    delegated: list[str] = []
    fingerprints: list[str] = list(collector.fingerprints)

    resolved_module_helpers = module_helpers or {}
    resolved_class_helpers = class_helpers or {}
    resolved_imported_helpers = imported_helpers or {}

    for helper_key, call_cond_depth in collector.called_helpers:
        helper_node: FunctionLike | None = None
        display_name = helper_key
        if helper_key.startswith("self."):
            method_name = helper_key[5:]
            helper_node = resolved_class_helpers.get(method_name)
            display_name = method_name
        else:
            helper_node = resolved_module_helpers.get(
                helper_key
            ) or resolved_imported_helpers.get(helper_key)

        if helper_node is None or helper_node is func_node:
            continue

        helper_collector = _BodyMetricCollector()
        helper_collector.visit_stmts(helper_node.body, 0)
        helper_total = sum(helper_collector.histogram.values())
        if helper_total > 0:
            for lvl, count in helper_collector.histogram.items():
                histogram[lvl] = histogram.get(lvl, 0) + count
            fingerprints.extend(helper_collector.fingerprints)
            combined_depth = call_cond_depth + helper_collector.conditional_depth_max
            if combined_depth > cond_depth_max:
                cond_depth_max = combined_depth
            if display_name not in delegated:
                delegated.append(display_name)

    total_non_tautological = sum(histogram.values())
    has_skip_or_xfail = _has_skip_decorator(decorators) or collector.has_skip_call
    has_parametrize_or_subtest = (
        _has_valid_parametrize_decorator(decorators) or collector.has_subtest
    )

    return AssertionMetric(
        total_non_tautological=total_non_tautological,
        specificity_histogram=histogram,
        conditional_depth_max=cond_depth_max,
        has_skip_or_xfail=has_skip_or_xfail,
        has_parametrize_or_subtest=has_parametrize_or_subtest,
        sut_calls=tuple(sorted(collector.sut_calls)),
        delegated_helpers=tuple(delegated),
        assertion_fingerprints=tuple(sorted(fingerprints)),
        parametrize_case_count=_count_parametrize_cases(decorators),
    )


def build_helper_index(
    tree: ast.Module,
    file_path: str | None = None,
    repo_root: Path | None = None,
    diff_sources: dict[str, str] | None = None,
) -> tuple[dict[str, FunctionLike], dict[str, FunctionLike]]:
    """Return ``(module_helpers, imported_helpers)`` maps for 1-hop resolution.

    When ``diff_sources`` is supplied, imported local helper modules are read
    from the matching in-memory diff snapshot first (preventing wrong-commit
    disk reads in CI/audit modes and ``before``/``after`` cross-contamination),
    falling back to ``repo_root`` on disk only for untouched modules.
    """
    module_helpers: dict[str, FunctionLike] = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not node.name.startswith("test_")
    }
    imported_helpers = _load_imported_helpers(
        tree,
        file_path,
        repo_root,
        diff_sources=diff_sources,
    )
    return module_helpers, imported_helpers


def match_renamed_tests(
    before_tests: dict[str, SymbolNode],
    after_tests: dict[str, SymbolNode],
) -> dict[str, str]:
    """Match disappeared test symbols to appeared test symbols within a file.

    A disappeared test ``before_key`` matches an appeared test ``after_key``
    when both share the same ``signature_hash``, the same symbol ``kind``, and
    at least one overlapping call in ``assertions.sut_calls``.
    """
    before_only = {k: v for k, v in before_tests.items() if k not in after_tests}
    after_only = {k: v for k, v in after_tests.items() if k not in before_tests}

    candidates: list[tuple[int, str, str]] = []
    for old_key, old_sym in before_only.items():
        if old_sym.assertions is None:
            continue
        old_calls = set(old_sym.assertions.sut_calls)
        if not old_calls:
            continue
        for new_key, new_sym in after_only.items():
            if new_sym.assertions is None:
                continue
            if old_sym.kind != new_sym.kind:
                continue
            if old_sym.signature_hash != new_sym.signature_hash:
                continue
            overlap = len(old_calls & set(new_sym.assertions.sut_calls))
            if overlap >= 1:
                candidates.append((overlap, old_key, new_key))

    # Prefer highest SUT call overlap for deterministic 1-to-1 matching.
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
    matched: dict[str, str] = {}
    used_new: set[str] = set()
    for _, old_key, new_key in candidates:
        if old_key in matched or new_key in used_new:
            continue
        matched[old_key] = new_key
        used_new.add(new_key)
    return matched
