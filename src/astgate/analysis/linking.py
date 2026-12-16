"""On-the-fly AST-hash linking between modified tests and local production symbols.

Detects ``UNJUSTIFIED_TEST_MUTATION`` entirely in memory (with zero lockfiles
and zero persistent repository state) by linking mutated assertions in modified
``test_*`` functions to directly called local production functions or methods
whose normalized AST body hash remained unchanged.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
import sys
from typing import Literal

from astgate.analysis.assertions import (
    _candidate_import_rel_paths,
    _is_within_root,
    _normalize_posix_rel_path,
    match_renamed_tests,
)
from astgate.parser.ir import FileChange, SymbolNode, Violation
from astgate.parser.python_hybrid import (
    ParsedModule,
    _dump_normalized_ast,
    is_test_file,
)

FunctionLike = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class _ModuleImportBinding:
    """Binding produced by ``import pkg.mod [as alias]``."""

    module: str
    level: int = 0


@dataclass(frozen=True)
class _SymbolImportBinding:
    """Binding produced by ``from pkg.mod import name [as alias]``."""

    module: str | None
    level: int
    imported_name: str


@dataclass(frozen=True)
class _CallTarget:
    """Static call target extracted from a test function body."""

    module: str | None
    level: int
    symbol_name: str
    attr_name: str | None = None
    from_symbol_import: bool = False


def _local_symbol_key(qualified_name: str) -> str:
    """Strip the file path prefix from a symbol's qualified name."""
    if "::" in qualified_name:
        return qualified_name.split("::", 1)[1]
    return qualified_name


def _index_by_local_name(module: ParsedModule) -> dict[str, SymbolNode]:
    """Map local symbol names (``func`` or ``Class.method``) to ``SymbolNode``s."""
    return {
        _local_symbol_key(qname): sym for qname, sym in module.symbols.items()
    }


def _compute_normalized_module_hash(source: str) -> str | None:
    """Hash a module AST after stripping docstrings, comments, and type comments.

    Returns ``None`` if ``source`` cannot be parsed.
    """
    try:
        tree = ast.parse(source, type_comments=True)
    except SyntaxError:
        return None
    payload = _dump_normalized_ast(tree).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _has_semantic_production_change(
    changes: Sequence[FileChange],
    parsed_before: dict[str, ParsedModule],
    parsed_after: dict[str, ParsedModule],
) -> bool:
    """Return True if any non-test file in ``changes`` changed semantically.

    This transitive-change guardrail prevents false positives on mixed diffs
    where a tested function ``A()`` kept an identical body hash while a helper
    ``B()`` or module-level constant that ``A()`` relies on was modified.
    Comment-only, docstring-only, and whitespace-only edits to production files
    do not count as semantic changes.
    """
    for change in changes:
        file_path = _normalize_posix_rel_path(change.path)
        before_path = _normalize_posix_rel_path(change.old_path or file_path)

        if is_test_file(file_path) and is_test_file(before_path):
            continue

        if not file_path.endswith(".py"):
            return True

        if (
            change.status in {"A", "D", "U"}
            or change.before_source is None
            or change.after_source is None
        ):
            return True

        before_mod = parsed_before.get(before_path)
        after_mod = parsed_after.get(file_path)
        if (
            before_mod is None
            or after_mod is None
            or before_mod.syntax_error is not None
            or after_mod.syntax_error is not None
        ):
            return True

        before_local = _index_by_local_name(before_mod)
        after_local = _index_by_local_name(after_mod)
        if set(before_local.keys()) != set(after_local.keys()):
            return True

        for sym_key, before_sym in before_local.items():
            after_sym = after_local[sym_key]
            if before_sym.kind != after_sym.kind:
                return True
            if before_sym.body_hash != after_sym.body_hash:
                return True
            if before_sym.signature_hash != after_sym.signature_hash:
                return True

        before_mod_hash = _compute_normalized_module_hash(change.before_source)
        after_mod_hash = _compute_normalized_module_hash(change.after_source)
        if before_mod_hash is None or after_mod_hash is None:
            return True
        if before_mod_hash != after_mod_hash:
            return True

    return False


def _collect_imports_from_stmts(
    stmts: Sequence[ast.stmt],
    module_bindings: dict[str, _ModuleImportBinding],
    symbol_bindings: dict[str, _SymbolImportBinding],
) -> None:
    """Extract non-stdlib ``import`` and ``from ... import`` bindings from statements."""
    stdlib = sys.stdlib_module_names
    for stmt in stmts:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                root = alias.name.split(".", 1)[0]
                if not root or root in stdlib:
                    continue
                bound = alias.asname or alias.name
                module_bindings[bound] = _ModuleImportBinding(
                    module=alias.name,
                    level=0,
                )
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level == 0:
                if not stmt.module:
                    continue
                root = stmt.module.split(".", 1)[0]
                if not root or root in stdlib:
                    continue
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                symbol_bindings[bound] = _SymbolImportBinding(
                    module=stmt.module,
                    level=stmt.level,
                    imported_name=alias.name,
                )


def _find_function_node(
    tree: ast.Module,
    local_name: str,
) -> FunctionLike | None:
    """Locate a function or method AST node in ``tree`` by its local name."""
    parts = local_name.split(".")
    if len(parts) == 1:
        for node in tree.body:
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == parts[0]
            ):
                return node
        return None

    current_body: Sequence[ast.stmt] = tree.body
    for cls_name in parts[:-1]:
        found_cls: ast.ClassDef | None = None
        for node in current_body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                found_cls = node
                break
        if found_cls is None:
            return None
        current_body = found_cls.body

    target_method = parts[-1]
    for node in current_body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == target_method
        ):
            return node
    return None


def _dotted_attr_chain(expr: ast.expr) -> list[str] | None:
    """Return dotted identifier parts for ``a.b.c`` expressions, or ``None``."""
    parts: list[str] = []
    curr: ast.expr = expr
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
        parts.reverse()
        return parts
    return None


def _resolve_ctor_ref(
    call: ast.Call,
    module_bindings: dict[str, _ModuleImportBinding],
    symbol_bindings: dict[str, _SymbolImportBinding],
) -> _CallTarget | None:
    """Resolve a constructor call such as ``Service(...)`` or ``mod.Service(...)``."""
    if isinstance(call.func, ast.Name):
        sym_ref = symbol_bindings.get(call.func.id)
        if sym_ref is not None:
            return _CallTarget(
                module=sym_ref.module,
                level=sym_ref.level,
                symbol_name=sym_ref.imported_name,
                attr_name=None,
                from_symbol_import=True,
            )
        return None

    chain = _dotted_attr_chain(call.func)
    if chain and len(chain) >= 2:
        for split_idx in range(len(chain) - 1, 0, -1):
            prefix = ".".join(chain[:split_idx])
            mod_ref = module_bindings.get(prefix)
            if mod_ref is not None and len(chain) - split_idx == 1:
                return _CallTarget(
                    module=mod_ref.module,
                    level=mod_ref.level,
                    symbol_name=chain[split_idx],
                    attr_name=None,
                    from_symbol_import=False,
                )
        sym_ref = symbol_bindings.get(chain[0])
        if sym_ref is not None and len(chain) == 2:
            return _CallTarget(
                module=sym_ref.module,
                level=sym_ref.level,
                symbol_name=sym_ref.imported_name,
                attr_name=chain[1],
                from_symbol_import=True,
            )
    return None


def _extract_call_targets(
    func_node: FunctionLike,
    module_bindings: dict[str, _ModuleImportBinding],
    symbol_bindings: dict[str, _SymbolImportBinding],
) -> list[_CallTarget]:
    """Extract resolvable local call targets from a test function body."""
    local_mod_bindings = dict(module_bindings)
    local_sym_bindings = dict(symbol_bindings)
    _collect_imports_from_stmts(func_node.body, local_mod_bindings, local_sym_bindings)

    local_instances: dict[str, _CallTarget] = {}
    targets: list[_CallTarget] = []

    def _scan_expr(expr: ast.expr) -> None:
        for node in ast.walk(expr):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                sym_ref = local_sym_bindings.get(node.func.id)
                if sym_ref is not None:
                    targets.append(
                        _CallTarget(
                            module=sym_ref.module,
                            level=sym_ref.level,
                            symbol_name=sym_ref.imported_name,
                            attr_name=None,
                            from_symbol_import=True,
                        )
                    )
                continue

            if not isinstance(node.func, ast.Attribute):
                continue

            # Pattern: Cls(...).method(...)
            if isinstance(node.func.value, ast.Call):
                ctor_ref = _resolve_ctor_ref(
                    node.func.value, local_mod_bindings, local_sym_bindings
                )
                if ctor_ref is not None and ctor_ref.attr_name is None:
                    targets.append(
                        _CallTarget(
                            module=ctor_ref.module,
                            level=ctor_ref.level,
                            symbol_name=ctor_ref.symbol_name,
                            attr_name=node.func.attr,
                            from_symbol_import=ctor_ref.from_symbol_import,
                        )
                    )
                continue

            # Pattern: var.method(...) where var = Cls(...) in the same scope
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in local_instances
            ):
                inst_ref = local_instances[node.func.value.id]
                if inst_ref.attr_name is None:
                    targets.append(
                        _CallTarget(
                            module=inst_ref.module,
                            level=inst_ref.level,
                            symbol_name=inst_ref.symbol_name,
                            attr_name=node.func.attr,
                            from_symbol_import=inst_ref.from_symbol_import,
                        )
                    )
                continue

            chain = _dotted_attr_chain(node.func)
            if not chain or len(chain) < 2:
                continue

            # Pattern: alias.fn(...), pkg.mod.fn(...), alias.Cls.method(...)
            matched_mod = False
            for split_idx in range(len(chain) - 1, 0, -1):
                prefix = ".".join(chain[:split_idx])
                mod_ref = local_mod_bindings.get(prefix)
                if mod_ref is not None:
                    tail = chain[split_idx:]
                    if len(tail) == 1:
                        targets.append(
                            _CallTarget(
                                module=mod_ref.module,
                                level=mod_ref.level,
                                symbol_name=tail[0],
                                attr_name=None,
                                from_symbol_import=False,
                            )
                        )
                        matched_mod = True
                        break
                    if len(tail) == 2:
                        targets.append(
                            _CallTarget(
                                module=mod_ref.module,
                                level=mod_ref.level,
                                symbol_name=tail[0],
                                attr_name=tail[1],
                                from_symbol_import=False,
                            )
                        )
                        matched_mod = True
                        break
            if matched_mod:
                continue

            # Pattern: Cls.method(...) or from pkg import mod; mod.fn(...)
            sym_ref = local_sym_bindings.get(chain[0])
            if sym_ref is not None and len(chain) == 2:
                targets.append(
                    _CallTarget(
                        module=sym_ref.module,
                        level=sym_ref.level,
                        symbol_name=sym_ref.imported_name,
                        attr_name=chain[1],
                        from_symbol_import=True,
                    )
                )

    def _visit_stmts(stmts: Sequence[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                ctor_ref = _resolve_ctor_ref(
                    stmt.value, local_mod_bindings, local_sym_bindings
                )
                if ctor_ref is not None:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            local_instances[tgt.id] = ctor_ref
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.value, ast.Call):
                ctor_ref = _resolve_ctor_ref(
                    stmt.value, local_mod_bindings, local_sym_bindings
                )
                if ctor_ref is not None and isinstance(stmt.target, ast.Name):
                    local_instances[stmt.target.id] = ctor_ref
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if isinstance(item.context_expr, ast.Call) and isinstance(
                        item.optional_vars, ast.Name
                    ):
                        ctor_ref = _resolve_ctor_ref(
                            item.context_expr, local_mod_bindings, local_sym_bindings
                        )
                        if ctor_ref is not None:
                            local_instances[item.optional_vars.id] = ctor_ref

            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.expr):
                    _scan_expr(child)

            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                _visit_stmts(stmt.body)
                _visit_stmts(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _visit_stmts(stmt.body)
            elif isinstance(stmt, ast.Try) or (
                hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)
            ):
                _visit_stmts(stmt.body)
                for handler in stmt.handlers:
                    _visit_stmts(handler.body)
                _visit_stmts(stmt.orelse)
                _visit_stmts(stmt.finalbody)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _visit_stmts(case.body)

    _visit_stmts(func_node.body)
    return targets


class _LocalModuleResolver:
    """Resolves static call targets to local production symbols (with 1-hop re-exports)."""

    def __init__(
        self,
        *,
        after_diff_sources: dict[str, str],
        parsed_before: dict[str, ParsedModule],
        parsed_after: dict[str, ParsedModule],
        repo_root: Path | None,
    ) -> None:
        self._after_diff_sources = after_diff_sources
        self._parsed_before = parsed_before
        self._parsed_after = parsed_after
        self._root_path = Path(repo_root) if repo_root is not None else None
        self._resolved_root = (
            self._root_path.resolve() if self._root_path is not None else None
        )
        self._ast_cache: dict[str, ast.Module | None] = {}

    def _load_local_prod_ast(self, rel_path: str) -> ast.Module | None:
        if rel_path in self._ast_cache:
            return self._ast_cache[rel_path]

        if is_test_file(rel_path):
            self._ast_cache[rel_path] = None
            return None

        source: str | None = self._after_diff_sources.get(rel_path)
        if (
            source is None
            and self._root_path is not None
            and self._resolved_root is not None
        ):
            disk_candidate = self._root_path / rel_path
            if disk_candidate.is_file() and _is_within_root(
                disk_candidate, self._resolved_root
            ):
                try:
                    source = disk_candidate.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    source = None

        if source is None:
            self._ast_cache[rel_path] = None
            return None

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            tree = None
        self._ast_cache[rel_path] = tree
        return tree

    def _find_direct_definition(
        self,
        tree: ast.Module,
        symbol_name: str,
        attr_name: str | None,
    ) -> str | None:
        """Return the local symbol key if directly defined in ``tree``."""
        for node in tree.body:
            if attr_name is None:
                if (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name == symbol_name
                ):
                    return symbol_name
                if isinstance(node, ast.ClassDef) and node.name == symbol_name:
                    for item in node.body:
                        if (
                            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and item.name == "__init__"
                        ):
                            return f"{symbol_name}.__init__"
                    return symbol_name
            else:
                if isinstance(node, ast.ClassDef) and node.name == symbol_name:
                    for item in node.body:
                        if (
                            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and item.name == attr_name
                        ):
                            return f"{symbol_name}.{attr_name}"
        return None

    def _find_reexport(
        self,
        tree: ast.Module,
        symbol_name: str,
    ) -> tuple[str | None, int, str] | None:
        """Find a top-level ``from ... import`` re-exporting ``symbol_name``."""
        stdlib = sys.stdlib_module_names
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom):
                continue
            if node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if not root or root in stdlib:
                    continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                if local_name == symbol_name:
                    return node.module, node.level, alias.name
        return None

    def resolve_target(
        self,
        origin_file: str,
        target: _CallTarget,
        *,
        hop: int = 0,
    ) -> tuple[str, str] | None:
        """Resolve ``target`` to ``(prod_rel_path, local_symbol_name)`` or ``None``."""
        # Handle ``from pkg import mod; mod.fn(...)`` where ``mod`` is a submodule.
        if target.from_symbol_import and target.attr_name is not None:
            submod_name = (
                f"{target.module}.{target.symbol_name}"
                if target.module
                else target.symbol_name
            )
            submod_candidates = _candidate_import_rel_paths(
                origin_file, submod_name, target.level
            )
            for cand_rel in submod_candidates:
                tree = self._load_local_prod_ast(cand_rel)
                if tree is None:
                    continue
                direct = self._find_direct_definition(tree, target.attr_name, None)
                if direct is not None:
                    return cand_rel, direct
                if hop == 0:
                    reexp = self._find_reexport(tree, target.attr_name)
                    if reexp is not None:
                        re_mod, re_lvl, re_name = reexp
                        return self.resolve_target(
                            cand_rel,
                            _CallTarget(
                                module=re_mod,
                                level=re_lvl,
                                symbol_name=re_name,
                                attr_name=None,
                                from_symbol_import=True,
                            ),
                            hop=1,
                        )

        candidates = _candidate_import_rel_paths(
            origin_file, target.module, target.level
        )
        for cand_rel in candidates:
            tree = self._load_local_prod_ast(cand_rel)
            if tree is None:
                continue
            direct = self._find_direct_definition(
                tree, target.symbol_name, target.attr_name
            )
            if direct is not None:
                return cand_rel, direct
            if hop == 0:
                reexp = self._find_reexport(tree, target.symbol_name)
                if reexp is not None:
                    re_mod, re_lvl, re_name = reexp
                    return self.resolve_target(
                        cand_rel,
                        _CallTarget(
                            module=re_mod,
                            level=re_lvl,
                            symbol_name=re_name,
                            attr_name=target.attr_name,
                            from_symbol_import=True,
                        ),
                        hop=1,
                    )
        return None

    def is_symbol_unchanged(self, prod_path: str, local_sym: str) -> bool:
        """Return True when the resolved production symbol kept an identical body hash."""
        if prod_path in self._parsed_after:
            before_mod = self._parsed_before.get(prod_path)
            after_mod = self._parsed_after.get(prod_path)
            if before_mod is None or after_mod is None:
                return False
            before_sym = _index_by_local_name(before_mod).get(local_sym)
            after_sym = _index_by_local_name(after_mod).get(local_sym)
            if before_sym is None or after_sym is None:
                return False
            if before_sym.kind != after_sym.kind:
                return False
            if before_sym.body_hash != after_sym.body_hash:
                return False
            return before_sym.signature_hash == after_sym.signature_hash

        # Case B: untouched local production file absent from the diff.
        return prod_path not in self._parsed_before


def evaluate_unjustified_test_mutations(
    changes: Sequence[FileChange],
    parsed_before: dict[str, ParsedModule],
    parsed_after: dict[str, ParsedModule],
    existing_violations: Sequence[Violation],
    *,
    mode: str = "default",
    repo_root: Path | None = None,
) -> list[Violation]:
    """Emit ``UNJUSTIFIED_TEST_MUTATION`` when test assertions mutate without prod edits.

    Silently falls back (emitting nothing) when:
    - Any production file in the diff changed semantically (transitive guardrail).
    - ``TEST_WEAKENED`` already fired for the test symbol.
    - Assertions were only added (``Counter(before_fps) <= Counter(after_fps)``)
      or unchanged (``before_fps == after_fps``).
    - The test transitioned to ``parametrize``/``subTest`` or extracted
      assertions into a newly delegated 1-hop helper.
    - No local production symbol could be statically resolved (fixtures, HTTP
      or CLI clients, subprocess calls, mocks, or dynamic dispatch).
    - Any resolved production symbol changed its normalized AST body hash.
    """
    if _has_semantic_production_change(changes, parsed_before, parsed_after):
        return []

    weakened_symbols = {
        v.symbol for v in existing_violations if v.rule_id == "TEST_WEAKENED"
    }
    after_diff_sources: dict[str, str] = {
        _normalize_posix_rel_path(c.path): c.after_source
        for c in changes
        if c.after_source is not None
    }
    resolver = _LocalModuleResolver(
        after_diff_sources=after_diff_sources,
        parsed_before=parsed_before,
        parsed_after=parsed_after,
        repo_root=repo_root,
    )

    severity: Literal["block", "warn"] = "block" if mode == "strict" else "warn"
    violations: list[Violation] = []

    for change in changes:
        file_path = _normalize_posix_rel_path(change.path)
        before_path = _normalize_posix_rel_path(change.old_path or file_path)
        if not is_test_file(file_path) or change.after_source is None:
            continue

        before_mod = parsed_before.get(before_path)
        after_mod = parsed_after.get(file_path)
        if (
            before_mod is None
            or after_mod is None
            or before_mod.syntax_error is not None
            or after_mod.syntax_error is not None
        ):
            continue

        before_by_local = _index_by_local_name(before_mod)
        after_by_local = _index_by_local_name(after_mod)
        before_tests = {k: v for k, v in before_by_local.items() if v.is_test}
        after_tests = {k: v for k, v in after_by_local.items() if v.is_test}

        renamed_map = match_renamed_tests(before_tests, after_tests)
        matched_pairs: list[tuple[str, SymbolNode, SymbolNode]] = []
        for local_key, before_sym in before_tests.items():
            if local_key in after_tests:
                matched_pairs.append((local_key, before_sym, after_tests[local_key]))
            elif local_key in renamed_map:
                new_key = renamed_map[local_key]
                matched_pairs.append((new_key, before_sym, after_tests[new_key]))

        if not matched_pairs:
            continue

        try:
            test_tree = ast.parse(change.after_source, filename=file_path)
        except SyntaxError:
            continue

        module_bindings: dict[str, _ModuleImportBinding] = {}
        symbol_bindings: dict[str, _SymbolImportBinding] = {}
        _collect_imports_from_stmts(test_tree.body, module_bindings, symbol_bindings)

        for after_local_key, before_sym, after_sym in matched_pairs:
            if (
                after_sym.qualified_name in weakened_symbols
                or before_sym.qualified_name in weakened_symbols
            ):
                continue

            before_m = before_sym.assertions
            after_m = after_sym.assertions
            if before_m is None or after_m is None:
                continue
            if before_m.total_non_tautological == 0:
                continue

            # Skip parametrize/subTest transitions and 1-hop helper extractions.
            if (
                not before_m.has_parametrize_or_subtest
                and after_m.has_parametrize_or_subtest
            ):
                continue
            if set(after_m.delegated_helpers) - set(before_m.delegated_helpers):
                continue

            before_fps = Counter(before_m.assertion_fingerprints)
            after_fps = Counter(after_m.assertion_fingerprints)
            if before_fps == after_fps or before_fps <= after_fps:
                continue

            func_node = _find_function_node(test_tree, after_local_key)
            if func_node is None:
                continue

            call_targets = _extract_call_targets(
                func_node, module_bindings, symbol_bindings
            )
            if not call_targets:
                continue

            resolved_links: dict[tuple[str, str], bool] = {}
            for target in call_targets:
                resolved = resolver.resolve_target(file_path, target)
                if resolved is None:
                    continue
                prod_path, local_sym = resolved
                if resolved not in resolved_links:
                    resolved_links[resolved] = resolver.is_symbol_unchanged(
                        prod_path, local_sym
                    )

            if not resolved_links:
                continue
            if not all(resolved_links.values()):
                continue

            labels = sorted(
                f"{prod_path}::{local_sym}" for prod_path, local_sym in resolved_links
            )
            violations.append(
                Violation(
                    rule_id="UNJUSTIFIED_TEST_MUTATION",
                    severity=severity,
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=(
                        "existing test assertion mutated while linked production "
                        f"symbol(s) remained unchanged: {', '.join(labels)}"
                    ),
                    instruction=(
                        "Restore the original test expectation or update the linked "
                        "production implementation instead of altering assertions to "
                        "match broken behavior."
                    ),
                )
            )

    return violations
