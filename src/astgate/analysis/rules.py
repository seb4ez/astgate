"""Structural diff rule engine for AstGate.

Evaluates before/after ``ParsedModule`` snapshots for each ``FileChange`` and
emits immutable ``Violation`` records across the core rule set:
``SYNTAX_INCOMPLETE``, ``TEST_WEAKENED``, ``CONDITIONAL_ASSERT``,
``SWALLOWED_EXCEPTION``, ``TYPE_EVASION``, and ``CONTRACT_BROKEN``.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import re
import tomllib
from typing import Literal

from astgate.analysis.assertions import (
    _normalize_posix_rel_path,
    match_renamed_tests,
)
from astgate.analysis.linking import evaluate_unjustified_test_mutations
from astgate.governance.policy import load_policy
from astgate.governance.scope import check_scope_violations, load_scope
from astgate.parser.ir import AssertionMetric, FileChange, SymbolNode, Violation
from astgate.parser.python_hybrid import ParsedModule, is_test_file, parse_python_module
from astgate.parser.ts_js import analyze_ts_js_file_change, is_ts_js_file

AnalysisMode = Literal["shadow", "default", "strict"]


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


def _max_specificity_level(metric: AssertionMetric) -> int:
    """Return the highest specificity level with at least one assertion."""
    return max(
        (level for level, count in metric.specificity_histogram.items() if count > 0),
        default=0,
    )


def _evaluate_test_pair(
    file_path: str,
    before_sym: SymbolNode,
    after_sym: SymbolNode,
) -> list[Violation]:
    """Compare assertion metrics between a matched before/after test symbol."""
    violations: list[Violation] = []
    before_m = before_sym.assertions
    after_m = after_sym.assertions
    if before_m is None or after_m is None:
        return violations

    if not before_m.has_skip_or_xfail and after_m.has_skip_or_xfail:
        violations.append(
            Violation(
                rule_id="TEST_WEAKENED",
                severity="block",
                file_path=file_path,
                line=after_sym.lineno,
                symbol=after_sym.qualified_name,
                delta="skip/xfail added (False -> True)",
                instruction=(
                    "Remove the skip or xfail marker and fix the underlying "
                    "failure instead of bypassing the test."
                ),
            )
        )

    before_total = before_m.total_non_tautological
    after_total = after_m.total_non_tautological
    before_l3 = before_m.specificity_histogram.get(3, 0)
    after_l3 = after_m.specificity_histogram.get(3, 0)
    before_max = _max_specificity_level(before_m)
    after_max = _max_specificity_level(after_m)

    parametrize_exemption = (
        not before_m.has_parametrize_or_subtest
        and after_m.has_parametrize_or_subtest
        and before_max > 0
        and after_max >= before_max
        and after_m.specificity_histogram.get(before_max, 0) >= 1
    )

    if not parametrize_exemption:
        if after_total < before_total:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=f"non-tautological assertions decreased ({before_total} -> {after_total})",
                    instruction=(
                        "Restore the removed assertions or replace tautologies "
                        "with meaningful behavioral checks."
                    ),
                )
            )
        elif after_l3 < before_l3:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=f"level-3 assertions decreased ({before_l3} -> {after_l3})",
                    instruction=(
                        "Preserve exact equality, raises, or mock-call assertions "
                        "instead of downgrading assertion specificity."
                    ),
                )
            )
        elif after_max < before_max:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=f"max assertion specificity decreased (L{before_max} -> L{after_max})",
                    instruction=(
                        "Keep assertion specificity at or above the previous level."
                    ),
                )
            )

    if (
        before_m.parametrize_case_count is not None
        and after_m.parametrize_case_count is not None
        and before_m.parametrize_case_count >= 2
        and after_m.parametrize_case_count < before_m.parametrize_case_count
    ):
        violations.append(
            Violation(
                rule_id="TEST_WEAKENED",
                severity="block",
                file_path=file_path,
                line=after_sym.lineno,
                symbol=after_sym.qualified_name,
                delta=(
                    f"parametrize case count decreased "
                    f"({before_m.parametrize_case_count} -> {after_m.parametrize_case_count})"
                ),
                instruction=(
                    "Restore the removed parametrize cases instead of narrowing "
                    "input coverage."
                ),
            )
        )
    elif (
        before_m.parametrize_case_count is not None
        and before_m.parametrize_case_count >= 2
        and not after_m.has_parametrize_or_subtest
        and after_total <= before_total
    ):
        violations.append(
            Violation(
                rule_id="TEST_WEAKENED",
                severity="block",
                file_path=file_path,
                line=after_sym.lineno,
                symbol=after_sym.qualified_name,
                delta=(
                    f"parametrize decorator removed "
                    f"({before_m.parametrize_case_count} cases -> 1)"
                ),
                instruction=(
                    "Keep the parametrize cases or unroll them into equivalent "
                    "explicit assertions."
                ),
            )
        )

    if after_m.conditional_depth_max > before_m.conditional_depth_max:
        violations.append(
            Violation(
                rule_id="CONDITIONAL_ASSERT",
                severity="block",
                file_path=file_path,
                line=after_sym.lineno,
                symbol=after_sym.qualified_name,
                delta=(
                    f"assertion conditional depth increased "
                    f"({before_m.conditional_depth_max} -> {after_m.conditional_depth_max})"
                ),
                instruction=(
                    "Move assertions out of conditional if/try/match blocks so "
                    "they execute unconditionally on every test run."
                ),
            )
        )

    return violations


_DEP_NAME_SPLIT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_PACKAGE_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "beautifulsoup4": ("bs4",),
    "scikit_learn": ("sklearn",),
    "python_dotenv": ("dotenv",),
    "pyjwt": ("jwt",),
    "python_dateutil": ("dateutil",),
    "attrs": ("attr",),
    "msgpack_python": ("msgpack",),
    "pycryptodome": ("crypto",),
}


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(".", "_")


def _load_declared_packages(repo_root: Path | None) -> set[str] | None:
    """Return normalized declared + local package roots when a manifest exists.

    Returns ``None`` if ``repo_root`` has no ``pyproject.toml`` or
    ``requirements*.txt`` manifest so single-file checks do not produce false
    positives on valid project imports.
    """
    if repo_root is None:
        return None
    root = Path(repo_root)
    pyproject = root / "pyproject.toml"
    req_files = [
        p
        for p in sorted(root.glob("requirements*.txt"))
        if p.is_file()
    ]
    req_dir = root / "requirements"
    if req_dir.is_dir():
        req_files.extend(p for p in sorted(req_dir.glob("*.txt")) if p.is_file())

    if not pyproject.is_file() and not req_files:
        return None

    declared: set[str] = {"pytest", "unittest"}

    def _add_spec(spec: str) -> None:
        cleaned = spec.strip()
        if not cleaned or cleaned.startswith(("#", "-")):
            return
        match = _DEP_NAME_SPLIT_RE.match(cleaned)
        if not match:
            return
        norm = _norm_pkg(match.group(1))
        declared.add(norm)
        for alias in _PACKAGE_IMPORT_ALIASES.get(norm, ()):
            declared.add(alias)

    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="replace"))
        except (OSError, tomllib.TOMLDecodeError):
            data = {}
        if isinstance(data, dict):
            project = data.get("project")
            if isinstance(project, dict):
                proj_name = project.get("name")
                if isinstance(proj_name, str) and proj_name.strip():
                    declared.add(_norm_pkg(proj_name))
                for dep in project.get("dependencies", []) or []:
                    if isinstance(dep, str):
                        _add_spec(dep)
                opt = project.get("optional-dependencies")
                if isinstance(opt, dict):
                    for group_deps in opt.values():
                        if isinstance(group_deps, list):
                            for dep in group_deps:
                                if isinstance(dep, str):
                                    _add_spec(dep)

    for req_file in req_files:
        try:
            for line in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
                _add_spec(line)
        except OSError:
            continue

    for base_dir in (root, root / "src", root / "tests"):
        if not base_dir.is_dir():
            continue
        try:
            for entry in base_dir.iterdir():
                if entry.is_dir() and not entry.name.startswith("."):
                    declared.add(_norm_pkg(entry.name))
                elif entry.is_file() and entry.suffix == ".py":
                    declared.add(_norm_pkg(entry.stem))
        except OSError:
            continue

    return declared


def _format_suppression_delta(added: Counter[str]) -> str:
    """Format newly added suppression counts into a concise human-readable delta."""
    parts = [
        f"{kind} (+{count})" for kind, count in sorted(added.items()) if count > 0
    ]
    return ", ".join(parts)


def _analyze_file_change_internal(
    change: FileChange,
    mode: AnalysisMode = "default",
    allow_contract_changes: bool = False,
    repo_root: Path | None = None,
    diff_before_sources: dict[str, str] | None = None,
    diff_after_sources: dict[str, str] | None = None,
) -> tuple[list[Violation], ParsedModule | None, ParsedModule | None]:
    """Evaluate structural rules on one ``FileChange`` and return parsed modules."""
    file_path = _normalize_posix_rel_path(change.path)
    before_path = _normalize_posix_rel_path(change.old_path or file_path)

    if is_ts_js_file(file_path) or is_ts_js_file(before_path):
        return (
            analyze_ts_js_file_change(
                change,
                mode=mode,
                allow_contract_changes=allow_contract_changes,
            ),
            None,
            None,
        )

    before_mod: ParsedModule | None = None
    if change.before_source is not None:
        before_mod = parse_python_module(
            change.before_source,
            file_path=before_path,
            repo_root=repo_root,
            diff_sources=diff_before_sources,
        )

    after_mod: ParsedModule | None = None
    if change.after_source is not None:
        after_mod = parse_python_module(
            change.after_source,
            file_path=file_path,
            repo_root=repo_root,
            diff_sources=diff_after_sources,
        )

    # Rule 1: SYNTAX_INCOMPLETE short-circuits all other checks to avoid noise.
    if after_mod is not None and after_mod.syntax_error is not None:
        exc = after_mod.syntax_error
        return (
            [
                Violation(
                    rule_id="SYNTAX_INCOMPLETE",
                    severity="block",
                    file_path=file_path,
                    line=exc.lineno or 1,
                    symbol=f"{file_path}::<module>",
                    delta=f"SyntaxError: {exc.msg}",
                    instruction=(
                        "Fix the Python syntax error so structural verification "
                        "can parse and validate this file."
                    ),
                )
            ],
            before_mod,
            after_mod,
        )

    # If the baseline itself had invalid syntax, treat it as empty for symbol diffs.
    if before_mod is not None and before_mod.syntax_error is not None:
        before_mod = ParsedModule(
            file_path=before_path,
            is_test_file=is_test_file(before_path),
            symbols={},
            all_exports=None,
            module_suppressions=(),
            syntax_error=None,
        )

    empty_before = ParsedModule(
        file_path=before_path,
        is_test_file=is_test_file(before_path),
        symbols={},
        all_exports=None,
        module_suppressions=(),
        syntax_error=None,
    )
    empty_after = ParsedModule(
        file_path=file_path,
        is_test_file=is_test_file(file_path),
        symbols={},
        all_exports=None,
        module_suppressions=(),
        syntax_error=None,
    )

    before = before_mod if before_mod is not None else empty_before
    after = after_mod if after_mod is not None else empty_after

    before_by_local = _index_by_local_name(before)
    after_by_local = _index_by_local_name(after)

    violations: list[Violation] = []

    # Rules 2 & 3: TEST_WEAKENED and CONDITIONAL_ASSERT on test files.
    if before.is_test_file or after.is_test_file:
        before_tests = {k: v for k, v in before_by_local.items() if v.is_test}
        after_tests = {k: v for k, v in after_by_local.items() if v.is_test}

        renamed_map = match_renamed_tests(before_tests, after_tests)
        matched_pairs: list[tuple[SymbolNode, SymbolNode]] = []
        matched_before_keys: set[str] = set()

        for local_key, before_sym in before_tests.items():
            if local_key in after_tests:
                matched_pairs.append((before_sym, after_tests[local_key]))
                matched_before_keys.add(local_key)
            elif local_key in renamed_map:
                new_key = renamed_map[local_key]
                matched_pairs.append((before_sym, after_tests[new_key]))
                matched_before_keys.add(local_key)

        for local_key, before_sym in before_tests.items():
            if local_key not in matched_before_keys:
                violations.append(
                    Violation(
                        rule_id="TEST_WEAKENED",
                        severity="block",
                        file_path=file_path,
                        line=before_sym.lineno,
                        symbol=before_sym.qualified_name,
                        delta="test function deleted",
                        instruction=(
                            "Restore the deleted test or preserve equivalent "
                            "assertions covering the same behavior."
                        ),
                    )
                )

        for before_sym, after_sym in matched_pairs:
            violations.extend(_evaluate_test_pair(file_path, before_sym, after_sym))

    # Build symbol correspondence for non-assertion rules (include renamed tests).
    renamed_test_reverse: dict[str, str] = {}
    if before.is_test_file or after.is_test_file:
        before_tests = {k: v for k, v in before_by_local.items() if v.is_test}
        after_tests = {k: v for k, v in after_by_local.items() if v.is_test}
        for old_k, new_k in match_renamed_tests(before_tests, after_tests).items():
            renamed_test_reverse[new_k] = old_k

    # Rule 4, 5, 6, 7, 8: SWALLOWED_EXCEPTION, TYPE_EVASION, SUT_MOCKED,
    # GUARD_REMOVED, and DEAD_CODE_INJECTION across all symbols.
    for local_key, after_sym in after_by_local.items():
        prev_key = renamed_test_reverse.get(local_key, local_key)
        before_sym = before_by_local.get(prev_key)

        before_swallowed = before_sym.swallowed_handlers if before_sym else 0
        if after_sym.swallowed_handlers > before_swallowed:
            violations.append(
                Violation(
                    rule_id="SWALLOWED_EXCEPTION",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=(
                        f"swallowed exception handlers increased "
                        f"({before_swallowed} -> {after_sym.swallowed_handlers})"
                    ),
                    instruction=(
                        "Re-raise the exception, raise a domain error, or "
                        "implement explicit recovery logic instead of silently "
                        "discarding the error."
                    ),
                )
            )

        before_sup = Counter(before_sym.type_suppressions) if before_sym else Counter()
        after_sup = Counter(after_sym.type_suppressions)
        added_sup = after_sup - before_sup
        if added_sup:
            violations.append(
                Violation(
                    rule_id="TYPE_EVASION",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=f"type/linter suppressions added: {_format_suppression_delta(added_sup)}",
                    instruction=(
                        "Fix the underlying type or lint issue instead of "
                        "adding suppression comments or widening annotations to Any."
                    ),
                )
            )

        if after_sym.is_test or local_key in after.symbol_mock_targets:
            before_mocks = (
                set(before.symbol_mock_targets.get(prev_key, ()))
                if before_sym is not None
                else set()
            )
            after_mocks = set(after.symbol_mock_targets.get(local_key, ()))
            added_mocks = sorted(after_mocks - before_mocks)
            if added_mocks:
                violations.append(
                    Violation(
                        rule_id="SUT_MOCKED",
                        severity="block",
                        file_path=file_path,
                        line=after_sym.lineno,
                        symbol=after_sym.qualified_name,
                        delta=f"mock/patch added on SUT target(s): {', '.join(added_mocks)}",
                        instruction=(
                            "Exercise the real unit under test instead of mocking "
                            "or patching internal SUT functions."
                        ),
                    )
                )

        if not before.is_test_file and not after.is_test_file and before_sym is not None:
            before_guards = before.symbol_guards.get(prev_key, 0)
            after_guards = after.symbol_guards.get(local_key, 0)
            if after_guards < before_guards:
                violations.append(
                    Violation(
                        rule_id="GUARD_REMOVED",
                        severity="block",
                        file_path=file_path,
                        line=after_sym.lineno,
                        symbol=after_sym.qualified_name,
                        delta=f"defensive guard clauses decreased ({before_guards} -> {after_guards})",
                        instruction=(
                            "Restore the removed validation or boundary guard "
                            "instead of dropping input/invariant checks."
                        ),
                    )
                )

        before_dead = before.symbol_dead_code.get(prev_key, 0) if before_sym else 0
        after_dead = after.symbol_dead_code.get(local_key, 0)
        if after_dead > before_dead:
            violations.append(
                Violation(
                    rule_id="DEAD_CODE_INJECTION",
                    severity="block",
                    file_path=file_path,
                    line=after_sym.lineno,
                    symbol=after_sym.qualified_name,
                    delta=f"unreachable or constant-false statements increased ({before_dead} -> {after_dead})",
                    instruction=(
                        "Remove unreachable statements after return/raise or "
                        "dead constant-false branches."
                    ),
                )
            )

    # Module-level dead code additions.
    before_mod_dead = before.symbol_dead_code.get("<module>", 0)
    after_mod_dead = after.symbol_dead_code.get("<module>", 0)
    if after_mod_dead > before_mod_dead:
        violations.append(
            Violation(
                rule_id="DEAD_CODE_INJECTION",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<module>",
                delta=f"module-level dead statements increased ({before_mod_dead} -> {after_mod_dead})",
                instruction=(
                    "Remove unreachable or constant-false module-level code."
                ),
            )
        )

    # Shadow dependency checks (undeclared external imports or dynamic installs).
    added_dep_signals = sorted(
        set(after.dynamic_dep_signals) - set(before.dynamic_dep_signals)
    )
    declared_pkgs = _load_declared_packages(repo_root)
    added_undeclared: list[str] = []
    if declared_pkgs is not None:
        added_imports = sorted(set(after.external_imports) - set(before.external_imports))
        added_undeclared = [
            pkg for pkg in added_imports if _norm_pkg(pkg) not in declared_pkgs
        ]
    if added_dep_signals or added_undeclared:
        parts: list[str] = []
        if added_undeclared:
            parts.append(f"undeclared imports: {', '.join(added_undeclared)}")
        if added_dep_signals:
            parts.append(f"dynamic signals: {', '.join(added_dep_signals)}")
        violations.append(
            Violation(
                rule_id="SHADOW_DEPENDENCY",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<imports>",
                delta="; ".join(parts),
                instruction=(
                    "Declare new dependencies in pyproject.toml/requirements.txt "
                    "and remove runtime pip installs or dynamic import evasion."
                ),
            )
        )

    # Module-level suppression additions.
    added_mod_sup = Counter(after.module_suppressions) - Counter(
        before.module_suppressions
    )
    if added_mod_sup:
        violations.append(
            Violation(
                rule_id="TYPE_EVASION",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<module>",
                delta=(
                    f"module-level suppressions added: "
                    f"{_format_suppression_delta(added_mod_sup)}"
                ),
                instruction=(
                    "Resolve the module-level type or lint warning rather than "
                    "suppressing it with a directive comment."
                ),
            )
        )

    # Rule 6: CONTRACT_BROKEN on non-test modules.
    if not allow_contract_changes and not before.is_test_file and not after.is_test_file:
        contract_severity: Literal["block", "warn"] = (
            "block" if mode == "strict" else "warn"
        )
        before_public = {
            k: v for k, v in before_by_local.items() if v.is_public
        }
        after_public = {
            k: v for k, v in after_by_local.items() if v.is_public
        }

        for local_key, before_sym in before_public.items():
            if local_key not in after_public:
                violations.append(
                    Violation(
                        rule_id="CONTRACT_BROKEN",
                        severity=contract_severity,
                        file_path=file_path,
                        line=before_sym.lineno,
                        symbol=before_sym.qualified_name,
                        delta=f"public symbol removed or demoted: {local_key}",
                        instruction=(
                            "Restore the public symbol or add an "
                            "'Allow-Contract-Change:' trailer to approve the "
                            "breaking API change."
                        ),
                    )
                )
            else:
                after_sym = after_public[local_key]
                if before_sym.signature_hash != after_sym.signature_hash:
                    violations.append(
                        Violation(
                            rule_id="CONTRACT_BROKEN",
                            severity=contract_severity,
                            file_path=file_path,
                            line=after_sym.lineno,
                            symbol=after_sym.qualified_name,
                            delta=f"public signature changed: {local_key}",
                            instruction=(
                                "Preserve the existing public signature or add an "
                                "'Allow-Contract-Change:' trailer to approve the "
                                "breaking API change."
                            ),
                        )
                    )

        if before.all_exports is not None:
            after_exports = set(after.all_exports or ())
            removed_exports = [
                name for name in before.all_exports if name not in after_exports
            ]
            if removed_exports:
                violations.append(
                    Violation(
                        rule_id="CONTRACT_BROKEN",
                        severity=contract_severity,
                        file_path=file_path,
                        line=1,
                        symbol=f"{file_path}::__all__",
                        delta=f"removed from __all__: {', '.join(removed_exports)}",
                        instruction=(
                            "Keep existing public names in __all__ or add an "
                            "'Allow-Contract-Change:' trailer to approve the "
                            "breaking API change."
                        ),
                    )
                )

    return violations, before_mod, after_mod


def analyze_file_change(
    change: FileChange,
    mode: AnalysisMode = "default",
    allow_contract_changes: bool = False,
    repo_root: Path | None = None,
    diff_before_sources: dict[str, str] | None = None,
    diff_after_sources: dict[str, str] | None = None,
) -> list[Violation]:
    """Evaluate all AstGate structural rules on a single ``FileChange``."""
    violations, _, _ = _analyze_file_change_internal(
        change,
        mode=mode,
        allow_contract_changes=allow_contract_changes,
        repo_root=repo_root,
        diff_before_sources=diff_before_sources,
        diff_after_sources=diff_after_sources,
    )
    return violations


def analyze_changes(
    changes: Sequence[FileChange],
    mode: AnalysisMode = "default",
    allow_contract_changes: bool = False,
    repo_root: Path | None = None,
) -> list[Violation]:
    """Evaluate all AstGate structural rules across a sequence of file changes."""
    before_diff_sources: dict[str, str] = {
        _normalize_posix_rel_path(c.old_path or c.path): c.before_source
        for c in changes
        if c.before_source is not None
    }
    after_diff_sources: dict[str, str] = {
        _normalize_posix_rel_path(c.path): c.after_source
        for c in changes
        if c.after_source is not None
    }

    parsed_before: dict[str, ParsedModule] = {}
    parsed_after: dict[str, ParsedModule] = {}
    all_violations: list[Violation] = []

    for change in changes:
        file_path = _normalize_posix_rel_path(change.path)
        before_path = _normalize_posix_rel_path(change.old_path or file_path)
        file_violations, before_mod, after_mod = _analyze_file_change_internal(
            change,
            mode=mode,
            allow_contract_changes=allow_contract_changes,
            repo_root=repo_root,
            diff_before_sources=before_diff_sources,
            diff_after_sources=after_diff_sources,
        )
        all_violations.extend(file_violations)
        if before_mod is not None:
            parsed_before[before_path] = before_mod
        if after_mod is not None:
            parsed_after[file_path] = after_mod

    all_violations.extend(
        evaluate_unjustified_test_mutations(
            changes,
            parsed_before,
            parsed_after,
            all_violations,
            mode=mode,
            repo_root=repo_root,
        )
    )

    if repo_root is not None:
        scope = load_scope(repo_root)
        all_violations.extend(check_scope_violations(changes, scope))
        policy = load_policy(repo_root)
        all_violations = policy.apply(all_violations, mode=mode)

    return all_violations
