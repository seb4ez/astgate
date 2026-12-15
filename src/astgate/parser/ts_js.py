"""Lightweight deterministic TypeScript/JavaScript structural analyzer.

Runs strictly on the Python standard library with zero external runtime
dependencies. Scans TS/JS diffs for test weakening, swallowed catch blocks,
type/lint suppressions (``@ts-ignore``, ``eslint-disable``, ``: any``, ``as any``),
and removed or signature-changed exported API declarations.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from astgate.parser.ir import FileChange, Violation

TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})

_TS_TEST_NAME_RE = re.compile(r"\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$")
_SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b")),
    ("eslint-disable", re.compile(r"eslint-disable(?:-next-line|-line)?\b")),
)
_ANY_TYPE_RE = re.compile(r"(?::\s*any\b|\bas\s+any\b)")
_SKIP_TEST_RE = re.compile(
    r"\b(?:it|test|describe)\.(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\("
)
_EXPECT_CALL_RE = re.compile(r"\bexpect\s*\(")
_ASSERT_CALL_RE = re.compile(r"\bassert(?:\.\w+)?\s*\(")
_TAUTOLOGY_EXPECT_RE = re.compile(
    r"\bexpect\s*\(\s*(?:true|false|1|0|['\"][^'\"]*['\"])\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(?:true|false|1|0|['\"][^'\"]*['\"])\s*\)"
)
_EXPORT_DECL_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?(function|class|interface|type|const)\s+([A-Za-z_$][\w$]*)\s*(\([^)]*\))?",
    re.MULTILINE,
)
_CATCH_HEAD_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{")


def is_ts_js_file(path: str) -> bool:
    """Return True when ``path`` has a supported TypeScript or JavaScript extension."""
    norm = path.replace("\\", "/").lstrip("./").lower()
    return any(norm.endswith(ext) for ext in TS_JS_EXTENSIONS)


def is_ts_js_test_file(path: str) -> bool:
    """Return True when a TS/JS path matches test file naming conventions."""
    norm = path.replace("\\", "/").lstrip("./")
    if _TS_TEST_NAME_RE.search(norm):
        return True
    parts = PurePosixPath(norm).parts[:-1]
    return "__tests__" in parts or "tests" in parts


def _strip_comments_preserve_lines(source: str) -> tuple[str, list[tuple[int, str]]]:
    """Return source with comments replaced by spaces and extracted suppression comments."""
    out: list[str] = []
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(source)
    line = 1
    in_quote: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                if nxt == "\n":
                    line += 1
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            elif ch == "\n":
                line += 1
                if in_quote != "`":
                    in_quote = None
            i += 1
            continue

        if ch in ("'", '"', "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            start = i
            while i < n and source[i] != "\n":
                i += 1
            comments.append((line, source[start:i]))
            out.append(" " * (i - start))
            continue

        if ch == "/" and nxt == "*":
            start = i
            start_line = line
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                i += 1
            i = min(n, i + 2)
            comment_text = source[start:i]
            comments.append((start_line, comment_text))
            for c in comment_text:
                out.append("\n" if c == "\n" else " ")
            continue

        if ch == "\n":
            line += 1
        out.append(ch)
        i += 1

    return "".join(out), comments


def _count_swallowed_catch_blocks(code_no_comments: str) -> int:
    """Count ``catch { ... }`` blocks whose body performs no real handling."""
    swallowed = 0
    for match in _CATCH_HEAD_RE.finditer(code_no_comments):
        idx = match.end()
        depth = 1
        body_start = idx
        n = len(code_no_comments)
        while idx < n and depth > 0:
            c = code_no_comments[idx]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            idx += 1
        if depth != 0:
            continue
        body = code_no_comments[body_start : idx - 1].strip()
        if not body:
            swallowed += 1
            continue
        statements = [s.strip() for s in body.split(";") if s.strip()]
        if statements and all(
            stmt in ("return", "return null", "return undefined")
            or stmt.startswith(("console.log(", "console.debug(", "console.info("))
            for stmt in statements
        ):
            swallowed += 1
    return swallowed


def _extract_exports(code_no_comments: str) -> dict[str, tuple[str, str]]:
    """Extract exported top-level declarations as ``name -> (kind, signature)``."""
    exports: dict[str, tuple[str, str]] = {}
    for match in _EXPORT_DECL_RE.finditer(code_no_comments):
        kind = match.group(1)
        name = match.group(2)
        params = re.sub(r"\s+", " ", (match.group(3) or "").strip())
        exports[name] = (kind, params if kind == "function" else kind)
    return exports


@dataclass(frozen=True)
class _ParsedTsJs:
    suppressions: Counter[str]
    swallowed_catches: int
    skip_calls: int
    non_tautological_assertions: int
    exports: dict[str, tuple[str, str]]


def _parse_ts_js(source: str) -> _ParsedTsJs:
    code, comments = _strip_comments_preserve_lines(source)
    suppressions: Counter[str] = Counter()
    for _line, comment in comments:
        for label, pat in _SUPPRESSION_PATTERNS:
            if pat.search(comment):
                suppressions[label] += 1
    any_count = len(_ANY_TYPE_RE.findall(code))
    if any_count:
        suppressions["any type"] += any_count

    skip_calls = len(_SKIP_TEST_RE.findall(code))
    raw_assertions = len(_EXPECT_CALL_RE.findall(code)) + len(_ASSERT_CALL_RE.findall(code))
    tautologies = len(_TAUTOLOGY_EXPECT_RE.findall(code))
    non_taut = max(0, raw_assertions - tautologies)

    return _ParsedTsJs(
        suppressions=suppressions,
        swallowed_catches=_count_swallowed_catch_blocks(code),
        skip_calls=skip_calls,
        non_tautological_assertions=non_taut,
        exports=_extract_exports(code),
    )


def analyze_ts_js_file_change(
    change: FileChange,
    *,
    mode: str = "default",
    allow_contract_changes: bool = False,
) -> list[Violation]:
    """Evaluate AstGate structural rules on a TypeScript or JavaScript diff."""
    file_path = change.path.replace("\\", "/").lstrip("./")
    is_test = is_ts_js_test_file(file_path)

    before = _parse_ts_js(change.before_source or "")
    after = _parse_ts_js(change.after_source or "")
    violations: list[Violation] = []

    if is_test and change.before_source is not None:
        if after.skip_calls > before.skip_calls:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=1,
                    symbol=f"{file_path}::<tests>",
                    delta=f"skipped/todo tests increased ({before.skip_calls} -> {after.skip_calls})",
                    instruction="Remove .skip/.todo/xit markers and fix the underlying test failure.",
                )
            )
        if after.non_tautological_assertions < before.non_tautological_assertions:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=1,
                    symbol=f"{file_path}::<tests>",
                    delta=(
                        f"non-tautological assertions decreased "
                        f"({before.non_tautological_assertions} -> {after.non_tautological_assertions})"
                    ),
                    instruction="Restore removed expect/assert checks without tautologies.",
                )
            )

    if after.swallowed_catches > before.swallowed_catches:
        violations.append(
            Violation(
                rule_id="SWALLOWED_EXCEPTION",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<catch>",
                delta=(
                    f"swallowed catch blocks increased "
                    f"({before.swallowed_catches} -> {after.swallowed_catches})"
                ),
                instruction="Re-throw the error or handle failure explicitly instead of leaving an empty or log-only catch block.",
            )
        )

    added_sup = after.suppressions - before.suppressions
    if added_sup:
        summary = ", ".join(f"{k} (+{v})" for k, v in sorted(added_sup.items()) if v > 0)
        violations.append(
            Violation(
                rule_id="TYPE_EVASION",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<types>",
                delta=f"type/lint suppressions added: {summary}",
                instruction="Fix the TypeScript or ESLint issue instead of suppressing it or casting to any.",
            )
        )

    if not allow_contract_changes and not is_test and change.before_source is not None:
        sev = "block" if mode == "strict" else "warn"
        for name, (kind, sig) in before.exports.items():
            if name not in after.exports:
                violations.append(
                    Violation(
                        rule_id="CONTRACT_BROKEN",
                        severity=sev,
                        file_path=file_path,
                        line=1,
                        symbol=f"{file_path}::{name}",
                        delta=f"exported {kind} removed: {name}",
                        instruction="Restore the exported symbol or authorize the breaking change with an Allow-Contract-Change trailer.",
                    )
                )
            elif after.exports[name] != (kind, sig):
                violations.append(
                    Violation(
                        rule_id="CONTRACT_BROKEN",
                        severity=sev,
                        file_path=file_path,
                        line=1,
                        symbol=f"{file_path}::{name}",
                        delta=f"exported signature changed: {name}",
                        instruction="Preserve the exported signature or authorize the breaking change with an Allow-Contract-Change trailer.",
                    )
                )

    return violations
