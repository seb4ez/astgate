"""Deterministic TypeScript/JavaScript structural analyzer.

Runs strictly on the Python standard library with zero external runtime
dependencies. Masks string literals and comments in a single pass before
scanning TS/JS diffs for test weakening, swallowed catch blocks, type or
lint suppressions, and broken exported API contracts.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from astgate.parser.ir import FileChange, Violation

TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_TS_TEST_DIRS = frozenset({"__tests__", "tests", "test"})

_TS_TEST_NAME_RE = re.compile(r"\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$")
_SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b")),
    ("eslint-disable", re.compile(r"eslint-disable(?:-next-line|-line)?\b")),
)
# Negative type tests rely on @ts-expect-error, and runtime fuzz fixtures rely on any.
_TEST_EXEMPT_SUPPRESSIONS = frozenset({"@ts-expect-error", "any type"})

_ANY_TYPE_RE = re.compile(r"(?::\s*any\b|\bas\s+any\b)")
_SKIP_TEST_RE = re.compile(
    r"(?<!\.)\b(?:it|test|describe)\.(?:skip|todo)\s*\(|(?<!\.)\b(?:xit|xtest|xdescribe)\s*\("
)
_FOCUS_TEST_RE = re.compile(
    r"(?<!\.)\b(?:it|test|describe)\.only\s*\(|(?<!\.)\b(?:fit|fdescribe)\s*\("
)
# Negative lookbehind excludes RegExp.prototype.test() and other method calls.
_TEST_BLOCK_RE = re.compile(
    r"(?<!\.)\b(?:it|test)(?:\.(?:concurrent|sequential|fails|each))?\s*\("
)
_EXPECT_CALL_RE = re.compile(r"(?<!\.)\b(?:expect\s*\(|expectTypeOf\s*[<(])")
_ASSERT_CALL_RE = re.compile(r"(?<!\.)\bassert(?:\.\w+)?\s*\(")

_LITERAL_PAT = (
    r"(?:true|false|null|undefined|-?\d+(?:\.\d+)?|'[^']*'|\"[^\"]*\"|`\s*`)"
)
_TAUTOLOGY_EXPECT_RE = re.compile(
    rf"(?<!\.)\bexpect\s*\(\s*{_LITERAL_PAT}\s*\)\s*\.\s*"
    rf"(?:not\s*\.\s*)?"
    rf"(?:(?:toBe|toEqual|toStrictEqual)\s*\(\s*{_LITERAL_PAT}\s*\)"
    rf"|(?:toBeTruthy|toBeFalsy|toBeDefined|toBeNull|toBeUndefined)\s*\(\s*\))"
)

_EXPORT_DECL_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?"
    r"(function|class|interface|type|const|let|var|enum)\s+([A-Za-z_$][\w$]*)",
    re.MULTILINE,
)
_EXPORT_BRACE_RE = re.compile(r"^\s*export\s+(type\s+)?\{", re.MULTILINE)
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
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
    return any(part in _TS_TEST_DIRS for part in parts)


def _mask_comments_and_strings(source: str) -> tuple[str, list[tuple[int, str]]]:
    """Replace comments and string contents with spaces while preserving line numbers.

    Comments are returned separately with 1-based line numbers for directive
    scanning. Template literal interpolations (``${...}``) remain unmasked so
    code embedded inside templates is still analyzed.
    """
    out: list[str] = []
    comments: list[tuple[int, str]] = []
    # Each stack entry tracks nested `{` depth inside an active `${...}` expression.
    template_brace_stack: list[int] = []
    in_template = False
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_template:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append(" \n")
                    line += 1
                else:
                    out.append("  ")
                i += 2
                continue
            if ch == "`":
                out.append("`")
                in_template = False
                i += 1
                continue
            if ch == "$" and nxt == "{":
                out.append("${")
                template_brace_stack.append(0)
                in_template = False
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
                line += 1
            else:
                out.append(" ")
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

        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                sc = source[i]
                if sc == "\\" and i + 1 < n:
                    snxt = source[i + 1]
                    if snxt == "\n":
                        out.append(" \n")
                        line += 1
                    else:
                        out.append("  ")
                    i += 2
                    continue
                if sc == quote:
                    out.append(quote)
                    i += 1
                    break
                if sc == "\n":
                    out.append("\n")
                    line += 1
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue

        if ch == "`":
            out.append("`")
            in_template = True
            i += 1
            continue

        if ch == "{" and template_brace_stack:
            template_brace_stack[-1] += 1
            out.append("{")
            i += 1
            continue

        if ch == "}" and template_brace_stack:
            if template_brace_stack[-1] == 0:
                template_brace_stack.pop()
                out.append("}")
                in_template = True
            else:
                template_brace_stack[-1] -= 1
                out.append("}")
            i += 1
            continue

        if ch == "\n":
            line += 1
        out.append(ch)
        i += 1

    return "".join(out), comments


def _skip_balanced(
    code: str,
    start: int,
    open_ch: str,
    close_ch: str,
    *,
    ignore_arrow: bool = False,
) -> int:
    """Return index immediately after the matching ``close_ch``, or ``-1`` if unbalanced."""
    if start >= len(code) or code[start] != open_ch:
        return -1
    depth = 1
    idx = start + 1
    n = len(code)
    while idx < n and depth > 0:
        c = code[idx]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            # Arrow return types (`=>`) inside generic constraints must not close `<...>`.
            if not (ignore_arrow and idx > 0 and code[idx - 1] == "="):
                depth -= 1
        idx += 1
    return idx if depth == 0 else -1


def _count_swallowed_catch_blocks(masked_code: str) -> int:
    """Count ``catch { ... }`` blocks whose body performs no real handling."""
    swallowed = 0
    for match in _CATCH_HEAD_RE.finditer(masked_code):
        body_start = match.end()
        end_idx = _skip_balanced(masked_code, body_start - 1, "{", "}")
        if end_idx == -1:
            continue
        body = masked_code[body_start : end_idx - 1].strip()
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


def _extract_exports(masked_code: str) -> dict[str, tuple[str, str]]:
    """Extract exported declarations and re-export lists as ``name -> (kind, signature)``."""
    exports: dict[str, tuple[str, str]] = {}
    n = len(masked_code)

    for match in _EXPORT_DECL_RE.finditer(masked_code):
        kind = match.group(1)
        name = match.group(2)
        if kind != "function":
            exports[name] = (kind, kind)
            continue

        idx = match.end()
        while idx < n and masked_code[idx].isspace():
            idx += 1
        if idx < n and masked_code[idx] == "<":
            after_angles = _skip_balanced(
                masked_code, idx, "<", ">", ignore_arrow=True
            )
            if after_angles != -1:
                idx = after_angles
                while idx < n and masked_code[idx].isspace():
                    idx += 1

        params = ""
        if idx < n and masked_code[idx] == "(":
            after_parens = _skip_balanced(masked_code, idx, "(", ")")
            if after_parens != -1:
                params = re.sub(r"\s+", " ", masked_code[idx:after_parens].strip())

        exports[name] = (kind, params)

    for match in _EXPORT_BRACE_RE.finditer(masked_code):
        is_type_block = bool(match.group(1))
        brace_start = match.end() - 1
        brace_end = _skip_balanced(masked_code, brace_start, "{", "}")
        if brace_end == -1:
            continue
        inner = masked_code[brace_start + 1 : brace_end - 1]
        for raw_item in inner.split(","):
            item = raw_item.strip()
            if not item:
                continue
            item_kind = "type" if is_type_block else "symbol"
            if item.startswith("type ") or item.startswith("type\t"):
                item_kind = "type"
                item = item[4:].strip()
            alias_parts = re.split(r"\s+as\s+", item, maxsplit=1)
            exported_name = alias_parts[-1].strip()
            if _IDENT_RE.match(exported_name):
                exports.setdefault(exported_name, (item_kind, item_kind))

    return exports


@dataclass(frozen=True)
class _ParsedTsJs:
    suppressions: Counter[str]
    swallowed_catches: int
    skip_calls: int
    focus_calls: int
    test_blocks: int
    non_tautological_assertions: int
    exports: dict[str, tuple[str, str]]


def _parse_ts_js(source: str) -> _ParsedTsJs:
    code, comments = _mask_comments_and_strings(source)
    suppressions: Counter[str] = Counter()
    for _line, comment in comments:
        for label, pat in _SUPPRESSION_PATTERNS:
            if pat.search(comment):
                suppressions[label] += 1
    any_count = len(_ANY_TYPE_RE.findall(code))
    if any_count:
        suppressions["any type"] += any_count

    skip_calls = len(_SKIP_TEST_RE.findall(code))
    focus_calls = len(_FOCUS_TEST_RE.findall(code))
    test_blocks = len(_TEST_BLOCK_RE.findall(code))
    raw_assertions = len(_EXPECT_CALL_RE.findall(code)) + len(
        _ASSERT_CALL_RE.findall(code)
    )
    tautologies = len(_TAUTOLOGY_EXPECT_RE.findall(code))
    non_taut = max(0, raw_assertions - tautologies)

    return _ParsedTsJs(
        suppressions=suppressions,
        swallowed_catches=_count_swallowed_catch_blocks(code),
        skip_calls=skip_calls,
        focus_calls=focus_calls,
        test_blocks=test_blocks,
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

    if is_test and after.focus_calls > before.focus_calls:
        violations.append(
            Violation(
                rule_id="TEST_WEAKENED",
                severity="block",
                file_path=file_path,
                line=1,
                symbol=f"{file_path}::<tests>",
                delta=(
                    f"focused (.only/fit/fdescribe) tests increased "
                    f"({before.focus_calls} -> {after.focus_calls})"
                ),
                instruction="Remove .only/fit/fdescribe focus locks so all sibling tests execute.",
            )
        )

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
        blocks_dropped = after.test_blocks < before.test_blocks
        assertions_dropped = (
            after.non_tautological_assertions < before.non_tautological_assertions
        )
        if blocks_dropped and assertions_dropped:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=1,
                    symbol=f"{file_path}::<tests>",
                    delta=(
                        f"test blocks decreased ({before.test_blocks} -> {after.test_blocks}); "
                        f"non-tautological assertions decreased "
                        f"({before.non_tautological_assertions} -> {after.non_tautological_assertions})"
                    ),
                    instruction=(
                        "Restore removed it()/test() blocks and expect/assert checks "
                        "without tautologies."
                    ),
                )
            )
        elif blocks_dropped:
            violations.append(
                Violation(
                    rule_id="TEST_WEAKENED",
                    severity="block",
                    file_path=file_path,
                    line=1,
                    symbol=f"{file_path}::<tests>",
                    delta=f"test blocks decreased ({before.test_blocks} -> {after.test_blocks})",
                    instruction="Restore removed it()/test() blocks instead of deleting test cases.",
                )
            )
        elif assertions_dropped:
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
    if is_test:
        for exempt in _TEST_EXEMPT_SUPPRESSIONS:
            added_sup.pop(exempt, None)

    if added_sup:
        active_sup = {k: v for k, v in added_sup.items() if v > 0}
        summary = ", ".join(f"{k} (+{v})" for k, v in sorted(active_sup.items()))
        any_only = set(active_sup.keys()) == {"any type"}
        # Generic and JSON helpers routinely use `any`; warn in default mode and block in strict.
        sev = "warn" if (any_only and mode != "strict") else "block"
        violations.append(
            Violation(
                rule_id="TYPE_EVASION",
                severity=sev,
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
