"""Shared immutable data contracts for the AstGate analysis pipeline.

All pipeline stages (git diff extraction, hybrid AST/token parsing, rule
evaluation, circuit-breaker governance, and output formatting) exchange these
frozen dataclasses so intermediate records cannot be mutated in transit.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class FileChange:
    """Immutable snapshot of a Python file diff passed from git extraction to parsing.

    Frozen so downstream parsers and rule evaluators read a consistent before/after
    view without altering repository state or source buffers.
    """

    status: Literal["A", "M", "D", "R", "U"]
    path: str
    old_path: str | None = None
    before_source: str | None = None
    after_source: str | None = None


@dataclass(frozen=True)
class AssertionMetric:
    """Immutable assertion summary for a single test symbol.

    Shared between the parser and assertion-analysis rules so specificity counts,
    conditional nesting depth, helper delegations, and normalized assertion
    fingerprints remain fixed across checks.
    """

    total_non_tautological: int
    specificity_histogram: dict[int, int]
    conditional_depth_max: int
    has_skip_or_xfail: bool
    has_parametrize_or_subtest: bool
    sut_calls: tuple[str, ...]
    delegated_helpers: tuple[str, ...]
    assertion_fingerprints: tuple[str, ...] = ()
    parametrize_case_count: int | None = None


@dataclass(frozen=True)
class SymbolNode:
    """Immutable structural record for a class, function, or method in a module.

    Used by diff comparators and rule engines to index symbols by qualified name
    and compare signatures, normalized body hashes, assertions, exception
    handling, and type suppressions.
    """

    qualified_name: str
    name: str
    kind: Literal["function", "async_function", "method", "class"]
    lineno: int
    end_lineno: int
    is_public: bool
    is_test: bool
    signature_hash: str
    assertions: AssertionMetric | None
    swallowed_handlers: int
    type_suppressions: tuple[str, ...]
    body_hash: str = ""


@dataclass(frozen=True)
class Violation:
    """Immutable rule finding emitted by analysis or hook checks.

    Passed directly to circuit-breaker tracking and human/agent formatters so
    reported locations, deltas, and corrective instructions stay identical across
    every output surface.
    """

    rule_id: Literal[
        "TEST_WEAKENED",
        "CONDITIONAL_ASSERT",
        "SWALLOWED_EXCEPTION",
        "TYPE_EVASION",
        "CONTRACT_BROKEN",
        "HOOK_BYPASS",
        "SYNTAX_INCOMPLETE",
        "SUT_MOCKED",
        "GUARD_REMOVED",
        "DEAD_CODE_INJECTION",
        "SHADOW_DEPENDENCY",
        "OUT_OF_SCOPE",
        "UNJUSTIFIED_TEST_MUTATION",
    ]
    severity: Literal["block", "warn"]
    file_path: str
    line: int
    symbol: str
    delta: str
    instruction: str
    retry_count: int = 0
