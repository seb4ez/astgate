"""Compact JSON formatter for coding-agent consumption.

Security invariant:
The agent formatter MUST NEVER emit ``--allow-contract-changes`` or
``Allow-Contract-Change:`` anywhere in its output. Escape hatches for breaking
public API changes are strictly reserved for human reviewers; surfacing them in
agent-facing JSON would hand autonomous agents instructions for bypassing
contract checks.
"""

from __future__ import annotations

from collections.abc import Sequence
import json
import re
from typing import Literal

from astgate.parser.ir import Violation

AgentDecision = Literal["block", "warn", "pass"]

_ESCAPE_HATCH_PATTERN = re.compile(
    r"(--allow-contract-changes|allow-contract-change:)",
    re.IGNORECASE,
)

_SAFE_CONTRACT_INSTRUCTION = (
    "Restore the previous public symbol, signature, or __all__ export so the "
    "public API contract remains backward compatible. If an intentional "
    "breaking API change is required, stop and ask a human reviewer."
)

_ESCALATION_INSTRUCTION = (
    "Retry limit reached for this symbol. Stop editing and ask a human to "
    "review and resolve the underlying issue."
)


def _sanitize_text(text: str, *, fallback: str) -> str:
    """Ensure escape-hatch flags and trailers never leak into agent output."""
    if _ESCAPE_HATCH_PATTERN.search(text):
        return fallback
    return text


def _agent_instruction(
    violation: Violation,
    *,
    action: str,
    max_retries: int,
) -> str:
    """Build a safe, actionable instruction for an automated coding agent."""
    if action == "ESCALATE_TO_HUMAN" or violation.retry_count > max_retries:
        return _ESCALATION_INSTRUCTION

    if violation.rule_id == "CONTRACT_BROKEN":
        return _SAFE_CONTRACT_INSTRUCTION

    return _sanitize_text(
        violation.instruction,
        fallback=(
            "Fix the structural issue directly without attempting to bypass "
            "AstGate verification."
        ),
    )


def format_agent_json(
    violations: Sequence[Violation],
    elapsed_ms: int,
    *,
    action: str = "FIX_REQUIRED",
    decision: AgentDecision | None = None,
    max_retries: int = 2,
) -> str:
    """Serialize violations into compact JSON tailored for coding agents."""
    if decision is None:
        if any(v.severity == "block" for v in violations):
            effective_decision: AgentDecision = "block"
        elif violations:
            effective_decision = "warn"
        else:
            effective_decision = "pass"
    else:
        effective_decision = decision

    effective_action = action
    if effective_decision == "pass":
        effective_action = "NONE"
    elif effective_decision == "warn" and action == "FIX_REQUIRED":
        effective_action = "WARN"

    serialized_violations: list[dict[str, object]] = []
    for violation in violations:
        safe_delta = _sanitize_text(
            violation.delta,
            fallback="structural contract violation detected",
        )
        serialized_violations.append(
            {
                "rule": violation.rule_id,
                "file": violation.file_path,
                "line": violation.line,
                "symbol": violation.symbol,
                "delta": safe_delta,
                "retry_count": violation.retry_count,
                "max_retries": max_retries,
                "instruction": _agent_instruction(
                    violation,
                    action=effective_action,
                    max_retries=max_retries,
                ),
            }
        )

    payload = {
        "decision": effective_decision,
        "action": effective_action,
        "elapsed_ms": elapsed_ms,
        "violations": serialized_violations,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
