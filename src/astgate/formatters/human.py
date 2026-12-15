"""Human-readable terminal and Markdown formatters for AstGate output.

Formats check findings for interactive developer review (including documented
contract-change escape hatches for humans) and formats repository audit reports
in plain terminal text or Markdown.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from astgate.analysis.rules import AnalysisMode
from astgate.parser.ir import Violation

_CONTRACT_ESCAPE_NOTE = (
    "Escape: pass --allow-contract-changes locally or add an "
    "'Allow-Contract-Change: <reason>' trailer to the commit message or PR body."
)


def format_human(
    violations: Sequence[Violation],
    elapsed_ms: int,
    *,
    mode: AnalysisMode = "default",
    action: str | None = None,
) -> str:
    """Format structural check findings for human terminal readability."""
    has_block = any(v.severity == "block" for v in violations)
    count = len(violations)

    if count == 0:
        return f"ASTGATE [PASS] No structural violations found ({elapsed_ms} ms)"

    if mode == "shadow":
        status = "WARN"
        summary = f"{count} finding(s) in shadow mode"
    elif has_block:
        status = "BLOCK"
        summary = f"{count} violation(s) found"
        if action:
            summary = f"{summary} [{action}]"
    else:
        status = "WARN"
        summary = f"{count} warning(s) found"

    lines: list[str] = [f"ASTGATE [{status}] {summary} ({elapsed_ms} ms)"]

    for index, violation in enumerate(violations, start=1):
        sev_tag = "WARN" if mode == "shadow" else violation.severity.upper()
        lines.append(
            f"  {index}. [{sev_tag}] {violation.rule_id} "
            f"{violation.file_path}:{violation.line}"
        )
        lines.append(f"     Symbol: {violation.symbol}")
        lines.append(f"     Delta:  {violation.delta}")
        lines.append(f"     Action: {violation.instruction}")
        if violation.rule_id == "CONTRACT_BROKEN":
            lines.append(f"     {_CONTRACT_ESCAPE_NOTE}")

    return "\n".join(lines)


def _summarize_audit(
    violations: Sequence[Violation],
) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """Compute sorted rule distribution and top 5 files by alert count."""
    rule_counts = Counter(v.rule_id for v in violations)
    file_counts = Counter(v.file_path for v in violations)

    sorted_rules = sorted(
        rule_counts.items(), key=lambda item: (-item[1], item[0])
    )
    top_files = sorted(
        file_counts.items(), key=lambda item: (-item[1], item[0])
    )[:5]
    return sorted_rules, top_files


def format_audit_human(
    commits_analyzed: int,
    violations: Sequence[Violation],
    elapsed_ms: int,
) -> str:
    """Format historical repository audit metrics for terminal output."""
    total_alerts = len(violations)
    sorted_rules, top_files = _summarize_audit(violations)

    lines: list[str] = [
        f"ASTGATE AUDIT ({elapsed_ms} ms)",
        f"Commits analyzed: {commits_analyzed}",
        f"Total alerts:     {total_alerts}",
    ]

    lines.append("")
    lines.append("Rule distribution:")
    if sorted_rules:
        for rule_id, count in sorted_rules:
            lines.append(f"  - {rule_id}: {count}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Top 5 files with alerts:")
    if top_files:
        for index, (file_path, count) in enumerate(top_files, start=1):
            lines.append(f"  {index}. {file_path} ({count})")
    else:
        lines.append("  (none)")

    return "\n".join(lines)


def format_audit_markdown(
    commits_analyzed: int,
    violations: Sequence[Violation],
    elapsed_ms: int,
) -> str:
    """Format historical repository audit metrics as a Markdown report."""
    total_alerts = len(violations)
    sorted_rules, top_files = _summarize_audit(violations)

    lines: list[str] = [
        "# AstGate Audit Report",
        "",
        f"- **Commits analyzed:** {commits_analyzed}",
        f"- **Total alerts:** {total_alerts}",
        f"- **Elapsed:** {elapsed_ms} ms",
        "",
        "## Rule Distribution",
        "",
    ]

    if sorted_rules:
        lines.append("| Rule | Alerts |")
        lines.append("| --- | ---: |")
        for rule_id, count in sorted_rules:
            lines.append(f"| `{rule_id}` | {count} |")
    else:
        lines.append("No alerts detected.")

    lines.extend(["", "## Top 5 Files With Alerts", ""])
    if top_files:
        lines.append("| File | Alerts |")
        lines.append("| --- | ---: |")
        for file_path, count in top_files:
            lines.append(f"| `{file_path}` | {count} |")
    else:
        lines.append("No files triggered alerts.")

    return "\n".join(lines)
