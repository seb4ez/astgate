"""Command-line interface for AstGate structural verification and hooks.

Provides four subcommands:
- ``check``: Evaluate local working-tree or git-range diffs in shadow, default,
  or strict mode for human or agent consumption.
- ``audit``: Run a read-only structural audit across recent git history.
- ``init``: Idempotently wire Claude Code, Codex CLI, and GitHub Actions.
- ``hook``: Execute ``pre-tool`` and ``stop`` enforcement hooks following the
  Claude Code / Codex CLI exit-code protocol (exit ``2`` with compact JSON on
  ``stderr`` to block; exit ``0`` with empty output to allow).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any

from astgate.analysis.rules import AnalysisMode, analyze_changes
from astgate.formatters.agent import AgentDecision, format_agent_json
from astgate.formatters.human import (
    format_audit_human,
    format_audit_markdown,
    format_human,
)
from astgate.formatters.sarif import format_sarif
from astgate.git_diff import (
    get_audit_commit_diffs,
    get_file_changes,
    get_head_sha,
    get_repo_root,
    has_allow_contract_change_trailer,
)
from astgate.governance.circuit_breaker import CircuitBreaker
from astgate.governance.scope import clear_scope, load_scope, save_scope
from astgate.integrations.ci_templates import init_github_actions
from astgate.integrations.claude_code import (
    evaluate_pre_tool_payload,
    init_claude_code,
)
from astgate.integrations.codex_cli import init_codex_cli
from astgate.integrations.mcp_server import run_mcp_stdio
from astgate.parser.ir import Violation


def _elapsed_ms(start_time: float) -> int:
    """Compute non-negative elapsed wall-clock milliseconds."""
    return max(0, int((time.perf_counter() - start_time) * 1000))


def _read_stdin_json() -> dict[str, Any]:
    """Read a JSON object from ``sys.stdin`` safely without blocking on a TTY."""
    stdin = sys.stdin
    if stdin is None:
        return {}
    try:
        if stdin.isatty():
            return {}
        raw = stdin.read()
    except (OSError, ValueError):
        return {}

    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _run_check(args: argparse.Namespace) -> int:
    """Execute ``astgate check``."""
    start = time.perf_counter()
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1

    head_sha = get_head_sha(repo_root)
    mode: AnalysisMode = args.mode

    allow_local_override = bool(
        args.allow_contract_changes and args.format == "human"
    )
    allow_trailer = has_allow_contract_change_trailer(
        repo_root,
        base=args.base,
        target=args.target,
        pr_body=args.pr_body,
    )
    allow_contract_changes = allow_local_override or allow_trailer

    changes = get_file_changes(repo_root, base=args.base, target=args.target)
    violations = analyze_changes(
        changes,
        mode=mode,
        allow_contract_changes=allow_contract_changes,
        repo_root=repo_root,
    )

    if args.format == "human":
        CircuitBreaker(repo_root).reset(head_sha=head_sha)

    elapsed = _elapsed_ms(start)

    if args.format == "human":
        sys.stdout.write(format_human(violations, elapsed, mode=mode) + "\n")
    elif args.format == "sarif":
        sys.stdout.write(format_sarif(violations, mode=mode) + "\n")
    else:
        if mode == "shadow":
            decision: AgentDecision = "warn" if violations else "pass"
        elif any(v.severity == "block" for v in violations):
            decision = "block"
        elif violations:
            decision = "warn"
        else:
            decision = "pass"
        sys.stdout.write(
            format_agent_json(violations, elapsed, decision=decision) + "\n"
        )

    if mode == "shadow":
        return 0
    if any(v.severity == "block" for v in violations):
        return 1
    return 0


def _run_audit(args: argparse.Namespace) -> int:
    """Execute read-only ``astgate audit`` over recent commit history."""
    start = time.perf_counter()
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1

    commit_diffs = get_audit_commit_diffs(repo_root, commits=args.commits)
    all_violations: list[Violation] = []
    for _sha, changes in commit_diffs:
        all_violations.extend(
            analyze_changes(
                changes,
                mode="default",
                allow_contract_changes=False,
                repo_root=repo_root,
            )
        )

    elapsed = _elapsed_ms(start)
    if args.format == "markdown":
        output = format_audit_markdown(
            len(commit_diffs), all_violations, elapsed
        )
    else:
        output = format_audit_human(len(commit_diffs), all_violations, elapsed)

    sys.stdout.write(output + "\n")
    return 0


def _run_init(args: argparse.Namespace) -> int:
    """Execute idempotent ``astgate init`` for requested harness/CI targets."""
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1

    updated: list[Path] = []
    target = args.target

    if target in ("claude", "all"):
        updated.append(init_claude_code(repo_root))
    if target in ("codex", "all"):
        hooks_path, agents_md_path = init_codex_cli(repo_root)
        updated.extend([hooks_path, agents_md_path])
    if target in ("github", "all"):
        updated.append(init_github_actions(repo_root))

    for path in updated:
        try:
            display = path.relative_to(repo_root).as_posix()
        except ValueError:
            display = str(path)
        sys.stdout.write(f"Updated {display}\n")
    return 0


def _run_hook_pre_tool(_args: argparse.Namespace) -> int:
    """Execute ``astgate hook pre-tool`` following the exit-2/stderr protocol."""
    start = time.perf_counter()
    payload = _read_stdin_json()
    violation = evaluate_pre_tool_payload(payload)
    if violation is None:
        return 0

    elapsed = _elapsed_ms(start)
    output = format_agent_json(
        [violation],
        elapsed,
        action="FIX_REQUIRED",
        decision="block",
    )
    sys.stderr.write(output + "\n")
    return 2


def _run_hook_stop(_args: argparse.Namespace) -> int:
    """Execute ``astgate hook stop`` with circuit-breaker recursion guard."""
    start = time.perf_counter()
    payload = _read_stdin_json()

    try:
        repo_root = get_repo_root()
    except RuntimeError:
        return 0

    head_sha = get_head_sha(repo_root)
    breaker = CircuitBreaker(repo_root)

    if bool(payload.get("stop_hook_active")) and breaker.is_escalated(head_sha):
        sys.stderr.write(
            "AstGate escalation active: retry limit exceeded. "
            "Stop automated edits and ask a human to review.\n"
        )
        return 0

    changes = get_file_changes(repo_root, base="HEAD", target=None)
    violations = analyze_changes(
        changes,
        mode="default",
        allow_contract_changes=False,
        repo_root=repo_root,
    )
    tracked, action = breaker.record_violations(violations, head_sha)
    blocking = [v for v in tracked if v.severity == "block"]

    if not blocking:
        return 0

    elapsed = _elapsed_ms(start)
    output = format_agent_json(
        blocking,
        elapsed,
        action=action,
        decision="block",
    )
    sys.stderr.write(output + "\n")
    return 2


def _run_scope_set(args: argparse.Namespace) -> int:
    """Persist allowed task paths in ``.astgate/scope.json``."""
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1
    path = save_scope(repo_root, args.paths, enforcement=args.enforcement)
    try:
        display = path.relative_to(repo_root).as_posix()
    except ValueError:
        display = str(path)
    sys.stdout.write(f"Updated {display} ({len(args.paths)} pattern(s))\n")
    return 0


def _run_scope_show(_args: argparse.Namespace) -> int:
    """Print the active ``.astgate/scope.json`` configuration."""
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1
    scope = load_scope(repo_root)
    if scope is None:
        sys.stdout.write("No active scope configured.\n")
        return 0
    payload = {
        "allowed_paths": list(scope.allowed_paths),
        "enforcement": scope.enforcement,
    }
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    return 0


def _run_scope_clear(_args: argparse.Namespace) -> int:
    """Remove ``.astgate/scope.json`` if present."""
    try:
        repo_root = get_repo_root()
    except RuntimeError as exc:
        sys.stderr.write(f"astgate: {exc}\n")
        return 1
    removed = clear_scope(repo_root)
    sys.stdout.write("Cleared scope.\n" if removed else "No active scope configured.\n")
    return 0


def _run_mcp(args: argparse.Namespace) -> int:
    """Run the stdio MCP JSON-RPC 2.0 server."""
    repo_hint = Path(args.repo).resolve() if args.repo else None
    return run_mcp_stdio(repo_hint=repo_hint)


def _build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ``astgate`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="astgate",
        description="AST and token-stream structural gate for Python and TS/JS repositories.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Analyze local working-tree changes or a git revision range.",
    )
    check_parser.add_argument(
        "--mode",
        choices=("shadow", "default", "strict"),
        default="default",
        help="Enforcement mode (default: default).",
    )
    check_parser.add_argument(
        "--format",
        choices=("human", "agent", "sarif"),
        default="human",
        help="Output format (default: human).",
    )
    check_parser.add_argument(
        "--base",
        default="HEAD",
        help="Base git revision (default: HEAD).",
    )
    check_parser.add_argument(
        "--target",
        default=None,
        help="Optional target git revision for git-to-git CI comparison.",
    )
    check_parser.add_argument(
        "--pr-body",
        default=None,
        help="Optional pull request body text to inspect for contract trailers.",
    )
    check_parser.add_argument(
        "--allow-contract-changes",
        action="store_true",
        help="Allow breaking public API changes during local human runs.",
    )
    check_parser.set_defaults(handler=_run_check)

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run a read-only structural audit across recent commits.",
    )
    audit_parser.add_argument(
        "--commits",
        type=int,
        default=50,
        help="Maximum number of recent commits to inspect (default: 50).",
    )
    audit_parser.add_argument(
        "--format",
        choices=("human", "markdown"),
        default="human",
        help="Report format (default: human).",
    )
    audit_parser.set_defaults(handler=_run_audit)

    init_parser = subparsers.add_parser(
        "init",
        help="Idempotently configure agent harness hooks and CI workflows.",
    )
    init_parser.add_argument(
        "--target",
        choices=("claude", "codex", "github", "all"),
        required=True,
        help="Integration target to initialize.",
    )
    init_parser.set_defaults(handler=_run_init)

    hook_parser = subparsers.add_parser(
        "hook",
        help="Internal entrypoints invoked by Claude Code and Codex CLI hooks.",
    )
    hook_subparsers = hook_parser.add_subparsers(
        dest="hook_command", required=True
    )

    pre_tool_parser = hook_subparsers.add_parser(
        "pre-tool",
        help="Evaluate a PreToolUse hook payload from stdin.",
    )
    pre_tool_parser.add_argument(
        "--harness",
        choices=("claude", "codex"),
        required=True,
        help="Calling harness identifier.",
    )
    pre_tool_parser.set_defaults(handler=_run_hook_pre_tool)

    stop_parser = hook_subparsers.add_parser(
        "stop",
        help="Evaluate workspace structural integrity on Stop/SubagentStop.",
    )
    stop_parser.add_argument(
        "--harness",
        choices=("claude", "codex"),
        required=True,
        help="Calling harness identifier.",
    )
    stop_parser.add_argument(
        "--subagent",
        action="store_true",
        help="Indicate invocation from a SubagentStop hook.",
    )
    stop_parser.set_defaults(handler=_run_hook_stop)

    scope_parser = subparsers.add_parser(
        "scope",
        help="Manage allowed file-path scope in .astgate/scope.json.",
    )
    scope_subparsers = scope_parser.add_subparsers(dest="scope_command", required=True)

    scope_set = scope_subparsers.add_parser("set", help="Set allowed path patterns.")
    scope_set.add_argument("paths", nargs="+", help="Allowed POSIX path glob(s).")
    scope_set.add_argument(
        "--enforcement",
        choices=("block", "warn"),
        default="block",
        help="Violation severity for out-of-scope edits (default: block).",
    )
    scope_set.set_defaults(handler=_run_scope_set)

    scope_show = scope_subparsers.add_parser("show", help="Show active scope.")
    scope_show.set_defaults(handler=_run_scope_show)

    scope_clear = scope_subparsers.add_parser("clear", help="Clear active scope.")
    scope_clear.set_defaults(handler=_run_scope_clear)

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Run a stdlib stdio MCP JSON-RPC 2.0 server for coding agents.",
    )
    mcp_parser.add_argument(
        "--repo",
        default=None,
        help="Optional repository path hint (default: current directory).",
    )
    mcp_parser.set_defaults(handler=_run_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the AstGate CLI and return a POSIX exit status code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
