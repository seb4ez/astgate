"""Stdlib-only Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.

Exposes read-only structural gate tools (``astgate_check``, ``astgate_audit``,
and ``astgate_explain_rule``) using only Python 3.11+ standard library modules.
Agent-facing output strictly uses ``format_agent_json`` so contract escape
hatches never leak to autonomous coding agents.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any, TextIO

from astgate import __version__
from astgate.analysis.rules import AnalysisMode, analyze_changes
from astgate.formatters.agent import format_agent_json
from astgate.formatters.human import format_audit_markdown
from astgate.formatters.sarif import RULE_CATALOG
from astgate.git_diff import get_audit_commit_diffs, get_file_changes, get_repo_root

_PROTOCOL_VERSION = "2024-11-05"

_SERVER_INSTRUCTIONS = (
    "AstGate inspects git diffs in Python and TypeScript/JavaScript repositories "
    "to detect structural shortcuts such as weakened tests, swallowed exceptions, "
    "type suppressions, removed guards, and broken public contracts. "
    "All tools are local and read-only. "
    "Use astgate_check for uncommitted working-tree edits or an explicit git revision range "
    "before finishing a change. "
    "Use astgate_audit for a read-only retrospective summary across recent commit history. "
    "Use astgate_explain_rule to look up remediation guidance for a specific rule ID returned by a check or audit."
)

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "astgate_check",
        "title": "Check Git Diff",
        "description": (
            "Analyze uncommitted working-tree changes or a specific git revision range "
            "(base to target) for structural violations in Python and TypeScript/JavaScript files. "
            "Returns compact JSON containing the decision, elapsed time, and actionable violation details. "
            "Use this to verify current edits before completing a task; use astgate_audit instead "
            "when surveying historical commits."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["shadow", "default", "strict"],
                    "default": "default",
                    "description": (
                        "Enforcement mode: 'shadow' reports all findings as warnings, "
                        "'default' blocks core regressions while warning on contract/linking drift, "
                        "and 'strict' escalates all policy-active rules to blocking violations."
                    ),
                },
                "base": {
                    "type": "string",
                    "default": "HEAD",
                    "description": (
                        "Base git revision to compare from (commit SHA, branch name, or tag). "
                        "Defaults to 'HEAD' to inspect working-tree changes."
                    ),
                },
                "target": {
                    "type": "string",
                    "description": (
                        "Optional target git revision to compare against 'base'. "
                        "When omitted, compares 'base' against the current working tree."
                    ),
                },
            },
        },
        "annotations": {
            "title": "Check Git Diff",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "astgate_audit",
        "title": "Audit Recent Commits",
        "description": (
            "Run a read-only retrospective audit across recent non-merge commits in the repository "
            "and return a Markdown summary of rule distribution and top flagged files. "
            "Use this to inspect repository history and baseline noise; use astgate_check instead "
            "to validate uncommitted edits or a specific diff range."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "commits": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 20,
                    "description": (
                        "Maximum number of recent non-merge commits to analyze. "
                        "Must be a positive integer; defaults to 20."
                    ),
                },
            },
        },
        "annotations": {
            "title": "Audit Recent Commits",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "astgate_explain_rule",
        "title": "Explain AstGate Rule",
        "description": (
            "Look up the short name, technical description, and remediation guidance for an "
            "AstGate rule ID returned by astgate_check or astgate_audit. "
            "Does not read git history or run repository checks."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "rule_id": {
                    "type": "string",
                    "enum": sorted(RULE_CATALOG),
                    "description": (
                        "AstGate rule identifier to explain (case-insensitive), "
                        "for example 'TEST_WEAKENED' or 'SWALLOWED_EXCEPTION'."
                    ),
                },
            },
            "required": ["rule_id"],
        },
        "annotations": {
            "title": "Explain AstGate Rule",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _handle_tool_call(
    name: str,
    arguments: dict[str, Any],
    repo_hint: Path | None,
) -> dict[str, Any]:
    """Execute one MCP tool invocation and return an MCP content payload."""
    if name == "astgate_explain_rule":
        rule_id = str(arguments.get("rule_id", "")).strip().upper()
        info = RULE_CATALOG.get(rule_id)
        if info is None:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": f"Unknown rule '{rule_id}'. Available rules: {', '.join(sorted(RULE_CATALOG))}",
                    }
                ],
                "isError": True,
            }
        text = f"{rule_id} ({info['name']}): {info['short']} Remediation: {info['help']}"
        return {"content": [{"type": "text", "text": text}], "isError": False}

    try:
        repo_root = get_repo_root(repo_hint)
    except RuntimeError as exc:
        return {
            "content": [{"type": "text", "text": f"astgate: {exc}"}],
            "isError": True,
        }

    start = time.perf_counter()
    if name == "astgate_check":
        raw_mode = str(arguments.get("mode", "default"))
        mode: AnalysisMode = (
            raw_mode if raw_mode in ("shadow", "default", "strict") else "default"  # type: ignore[assignment]
        )
        base = str(arguments.get("base", "HEAD") or "HEAD")
        raw_target = arguments.get("target")
        target = str(raw_target) if isinstance(raw_target, str) and raw_target else None

        changes = get_file_changes(repo_root, base=base, target=target)
        # Never honor contract-change escape hatches via agent MCP calls.
        violations = analyze_changes(
            changes,
            mode=mode,
            allow_contract_changes=False,
            repo_root=repo_root,
        )
        elapsed_ms = max(0, int((time.perf_counter() - start) * 1000))
        payload = format_agent_json(violations, elapsed_ms)
        return {"content": [{"type": "text", "text": payload}], "isError": False}

    if name == "astgate_audit":
        commits_raw = arguments.get("commits", 20)
        commits = int(commits_raw) if isinstance(commits_raw, int) and commits_raw > 0 else 20
        diffs = get_audit_commit_diffs(repo_root, commits=commits)
        all_violations = []
        for _sha, changes in diffs:
            all_violations.extend(
                analyze_changes(
                    changes,
                    mode="default",
                    allow_contract_changes=False,
                    repo_root=repo_root,
                )
            )
        elapsed_ms = max(0, int((time.perf_counter() - start) * 1000))
        report = format_audit_markdown(len(diffs), all_violations, elapsed_ms)
        return {"content": [{"type": "text", "text": report}], "isError": False}

    return {
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
        "isError": True,
    }


def handle_jsonrpc_message(
    msg: dict[str, Any],
    *,
    repo_hint: Path | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification and return response or None."""
    method = msg.get("method")
    req_id = msg.get("id")

    if method == "notifications/initialized":
        return None
    if req_id is None:
        return None

    if method == "initialize":
        result: Any = {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "astgate", "version": __version__},
            "instructions": _SERVER_INSTRUCTIONS,
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _TOOLS}
    elif method == "tools/call":
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name", ""))
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        result = _handle_tool_call(tool_name, args, repo_hint)
    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def run_mcp_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    repo_hint: Path | None = None,
) -> int:
    """Serve MCP JSON-RPC 2.0 requests line-by-line over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout

    while True:
        line = in_stream.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue

        # Support Content-Length framed messages if a client uses LSP framing.
        if stripped.lower().startswith("content-length:"):
            try:
                length = int(stripped.split(":", 1)[1].strip())
            except ValueError:
                continue
            while True:
                header_line = in_stream.readline()
                if not header_line or header_line.strip() == "":
                    break
            body = in_stream.read(length)
            if not body:
                break
            raw_json = body
        else:
            raw_json = stripped

        try:
            msg = json.loads(raw_json)
        except json.JSONDecodeError:
            continue

        if not isinstance(msg, dict):
            continue

        response = handle_jsonrpc_message(msg, repo_hint=repo_hint)
        if response is not None:
            out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
            out_stream.flush()

    return 0
