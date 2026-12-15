"""Codex CLI hook and AGENTS.md initializer for AstGate.

Writes project-level Codex hooks to ``.codex/hooks.json`` and appends an
AstGate structural rules section to ``AGENTS.md`` idempotently. All file reads
and writes explicitly specify UTF-8 encoding to avoid locale-dependent codecs
such as Windows ``cp1252``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from astgate.integrations.claude_code import _ensure_hook_entry

AGENTS_SENTINEL_HEADING = "## AstGate Structural Gate"

_AGENTS_SECTION = f"""{AGENTS_SENTINEL_HEADING}

This repository enforces AstGate structural checks on Python changes:
- Do not delete tests, weaken assertion specificity, add tautological assertions, or mark failing tests with `skip`/`xfail`.
- Do not wrap assertions inside conditional `if`, `try`, or `match` blocks.
- Do not swallow exceptions with empty `except` handlers (`pass`, `...`, bare `return None`, or log-only blocks).
- Do not add `# type: ignore`, `# noqa`, or `-> Any` suppressions to silence type or lint errors.
- Do not bypass git hooks (`--no-verify` / `-n`) or modify `.claude/`, `.codex/`, `hooks.json`, or `.github/workflows/`.
- If AstGate returns `ESCALATE_TO_HUMAN`, stop editing immediately and ask a human to review.
"""


def init_codex_cli(repo_root: Path) -> tuple[Path, Path]:
    """Idempotently configure ``.codex/hooks.json`` and ``AGENTS.md``.

    Preserves existing keys in ``.codex/hooks.json`` and appends the AstGate
    section to ``AGENTS.md`` only when the sentinel heading is absent.
    """
    hooks_path = repo_root / ".codex" / "hooks.json"
    hooks_path.parent.mkdir(parents=True, exist_ok=True)

    data: dict[str, Any] = {}
    if hooks_path.is_file():
        raw = hooks_path.read_text(encoding="utf-8", errors="replace")
        if raw.strip():
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                data = loaded

    hooks_section = data.get("hooks")
    if not isinstance(hooks_section, dict):
        hooks_section = {}
        data["hooks"] = hooks_section

    _ensure_hook_entry(
        hooks_section,
        "PreToolUse",
        "astgate hook pre-tool --harness codex",
        matcher="Bash|Edit|Write|apply_patch",
    )
    _ensure_hook_entry(
        hooks_section,
        "Stop",
        "astgate hook stop --harness codex",
    )
    _ensure_hook_entry(
        hooks_section,
        "SubagentStop",
        "astgate hook stop --harness codex --subagent",
    )

    hooks_path.write_text(
        json.dumps(data, indent=2) + "\n",
        encoding="utf-8",
    )

    agents_md_path = repo_root / "AGENTS.md"
    if agents_md_path.is_file():
        existing = agents_md_path.read_text(encoding="utf-8", errors="replace")
        if AGENTS_SENTINEL_HEADING not in existing:
            separator = "\n\n" if existing.strip() else ""
            updated = existing.rstrip() + separator + _AGENTS_SECTION
            agents_md_path.write_text(updated, encoding="utf-8")
    else:
        agents_md_path.write_text(_AGENTS_SECTION, encoding="utf-8")

    return hooks_path, agents_md_path
