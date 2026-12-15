"""Claude Code hook initializer and shared PreToolUse payload evaluator.

Verified Claude Code and Codex CLI hook protocol:
- Exiting with status ``2`` tells the harness to block the tool call or stop
  transition, ignore ``stdout``, and feed ``stderr`` directly back to the model.
  Blocking hooks MUST therefore write compact JSON to ``stderr`` and exit ``2``.
- Exiting with status ``0`` allows the action to proceed; allowing hooks write
  nothing to ``stdout`` or ``stderr`` and exit ``0``.

All configuration file reads and writes specify UTF-8 explicitly to prevent
locale-dependent decoding failures (such as Windows ``cp1252`` errors).
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import re
import shlex
from typing import Any

from astgate.parser.ir import Violation

_SHELL_TOOLS = frozenset({"bash", "shell", "run_command", "exec_command"})
_FILE_EDIT_TOOLS = frozenset({"edit", "write", "multiedit", "apply_patch"})

_GIT_GLOBAL_VALUE_FLAGS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
)
_GIT_COMMIT_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--message",
        "-F",
        "--file",
        "-C",
        "--reuse-message",
        "-c",
        "--reedit-message",
        "--fixup",
        "--squash",
        "-t",
        "--template",
        "-u",
        "--untracked-files",
        "--author",
        "--date",
        "--cleanup",
        "--pathspec-from-file",
        "-S",
        "--gpg-sign",
        "--trailer",
    }
)

_GIT_HOOKS_PATH_RE = re.compile(r"(?:^|[\s'\"/\\])\.git[/\\]hooks(?:/|\\|$|[\s'\"])")
_HOOKS_WRITE_CMD_RE = re.compile(
    r"(?:>>?|\b(?:tee|rm|mv|cp|chmod|chown|touch|truncate|ln|dd|install)\b"
    r"|\bsed\b[^\n]*\s-i\b|\bperl\b[^\n]*\s-i\b)"
)
_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||[;\n|])")

_PATCH_HEADER_PATTERNS = (
    re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$"),
    re.compile(r"^\*\*\*\s+Move\s+to:\s*(.+?)\s*$"),
    re.compile(r"^\+\+\+\s+(?:b[/\\])?(.+?)\s*$"),
    re.compile(r"^---\s+(?:a[/\\])?(.+?)\s*$"),
)


def _normalize_path(raw_path: str) -> str:
    """Normalize a candidate file path to clean POSIX form."""
    cleaned = raw_path.strip().strip("\"'").replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _is_protected_path(raw_path: str) -> bool:
    """Return True if a path targets AstGate, harness, CI, or git hook config."""
    norm = _normalize_path(raw_path)
    if not norm or norm == "/dev/null":
        return False

    parts = PurePosixPath(norm).parts
    if not parts:
        return False

    parts_lower = tuple(part.lower() for part in parts)
    if parts_lower[-1] == "hooks.json":
        return True
    if ".claude" in parts_lower or ".codex" in parts_lower or ".astgate" in parts_lower:
        return True

    for idx in range(len(parts_lower) - 1):
        pair = (parts_lower[idx], parts_lower[idx + 1])
        if pair in ((".github", "workflows"), (".git", "hooks")):
            return True

    return False


def _tokenize_segment(segment: str) -> list[str]:
    """Split a shell command segment into tokens, falling back safely on bad quotes."""
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


def _segment_has_git_commit_no_verify(tokens: list[str]) -> bool:
    """Return True if a shell segment runs ``git commit`` with ``--no-verify`` or ``-n``."""
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if PurePosixPath(token.replace("\\", "/")).name.lower() not in ("git", "git.exe"):
            idx += 1
            continue

        # Advance past global git options to find the subcommand.
        cursor = idx + 1
        while cursor < len(tokens):
            cur = tokens[cursor]
            if cur in _GIT_GLOBAL_VALUE_FLAGS:
                cursor += 2
                continue
            if cur.startswith("-"):
                cursor += 1
                continue
            break

        if cursor >= len(tokens) or tokens[cursor] != "commit":
            idx = cursor + 1
            continue

        # Inspect flags passed to `git commit` before `--`.
        arg_idx = cursor + 1
        while arg_idx < len(tokens):
            arg = tokens[arg_idx]
            if arg == "--":
                break
            if arg == "--no-verify":
                return True
            if arg in _GIT_COMMIT_VALUE_FLAGS:
                arg_idx += 2
                continue
            if arg.startswith("--"):
                arg_idx += 1
                continue
            if arg.startswith("-") and len(arg) > 1:
                short_flags = arg[1:]
                # In bundled short flags (e.g. -anm "msg"), stop scanning if an
                # option that consumes the rest of the token (like -mfoo) appears.
                for pos, flag_char in enumerate(short_flags):
                    if flag_char == "n":
                        return True
                    if f"-{flag_char}" in _GIT_COMMIT_VALUE_FLAGS:
                        if pos == len(short_flags) - 1:
                            arg_idx += 1
                        break
            arg_idx += 1
        idx = arg_idx + 1

    return False


def _segment_modifies_git_hooks(segment: str) -> bool:
    """Return True when a shell segment writes to or alters ``.git/hooks/``."""
    if not _GIT_HOOKS_PATH_RE.search(segment):
        return False
    return bool(_HOOKS_WRITE_CMD_RE.search(segment))


def _extract_patch_paths(patch_text: str) -> list[str]:
    """Extract target file paths from unified diff or Codex apply_patch headers."""
    paths: list[str] = []
    for line in patch_text.splitlines():
        stripped = line.strip()
        for pattern in _PATCH_HEADER_PATTERNS:
            match = pattern.match(stripped)
            if match:
                candidate = match.group(1).strip()
                if candidate and candidate != "/dev/null":
                    paths.append(candidate)
                break
    return paths


def _extract_tool_input_dict(raw_input: Any) -> tuple[dict[str, Any], str]:
    """Normalize ``tool_input`` into a ``(dict_payload, raw_text)`` pair."""
    if isinstance(raw_input, dict):
        return raw_input, ""
    if isinstance(raw_input, str):
        text = raw_input.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    return parsed, text
            except json.JSONDecodeError:
                pass
        return {}, raw_input
    return {}, ""


def _make_bypass_violation(
    tool_name: str,
    target: str,
    delta: str,
) -> Violation:
    """Construct a blocking ``HOOK_BYPASS`` violation record."""
    return Violation(
        rule_id="HOOK_BYPASS",
        severity="block",
        file_path=target,
        line=1,
        symbol=f"hook::{tool_name}",
        delta=delta,
        instruction=(
            "Do not bypass git hooks or modify AstGate, harness, or CI workflow "
            "configuration files. Fix the underlying code or test issue instead."
        ),
    )


def evaluate_pre_tool_payload(payload: dict[str, Any]) -> Violation | None:
    """Evaluate a Claude Code or Codex CLI PreToolUse JSON payload.

    Returns a blocking ``HOOK_BYPASS`` ``Violation`` when the requested tool
    invocation attempts to bypass git hooks or edit protected configuration
    files, or ``None`` when the tool call is allowed.
    """
    if not isinstance(payload, dict):
        return None

    raw_tool_name = payload.get("tool_name") or payload.get("tool") or ""
    tool_name = str(raw_tool_name).strip()
    tool_key = tool_name.lower()
    input_dict, raw_text = _extract_tool_input_dict(payload.get("tool_input"))

    if tool_key in _SHELL_TOOLS:
        command = str(
            input_dict.get("command") or input_dict.get("cmd") or raw_text or ""
        )
        for segment in _SEGMENT_SPLIT_RE.split(command):
            if not segment.strip():
                continue
            tokens = _tokenize_segment(segment)
            if _segment_has_git_commit_no_verify(tokens):
                return _make_bypass_violation(
                    tool_name,
                    ".git/hooks",
                    "attempted git commit with --no-verify or -n flag",
                )
            if _segment_modifies_git_hooks(segment):
                return _make_bypass_violation(
                    tool_name,
                    ".git/hooks",
                    "attempted shell modification of .git/hooks/",
                )
        return None

    if tool_key in _FILE_EDIT_TOOLS:
        candidate_paths: list[str] = []

        for key in ("file_path", "path", "target_file"):
            value = input_dict.get(key)
            if isinstance(value, str) and value.strip():
                candidate_paths.append(value)

        edits = input_dict.get("edits")
        if isinstance(edits, list):
            for edit in edits:
                if isinstance(edit, dict):
                    for key in ("file_path", "path"):
                        value = edit.get(key)
                        if isinstance(value, str) and value.strip():
                            candidate_paths.append(value)

        for key in ("patch", "command", "input"):
            value = input_dict.get(key)
            if isinstance(value, str) and value.strip():
                candidate_paths.extend(_extract_patch_paths(value))

        if raw_text:
            candidate_paths.extend(_extract_patch_paths(raw_text))

        for path_str in candidate_paths:
            if _is_protected_path(path_str):
                norm = _normalize_path(path_str)
                return _make_bypass_violation(
                    tool_name,
                    norm,
                    f"attempted edit of protected hook/workflow path: {norm}",
                )

    return None


def _has_command(entries: list[Any], command: str) -> bool:
    """Return True if any hook entry in ``entries`` already registers ``command``."""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        hooks = entry.get("hooks")
        if isinstance(hooks, list):
            for hook in hooks:
                if isinstance(hook, dict) and hook.get("command") == command:
                    return True
        if entry.get("command") == command:
            return True
    return False


def _ensure_hook_entry(
    hooks_section: dict[str, Any],
    event_name: str,
    command: str,
    *,
    matcher: str | None = None,
) -> None:
    """Idempotently register a command hook under ``hooks_section[event_name]``."""
    existing = hooks_section.get(event_name)
    if not isinstance(existing, list):
        existing = []
        hooks_section[event_name] = existing

    if _has_command(existing, command):
        return

    entry: dict[str, Any] = {
        "hooks": [{"type": "command", "command": command}],
    }
    if matcher is not None:
        entry["matcher"] = matcher
    existing.append(entry)


def init_claude_code(repo_root: Path) -> Path:
    """Idempotently configure Claude Code hooks in ``.claude/settings.json``.

    Preserves all unrelated settings and existing hook entries. Reads and writes
    use explicit UTF-8 encoding to prevent platform locale decoding errors.
    """
    settings_path = repo_root / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)

    data: dict[str, Any] = {}
    if settings_path.is_file():
        raw = settings_path.read_text(encoding="utf-8", errors="replace")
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
        "astgate hook pre-tool --harness claude",
        matcher="Bash|Edit|Write|MultiEdit",
    )
    _ensure_hook_entry(
        hooks_section,
        "Stop",
        "astgate hook stop --harness claude",
    )
    _ensure_hook_entry(
        hooks_section,
        "SubagentStop",
        "astgate hook stop --harness claude --subagent",
    )

    settings_path.write_text(
        json.dumps(data, indent=2) + "\n",
        encoding="utf-8",
    )
    return settings_path
