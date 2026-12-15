"""Task-level allowed-path scope governance (``.astgate/scope.json``).

Allows a human operator to pin an explicit list of allowed path globs via
``astgate scope set ...`` so unintended out-of-scope edits are flagged during
``astgate check`` and stop-hook enforcement.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Literal

from astgate.governance.policy import glob_matches
from astgate.parser.ir import FileChange, Violation

ScopeEnforcement = Literal["block", "warn"]


@dataclass(frozen=True)
class ScopeConfig:
    """Immutable task scope loaded from ``.astgate/scope.json``."""

    allowed_paths: tuple[str, ...] = ()
    enforcement: ScopeEnforcement = "block"


def _scope_file(repo_root: Path) -> Path:
    return Path(repo_root) / ".astgate" / "scope.json"


def load_scope(repo_root: Path | None) -> ScopeConfig | None:
    """Load ``.astgate/scope.json`` when present and non-empty."""
    if repo_root is None:
        return None
    path = _scope_file(repo_root)
    if not path.is_file():
        return None

    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None

    if not isinstance(data, dict):
        return None

    raw_paths = data.get("allowed_paths")
    if not isinstance(raw_paths, list):
        return None
    allowed = tuple(
        item.strip() for item in raw_paths if isinstance(item, str) and item.strip()
    )
    if not allowed:
        return None

    raw_enf = data.get("enforcement")
    enforcement: ScopeEnforcement = "warn" if raw_enf == "warn" else "block"
    return ScopeConfig(allowed_paths=allowed, enforcement=enforcement)


def save_scope(
    repo_root: Path,
    allowed_paths: Sequence[str],
    *,
    enforcement: ScopeEnforcement = "block",
) -> Path:
    """Persist ``.astgate/scope.json`` with explicit UTF-8 encoding."""
    cleaned = [p.replace("\\", "/").strip() for p in allowed_paths if p.strip()]
    path = _scope_file(repo_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "allowed_paths": cleaned,
        "enforcement": enforcement,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def clear_scope(repo_root: Path) -> bool:
    """Remove ``.astgate/scope.json`` if it exists. Returns True if removed."""
    path = _scope_file(repo_root)
    if path.is_file():
        path.unlink()
        return True
    return False


def check_scope_violations(
    changes: Sequence[FileChange],
    scope: ScopeConfig | None,
) -> list[Violation]:
    """Emit ``OUT_OF_SCOPE`` violations for changed files outside ``allowed_paths``."""
    if scope is None or not scope.allowed_paths:
        return []

    violations: list[Violation] = []
    allowed_summary = ", ".join(scope.allowed_paths)
    for change in changes:
        norm_path = change.path.replace("\\", "/").lstrip("./")
        if norm_path.startswith(".astgate/"):
            continue
        if any(glob_matches(norm_path, pat) for pat in scope.allowed_paths):
            continue
        violations.append(
            Violation(
                rule_id="OUT_OF_SCOPE",
                severity=scope.enforcement,
                file_path=norm_path,
                line=1,
                symbol=f"{norm_path}::<file>",
                delta=f"edited outside allowed scope ({allowed_summary})",
                instruction=(
                    "Revert changes outside the configured task scope or ask "
                    "a human to expand .astgate/scope.json."
                ),
            )
        )
    return violations
