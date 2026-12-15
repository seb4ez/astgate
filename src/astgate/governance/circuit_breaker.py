"""Session-scoped circuit breaker for AstGate hook enforcement.

Governance state is intentionally stored outside the repository working tree
under ``~/.cache/astgate/<repo-hash>/session_state.json`` (with an automatic
fallback to ``tempfile.gettempdir()`` when ``$HOME`` is read-only). Keeping
retry counters outside the workspace prevents coding agents from editing or
deleting a repo-local state directory (such as ``.astgate/``) to reset retry
limits and bypass human escalation.

All JSON reads and writes explicitly specify UTF-8 encoding so Python never
falls back to locale-dependent codecs such as Windows ``cp1252``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
from typing import Any, Literal

from astgate.parser.ir import Violation

CircuitAction = Literal["FIX_REQUIRED", "ESCALATE_TO_HUMAN"]


def _normalize_repo_root(repo_root: Path) -> str:
    """Return a canonical POSIX string representation of the repository root."""
    return repo_root.resolve().as_posix()


def _repo_hash(repo_root: Path) -> str:
    """Compute a stable SHA-256 digest for a normalized repository root path."""
    normalized = _normalize_repo_root(repo_root)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _is_writable_directory(directory: Path) -> bool:
    """Verify that ``directory`` can be created and written to."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".astgate_write_probe"
        probe.write_text("", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


class CircuitBreaker:
    """Tracks consecutive per-symbol blocks and enforces escalation thresholds.

    Thresholds:
    - ``retry_count <= 2``: ``FIX_REQUIRED``
    - ``retry_count >= 3``: ``ESCALATE_TO_HUMAN``

    Automatic reset conditions:
    1. ``HEAD`` commit SHA changes relative to the stored ``head_sha``.
    2. A previously blocked symbol has no blocking violation on a subsequent run.
    3. An interactive human ``astgate check --format human`` run calls ``reset()``.
    """

    def __init__(
        self,
        repo_root: Path,
        *,
        max_retries: int = 2,
        cache_root: Path | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.max_retries = max_retries
        self._repo_key = _repo_hash(self.repo_root)
        self._primary_root = (
            cache_root if cache_root is not None else Path.home() / ".cache" / "astgate"
        )
        self._fallback_root = Path(tempfile.gettempdir()) / "astgate"
        self.state_path = self._resolve_state_path()

    def _resolve_state_path(self) -> Path:
        """Select the primary cache path or fall back to the OS temp directory."""
        primary_dir = self._primary_root / self._repo_key
        if _is_writable_directory(primary_dir):
            return primary_dir / "session_state.json"

        fallback_dir = self._fallback_root / self._repo_key
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir / "session_state.json"

    def _empty_state(self, head_sha: str | None) -> dict[str, Any]:
        """Create a fresh state dictionary for the current repository."""
        return {
            "repo_root": _normalize_repo_root(self.repo_root),
            "head_sha": head_sha,
            "symbol_retries": {},
        }

    def _load_state(self) -> dict[str, Any]:
        """Load persisted circuit-breaker state with explicit UTF-8 decoding.

        Uses ``encoding="utf-8"`` and ``errors="replace"`` to avoid platform
        locale decoding failures (such as Windows ``cp1252``) when symbol names
        or repository paths contain non-ASCII characters.
        """
        if not self.state_path.is_file():
            return self._empty_state(None)
        try:
            raw = self.state_path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return self._empty_state(None)

        if not isinstance(data, dict):
            return self._empty_state(None)

        retries_raw = data.get("symbol_retries")
        symbol_retries: dict[str, int] = {}
        if isinstance(retries_raw, dict):
            for key, val in retries_raw.items():
                if isinstance(key, str) and isinstance(val, int) and val > 0:
                    symbol_retries[key] = val

        head_sha = data.get("head_sha")
        if head_sha is not None and not isinstance(head_sha, str):
            head_sha = None

        return {
            "repo_root": _normalize_repo_root(self.repo_root),
            "head_sha": head_sha,
            "symbol_retries": symbol_retries,
        }

    def _save_state(self, state: dict[str, Any]) -> None:
        """Persist state JSON using UTF-8, falling back to temp dir on write error.

        Explicit ``encoding="utf-8"`` guarantees consistent serialization across
        operating systems regardless of the process locale.
        """
        payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(payload, encoding="utf-8")
        except OSError:
            fallback_dir = self._fallback_root / self._repo_key
            fallback_dir.mkdir(parents=True, exist_ok=True)
            self.state_path = fallback_dir / "session_state.json"
            self.state_path.write_text(payload, encoding="utf-8")

    def record_violations(
        self,
        violations: Sequence[Violation],
        head_sha: str | None,
    ) -> tuple[list[Violation], CircuitAction]:
        """Update per-symbol retry counters and determine the governance action.

        Resets all counters automatically when ``head_sha`` differs from the
        stored commit SHA, and clears any symbol whose blocking violation is no
        longer present.
        """
        state = self._load_state()
        if state.get("head_sha") != head_sha:
            symbol_retries: dict[str, int] = {}
        else:
            symbol_retries = dict(state.get("symbol_retries", {}))

        blocking_symbols = {
            v.symbol for v in violations if v.severity == "block"
        }

        # Clear counts for symbols whose blocking violations disappeared.
        updated_retries: dict[str, int] = {}
        for symbol in sorted(blocking_symbols):
            updated_retries[symbol] = symbol_retries.get(symbol, 0) + 1

        self._save_state(
            {
                "repo_root": _normalize_repo_root(self.repo_root),
                "head_sha": head_sha,
                "symbol_retries": updated_retries,
            }
        )

        annotated: list[Violation] = []
        escalated = False
        for violation in violations:
            if violation.severity == "block":
                count = updated_retries[violation.symbol]
                if count > self.max_retries:
                    escalated = True
                annotated.append(replace(violation, retry_count=count))
            else:
                annotated.append(replace(violation, retry_count=0))

        action: CircuitAction = (
            "ESCALATE_TO_HUMAN" if escalated else "FIX_REQUIRED"
        )
        return annotated, action

    def is_escalated(self, head_sha: str | None) -> bool:
        """Return True if any tracked symbol has exceeded ``max_retries`` on ``head_sha``."""
        state = self._load_state()
        if state.get("head_sha") != head_sha:
            return False
        symbol_retries: dict[str, int] = state.get("symbol_retries", {})
        return any(count > self.max_retries for count in symbol_retries.values())

    def reset(self, head_sha: str | None = None) -> None:
        """Clear all tracked retry counts for this repository."""
        self._save_state(self._empty_state(head_sha))
