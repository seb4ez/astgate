"""Policy configuration loader and risk-zone enforcement for AstGate.

Reads optional ``.astgate/policy.toml`` using Python 3.11+'s built-in
``tomllib`` module with zero external dependencies. Supports ``critical``,
``standard``, and ``flexible`` path risk zones, rule exclusions, and per-rule
severity overrides (``"off"``, ``"warn"``, or ``"block"``).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
import re
import tomllib
from typing import Literal

from astgate.parser.ir import Violation

RiskZone = Literal["critical", "standard", "flexible"]
RuleSeverity = Literal["off", "warn", "block"]
_VALID_RULE_SEVERITIES = frozenset({"off", "warn", "block"})
_NON_DISABLEABLE_RULES = frozenset({"SYNTAX_INCOMPLETE", "HOOK_BYPASS"})
_CRITICAL_ELEVATED_RULES = frozenset({"CONTRACT_BROKEN", "UNJUSTIFIED_TEST_MUTATION"})


def _normalize_rel_path(path: str) -> str:
    """Normalize a repository-relative path to clean POSIX format."""
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


@lru_cache(maxsize=256)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a gitignore-like POSIX path glob supporting ``**``, ``*``, and ``?``."""
    norm_pat = _normalize_rel_path(pattern)
    if norm_pat.endswith("/"):
        norm_pat += "**"

    parts: list[str] = ["^"]
    idx = 0
    n = len(norm_pat)
    while idx < n:
        if norm_pat.startswith("**/", idx):
            parts.append("(?:.+/)?")
            idx += 3
        elif norm_pat[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm_pat[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def glob_matches(path: str, pattern: str) -> bool:
    """Return True when ``path`` matches POSIX glob ``pattern``."""
    norm_path = _normalize_rel_path(path)
    if not norm_path:
        return False
    return bool(_compile_glob(pattern).match(norm_path))


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable policy configuration parsed from ``.astgate/policy.toml``."""

    critical_patterns: tuple[str, ...] = ()
    standard_patterns: tuple[str, ...] = ()
    flexible_patterns: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    rule_severities: tuple[tuple[str, RuleSeverity], ...] = ()

    def zone_for_path(self, file_path: str) -> RiskZone:
        """Resolve the effective risk zone for ``file_path``."""
        if any(glob_matches(file_path, pat) for pat in self.critical_patterns):
            return "critical"
        if any(glob_matches(file_path, pat) for pat in self.standard_patterns):
            return "standard"
        if any(glob_matches(file_path, pat) for pat in self.flexible_patterns):
            return "flexible"
        return "standard"

    def apply(
        self,
        violations: Sequence[Violation],
        *,
        mode: str = "default",
    ) -> list[Violation]:
        """Filter disabled rules and adjust severity by rule overrides and risk zones."""
        severity_overrides: dict[str, RuleSeverity] = dict(self.rule_severities)
        adjusted: list[Violation] = []
        for violation in violations:
            if (
                violation.rule_id in self.disabled_rules
                and violation.rule_id not in _NON_DISABLEABLE_RULES
            ):
                continue

            override = severity_overrides.get(violation.rule_id)
            if (
                override is not None
                and violation.rule_id not in _NON_DISABLEABLE_RULES
            ):
                if override == "off":
                    continue
                if override == "warn" or mode == "shadow":
                    adjusted.append(replace(violation, severity="warn"))
                else:
                    adjusted.append(replace(violation, severity="block"))
                continue

            zone = self.zone_for_path(violation.file_path)
            if (
                zone == "critical"
                and violation.rule_id in _CRITICAL_ELEVATED_RULES
                and mode != "shadow"
            ):
                adjusted.append(replace(violation, severity="block"))
            elif (
                zone == "flexible"
                and violation.rule_id not in _NON_DISABLEABLE_RULES
            ):
                adjusted.append(replace(violation, severity="warn"))
            else:
                adjusted.append(violation)
        return adjusted


def _as_str_tuple(raw: object) -> tuple[str, ...]:
    """Coerce a TOML list value into a tuple of non-empty strings."""
    if not isinstance(raw, list):
        return ()
    return tuple(str(item).strip() for item in raw if isinstance(item, str) and item.strip())


def _parse_rule_severities(rules: dict[str, object]) -> tuple[tuple[str, RuleSeverity], ...]:
    """Parse per-rule severity overrides from ``[rules.severity]`` and ``[rules]``."""
    parsed: dict[str, RuleSeverity] = {}

    def _ingest_mapping(mapping: dict[str, object]) -> None:
        for raw_key, raw_val in mapping.items():
            if not isinstance(raw_key, str) or not isinstance(raw_val, str):
                continue
            rule_name = raw_key.strip().upper()
            sev = raw_val.strip().lower()
            if not rule_name or sev not in _VALID_RULE_SEVERITIES:
                continue
            if rule_name in _NON_DISABLEABLE_RULES and sev != "block":
                continue
            if sev == "off":
                parsed[rule_name] = "off"
            elif sev == "warn":
                parsed[rule_name] = "warn"
            else:
                parsed[rule_name] = "block"

    # Allow flat string overrides under [rules] as well as [rules.severity],
    # with [rules.severity] taking precedence when both are present.
    _ingest_mapping(rules)
    severity_table = rules.get("severity")
    if isinstance(severity_table, dict):
        _ingest_mapping(severity_table)

    return tuple(sorted(parsed.items()))


def load_policy(repo_root: Path | None) -> PolicyConfig:
    """Load ``.astgate/policy.toml`` if present; otherwise return default policy."""
    if repo_root is None:
        return PolicyConfig()

    policy_path = Path(repo_root) / ".astgate" / "policy.toml"
    if not policy_path.is_file():
        return PolicyConfig()

    try:
        raw_text = policy_path.read_text(encoding="utf-8", errors="replace")
        data = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError):
        return PolicyConfig()

    if not isinstance(data, dict):
        return PolicyConfig()

    zones = data.get("zones")
    if not isinstance(zones, dict):
        zones = {}

    rules = data.get("rules")
    if not isinstance(rules, dict):
        rules = {}

    disabled_raw = _as_str_tuple(rules.get("disabled"))
    disabled = frozenset(
        name.upper() for name in disabled_raw if name.upper() not in _NON_DISABLEABLE_RULES
    )

    return PolicyConfig(
        critical_patterns=_as_str_tuple(zones.get("critical")),
        standard_patterns=_as_str_tuple(zones.get("standard")),
        flexible_patterns=_as_str_tuple(zones.get("flexible")),
        disabled_rules=disabled,
        rule_severities=_parse_rule_severities(rules),
    )
