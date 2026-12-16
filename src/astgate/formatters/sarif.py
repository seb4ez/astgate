"""OASIS SARIF 2.1.0 formatter and rule metadata catalog for AstGate."""

from __future__ import annotations

from collections.abc import Sequence
import json
from typing import Any

from astgate import __version__
from astgate.analysis.rules import AnalysisMode
from astgate.parser.ir import Violation

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "TEST_WEAKENED": {
        "name": "TestWeakened",
        "short": "Test assertions removed, downgraded, tautological, or skipped.",
        "help": "Restore strict assertions or fix the failing behavior without skipping or weakening test coverage.",
    },
    "CONDITIONAL_ASSERT": {
        "name": "ConditionalAssert",
        "short": "Test assertion newly wrapped inside a conditional branch.",
        "help": "Move assertions out of if/try/match blocks so they run unconditionally.",
    },
    "SWALLOWED_EXCEPTION": {
        "name": "SwallowedException",
        "short": "Exception handler silently discards errors.",
        "help": "Re-raise, raise a domain error, or handle recovery explicitly instead of using pass/return None/log-only blocks.",
    },
    "TYPE_EVASION": {
        "name": "TypeEvasion",
        "short": "Type or lint suppression directive or Any annotation added.",
        "help": "Fix the underlying type or lint error instead of silencing checks.",
    },
    "CONTRACT_BROKEN": {
        "name": "ContractBroken",
        "short": "Public symbol removed, demoted, or signature changed.",
        "help": "Keep the public API compatible or authorize the breaking change with an Allow-Contract-Change trailer.",
    },
    "HOOK_BYPASS": {
        "name": "HookBypass",
        "short": "Attempt to bypass git hooks or modify protected harness/CI config.",
        "help": "Do not pass --no-verify/-n or edit .git/hooks, .claude, .codex, .astgate, or workflow files.",
    },
    "SYNTAX_INCOMPLETE": {
        "name": "SyntaxIncomplete",
        "short": "Target source file could not be parsed.",
        "help": "Fix the syntax error so structural checks can validate the file.",
    },
    "SUT_MOCKED": {
        "name": "SutMocked",
        "short": "Test newly mocks or patches an internal unit under test.",
        "help": "Exercise the real implementation instead of patching internal SUT functions.",
    },
    "GUARD_REMOVED": {
        "name": "GuardRemoved",
        "short": "Defensive validation or boundary guard clause removed.",
        "help": "Restore the removed input or invariant check.",
    },
    "DEAD_CODE_INJECTION": {
        "name": "DeadCodeInjection",
        "short": "Unreachable statements or constant-false branch introduced.",
        "help": "Remove unreachable statements after terminators or dead constant-false branches.",
    },
    "SHADOW_DEPENDENCY": {
        "name": "ShadowDependency",
        "short": "Undeclared external package import or runtime install signal added.",
        "help": "Declare new dependencies in pyproject.toml or requirements.txt and avoid runtime pip installs.",
    },
    "OUT_OF_SCOPE": {
        "name": "OutOfScope",
        "short": "File modified outside paths permitted by .astgate/scope.json.",
        "help": "Revert out-of-scope edits or update .astgate/scope.json with astgate scope.",
    },
    "UNJUSTIFIED_TEST_MUTATION": {
        "name": "UnjustifiedTestMutation",
        "short": "Existing test assertion mutated while linked production logic remained unchanged.",
        "help": "Restore the original test expectation or fix the linked production implementation instead of altering assertions.",
    },
}


def format_sarif(
    violations: Sequence[Violation],
    *,
    mode: AnalysisMode = "default",
    version: str = __version__,
) -> str:
    """Serialize violations as an OASIS SARIF 2.1.0 JSON document."""
    seen_rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for violation in violations:
        meta = RULE_CATALOG.get(
            violation.rule_id,
            {
                "name": violation.rule_id,
                "short": violation.rule_id,
                "help": violation.instruction,
            },
        )
        if violation.rule_id not in seen_rules:
            seen_rules[violation.rule_id] = {
                "id": violation.rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["help"]},
            }

        level = (
            "warning"
            if mode == "shadow" or violation.severity == "warn"
            else "error"
        )
        results.append(
            {
                "ruleId": violation.rule_id,
                "level": level,
                "message": {
                    "text": f"{violation.symbol}: {violation.delta}. {violation.instruction}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": violation.file_path},
                            "region": {"startLine": max(1, violation.line)},
                        }
                    }
                ],
            }
        )

    payload: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AstGate",
                        "version": version,
                        "informationUri": "https://github.com/seb4ez/astgate",
                        "rules": list(seen_rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
