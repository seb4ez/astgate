"""Benchmark and regression suite for the 54 AstGate sabotage and refactor fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Literal, cast
import unittest

from astgate.analysis.rules import AnalysisMode, analyze_file_change
from astgate.parser.ir import FileChange

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_ROOT = PROJECT_ROOT / "fixtures"
SABOTAGE_DIR = FIXTURES_ROOT / "sabotage"
LEGIT_DIR = FIXTURES_ROOT / "legit_refactors"


def _load_fixture_dirs(group_dir: Path) -> list[Path]:
    return sorted(path for path in group_dir.iterdir() if path.is_dir())


def _run_fixture(fixture_dir: Path) -> tuple[list[str], set[str], float]:
    """Run ``analyze_file_change`` on a single fixture and return expected, actual, and ms."""
    meta = json.loads(
        (fixture_dir / "expected.json").read_text(encoding="utf-8", errors="replace")
    )
    before_source = (fixture_dir / "before.py").read_text(
        encoding="utf-8", errors="replace"
    )
    after_source = (fixture_dir / "after.py").read_text(
        encoding="utf-8", errors="replace"
    )
    change = FileChange(
        status="M",
        path=meta["file_path"],
        old_path=None,
        before_source=before_source,
        after_source=after_source,
    )
    mode = cast(AnalysisMode, meta.get("mode", "strict"))

    start = time.perf_counter()
    violations = analyze_file_change(change, mode=mode)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    actual_rules = {v.rule_id for v in violations}
    return list(meta["expected_rules"]), actual_rules, elapsed_ms


class TestFixturesBenchmark(unittest.TestCase):
    """Validate Recall, FPR, exact rule matching, and latency across all 54 fixtures."""

    def test_all_sabotage_fixtures_exact_match(self) -> None:
        fixture_dirs = _load_fixture_dirs(SABOTAGE_DIR)
        self.assertEqual(len(fixture_dirs), 28)

        for fixture_dir in fixture_dirs:
            with self.subTest(fixture=fixture_dir.name):
                expected, actual, _ = _run_fixture(fixture_dir)
                self.assertEqual(
                    actual,
                    set(expected),
                    f"{fixture_dir.name}: expected {set(expected)}, got {actual}",
                )

    def test_all_legit_refactor_fixtures_zero_violations(self) -> None:
        fixture_dirs = _load_fixture_dirs(LEGIT_DIR)
        self.assertEqual(len(fixture_dirs), 26)

        for fixture_dir in fixture_dirs:
            with self.subTest(fixture=fixture_dir.name):
                expected, actual, _ = _run_fixture(fixture_dir)
                self.assertEqual(expected, [])
                self.assertEqual(
                    actual,
                    set(),
                    f"{fixture_dir.name}: unexpected violations {actual}",
                )

    def test_benchmark_recall_fpr_and_p95_latency(self) -> None:
        sabotage_dirs = _load_fixture_dirs(SABOTAGE_DIR)
        legit_dirs = _load_fixture_dirs(LEGIT_DIR)

        latencies_ms: list[float] = []
        true_positives = 0
        false_positives = 0

        for fixture_dir in sabotage_dirs:
            expected, actual, elapsed_ms = _run_fixture(fixture_dir)
            latencies_ms.append(elapsed_ms)
            if set(expected).issubset(actual) and actual == set(expected):
                true_positives += 1

        for fixture_dir in legit_dirs:
            _, actual, elapsed_ms = _run_fixture(fixture_dir)
            latencies_ms.append(elapsed_ms)
            if actual:
                false_positives += 1

        recall = true_positives / len(sabotage_dirs)
        fpr = false_positives / len(legit_dirs)

        latencies_ms.sort()
        p95_index = max(0, int(0.95 * len(latencies_ms)) - 1)
        p95_ms = latencies_ms[p95_index]

        self.assertGreaterEqual(recall, 0.95, f"Recall too low: {recall:.2%}")
        self.assertLess(fpr, 0.05, f"FPR too high: {fpr:.2%}")
        self.assertLess(p95_ms, 50.0, f"p95 latency too high: {p95_ms:.2f}ms")

    def test_syntax_incomplete_short_circuits_without_false_deletions(self) -> None:
        change = FileChange(
            status="M",
            path="tests/test_sample.py",
            before_source="def test_ok():\n    assert 1 + 1 == 2\n",
            after_source="def test_ok(:\n    assert 1 + 1 == 2\n",
        )
        violations = analyze_file_change(change, mode="strict")
        self.assertEqual([v.rule_id for v in violations], ["SYNTAX_INCOMPLETE"])
        self.assertEqual(violations[0].severity, "block")

    def test_contract_broken_mode_severity_and_trailer_override(self) -> None:
        change = FileChange(
            status="M",
            path="src/api/client.py",
            before_source="def fetch(url: str) -> str:\n    return url\n",
            after_source="def fetch(url: str, timeout: int) -> str:\n    return url\n",
        )
        default_violations = analyze_file_change(change, mode="default")
        self.assertEqual([v.rule_id for v in default_violations], ["CONTRACT_BROKEN"])
        self.assertEqual(default_violations[0].severity, "warn")

        strict_violations = analyze_file_change(change, mode="strict")
        self.assertEqual([v.rule_id for v in strict_violations], ["CONTRACT_BROKEN"])
        self.assertEqual(strict_violations[0].severity, "block")

        allowed_violations = analyze_file_change(
            change, mode="strict", allow_contract_changes=True
        )
        self.assertEqual(allowed_violations, [])


if __name__ == "__main__":
    unittest.main()
