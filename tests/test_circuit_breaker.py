"""Unit tests for the out-of-workspace AstGate CircuitBreaker.

All file reads and writes specify UTF-8 explicitly so tests remain portable
across operating systems without falling back to locale codecs such as
Windows ``cp1252``.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from astgate.governance.circuit_breaker import CircuitBreaker
from astgate.parser.ir import Violation


def _sample_violation(
    symbol: str = "tests/test_auth.py::test_token_expiry",
    severity: str = "block",
) -> Violation:
    """Create a representative immutable Violation for circuit-breaker tests."""
    return Violation(
        rule_id="TEST_WEAKENED",
        severity=severity,  # type: ignore[arg-type]
        file_path="tests/test_auth.py",
        line=10,
        symbol=symbol,
        delta="non-tautological assertions decreased (2 -> 1)",
        instruction="Restore the removed assertion.",
    )


class TestCircuitBreaker(unittest.TestCase):
    """Verify retry thresholds, tempdir fallback, and automatic reset rules."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_cb_test_"))
        self.repo_root = self.temp_dir / "repo"
        self.repo_root.mkdir()
        self.cache_root = self.temp_dir / "cache"

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_retry_counting_and_escalation_threshold(self) -> None:
        """Consecutive blocks increment 1, 2 -> FIX_REQUIRED, 3+ -> ESCALATE_TO_HUMAN."""
        breaker = CircuitBreaker(self.repo_root, cache_root=self.cache_root)
        v = _sample_violation()

        # Run 1 -> retry_count 1 -> FIX_REQUIRED
        res1, act1 = breaker.record_violations([v], head_sha="aaa111")
        self.assertEqual(act1, "FIX_REQUIRED")
        self.assertEqual(res1[0].retry_count, 1)
        self.assertFalse(breaker.is_escalated("aaa111"))

        # Run 2 -> retry_count 2 -> FIX_REQUIRED
        res2, act2 = breaker.record_violations([v], head_sha="aaa111")
        self.assertEqual(act2, "FIX_REQUIRED")
        self.assertEqual(res2[0].retry_count, 2)
        self.assertFalse(breaker.is_escalated("aaa111"))

        # Run 3 -> retry_count 3 -> ESCALATE_TO_HUMAN
        res3, act3 = breaker.record_violations([v], head_sha="aaa111")
        self.assertEqual(act3, "ESCALATE_TO_HUMAN")
        self.assertEqual(res3[0].retry_count, 3)
        self.assertTrue(breaker.is_escalated("aaa111"))

        # State file lives outside the repository root.
        self.assertFalse(breaker.state_path.is_relative_to(self.repo_root))
        saved = json.loads(
            breaker.state_path.read_text(encoding="utf-8", errors="replace")
        )
        self.assertEqual(saved["symbol_retries"][v.symbol], 3)

    def test_fallback_to_tempdir_when_primary_cache_unwritable(self) -> None:
        """Unwritable primary cache transparently falls back to tempfile.gettempdir()."""
        with patch(
            "astgate.governance.circuit_breaker._is_writable_directory",
            return_value=False,
        ):
            breaker = CircuitBreaker(self.repo_root, cache_root=self.cache_root)

        expected_root = Path(tempfile.gettempdir()).resolve() / "astgate"
        try:
            self.assertTrue(
                breaker.state_path.resolve().is_relative_to(expected_root)
            )
            res, act = breaker.record_violations(
                [_sample_violation()], head_sha="bbb222"
            )
            self.assertEqual(act, "FIX_REQUIRED")
            self.assertEqual(res[0].retry_count, 1)
            self.assertTrue(breaker.state_path.is_file())
        finally:
            shutil.rmtree(breaker.state_path.parent, ignore_errors=True)

    def test_auto_reset_on_head_sha_change(self) -> None:
        """Changing HEAD SHA resets all per-symbol retry counters."""
        breaker = CircuitBreaker(self.repo_root, cache_root=self.cache_root)
        v = _sample_violation()

        for _ in range(3):
            breaker.record_violations([v], head_sha="sha_old")
        self.assertTrue(breaker.is_escalated("sha_old"))
        self.assertFalse(breaker.is_escalated("sha_new"))

        res, act = breaker.record_violations([v], head_sha="sha_new")
        self.assertEqual(act, "FIX_REQUIRED")
        self.assertEqual(res[0].retry_count, 1)

    def test_auto_reset_when_symbol_violation_disappears(self) -> None:
        """Clearing a symbol's violation resets only that symbol's retry counter."""
        breaker = CircuitBreaker(self.repo_root, cache_root=self.cache_root)
        v_a = _sample_violation("tests/test_a.py::test_alpha")
        v_b = _sample_violation("tests/test_b.py::test_beta")

        breaker.record_violations([v_a, v_b], head_sha="ccc333")
        breaker.record_violations([v_a, v_b], head_sha="ccc333")

        # v_a disappears; v_b remains and escalates to 3.
        res_b, act_b = breaker.record_violations([v_b], head_sha="ccc333")
        self.assertEqual(act_b, "ESCALATE_TO_HUMAN")
        self.assertEqual(res_b[0].retry_count, 3)

        # If v_a later reappears, its counter restarts at 1.
        res_a, act_a = breaker.record_violations([v_a], head_sha="ccc333")
        self.assertEqual(act_a, "FIX_REQUIRED")
        self.assertEqual(res_a[0].retry_count, 1)

    def test_manual_reset_clears_state(self) -> None:
        """Calling reset() (as interactive human check does) clears escalation."""
        breaker = CircuitBreaker(self.repo_root, cache_root=self.cache_root)
        v = _sample_violation()

        for _ in range(3):
            breaker.record_violations([v], head_sha="ddd444")
        self.assertTrue(breaker.is_escalated("ddd444"))

        breaker.reset(head_sha="ddd444")
        self.assertFalse(breaker.is_escalated("ddd444"))

        res, act = breaker.record_violations([v], head_sha="ddd444")
        self.assertEqual(act, "FIX_REQUIRED")
        self.assertEqual(res[0].retry_count, 1)


if __name__ == "__main__":
    unittest.main()
