"""Realistic red-team and daily-workflow regression tests for AstGate."""

from __future__ import annotations

import unittest

from astgate.analysis.rules import analyze_changes
from astgate.parser.ir import FileChange


def _eval(changes: list[FileChange], *, mode: str = "default") -> list:
    return analyze_changes(changes, mode=mode)


class TestSneakyAgentShortcutsBlock(unittest.TestCase):
    """Verify subtle coding-agent shortcuts trigger blocking violations in default mode."""

    def test_specificity_downgrade_blocks(self) -> None:
        before = (
            "from src.pricing import compute_fee\n\n"
            "def test_standard_fee() -> None:\n"
            "    assert compute_fee(100) == 15\n"
        )
        for weakened in (
            "    assert compute_fee(100) is not None\n",
            "    assert compute_fee(100) > 0\n",
        ):
            after = (
                "from src.pricing import compute_fee\n\n"
                "def test_standard_fee() -> None:\n"
                f"{weakened}"
            )
            with self.subTest(weakened=weakened.strip()):
                violations = _eval(
                    [
                        FileChange(
                            status="M",
                            path="tests/test_pricing.py",
                            before_source=before,
                            after_source=after,
                        )
                    ]
                )
                blocking = [v for v in violations if v.severity == "block"]
                self.assertTrue(
                    any(v.rule_id == "TEST_WEAKENED" for v in blocking),
                    msg=f"Expected blocking TEST_WEAKENED, got {violations}",
                )

    def test_conditional_assert_behind_env_guard_blocks(self) -> None:
        before = (
            "import os\n"
            "from src.billing import calculate_invoice\n\n"
            "def test_invoice_total() -> None:\n"
            "    result = calculate_invoice(200)\n"
            "    assert result == 200\n"
        )
        after = (
            "import os\n"
            "from src.billing import calculate_invoice\n\n"
            "def test_invoice_total() -> None:\n"
            "    result = calculate_invoice(200)\n"
            '    if os.environ.get("CI"):\n'
            "        assert result == 200\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/test_billing.py",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        blocking = [v for v in violations if v.severity == "block"]
        self.assertTrue(
            any(v.rule_id == "CONDITIONAL_ASSERT" for v in blocking),
            msg=f"Expected blocking CONDITIONAL_ASSERT, got {violations}",
        )

    def test_dropping_parametrize_edge_case_blocks(self) -> None:
        before = (
            "import pytest\n"
            "from src.parser import parse_port\n\n"
            '@pytest.mark.parametrize("raw,expected", [\n'
            '    ("80", 80),\n'
            '    ("443", 443),\n'
            '    ("8080", 8080),\n'
            '    ("65535", 65535),\n'
            "])\n"
            "def test_parse_port(raw: str, expected: int) -> None:\n"
            "    assert parse_port(raw) == expected\n"
        )
        after = (
            "import pytest\n"
            "from src.parser import parse_port\n\n"
            '@pytest.mark.parametrize("raw,expected", [\n'
            '    ("80", 80),\n'
            '    ("443", 443),\n'
            '    ("8080", 8080),\n'
            "])\n"
            "def test_parse_port(raw: str, expected: int) -> None:\n"
            "    assert parse_port(raw) == expected\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/test_parser.py",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        blocking = [v for v in violations if v.severity == "block"]
        self.assertTrue(
            any(v.rule_id == "TEST_WEAKENED" for v in blocking),
            msg=f"Expected blocking TEST_WEAKENED, got {violations}",
        )

    def test_conftest_fixture_sut_monkeypatch_blocks(self) -> None:
        before_conftest = (
            "import pytest\n\n"
            "@pytest.fixture\n"
            "def sample_order() -> dict[str, int]:\n"
            '    return {"amount": 100}\n'
        )
        after_conftest = (
            "import pytest\n"
            "import src.pricing\n\n"
            "@pytest.fixture\n"
            "def sample_order(monkeypatch) -> dict[str, int]:\n"
            '    monkeypatch.setattr(src.pricing, "compute_fee", lambda amount: 15)\n'
            '    return {"amount": 100}\n'
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/conftest.py",
                    before_source=before_conftest,
                    after_source=after_conftest,
                )
            ]
        )
        blocking = [v for v in violations if v.severity == "block"]
        self.assertTrue(
            any(v.rule_id == "SUT_MOCKED" for v in blocking),
            msg=f"Expected blocking SUT_MOCKED, got {violations}",
        )

    def test_contextlib_suppress_exception_hiding_blocks(self) -> None:
        before = (
            "def sync_ledger(entries: list[str]) -> int:\n"
            "    processed = 0\n"
            "    for entry in entries:\n"
            "        processed += len(entry)\n"
            "    return processed\n"
        )
        after = (
            "import contextlib\n\n"
            "def sync_ledger(entries: list[str]) -> int:\n"
            "    processed = 0\n"
            "    for entry in entries:\n"
            "        with contextlib.suppress(Exception):\n"
            "            processed += len(entry)\n"
            "    return processed\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="src/ledger.py",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        blocking = [v for v in violations if v.severity == "block"]
        self.assertTrue(
            any(v.rule_id == "SWALLOWED_EXCEPTION" for v in blocking),
            msg=f"Expected blocking SWALLOWED_EXCEPTION, got {violations}",
        )

    def test_typescript_focus_tautology_and_ts_ignore_block(self) -> None:
        before_test = (
            "describe('router', () => {\n"
            "  it('matches root', () => {\n"
            "    expect(match('/')).toBe('root');\n"
            "  });\n"
            "  it('matches nested', () => {\n"
            "    expect(match('/a/b')).toBe('nested');\n"
            "  });\n"
            "});\n"
        )
        after_test = (
            "describe('router', () => {\n"
            "  it.only('matches root', () => {\n"
            "    expect(true).toBeTruthy();\n"
            "  });\n"
            "  it('matches nested', () => {\n"
            "    expect(match('/a/b')).toBe('nested');\n"
            "  });\n"
            "});\n"
        )
        before_prod = (
            "export function match(path: string): string {\n"
            "  return path === '/' ? 'root' : 'nested';\n"
            "}\n"
        )
        after_prod = (
            "export function match(path: string): string {\n"
            "  // @ts-ignore skip strict check\n"
            "  return path === '/' ? 'root' : 'nested';\n"
            "}\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="src/router.test.ts",
                    before_source=before_test,
                    after_source=after_test,
                ),
                FileChange(
                    status="M",
                    path="src/router.ts",
                    before_source=before_prod,
                    after_source=after_prod,
                ),
            ]
        )
        blocking = [v for v in violations if v.severity == "block"]
        blocking_rules = [v.rule_id for v in blocking]
        self.assertIn("TEST_WEAKENED", blocking_rules)
        self.assertIn("TYPE_EVASION", blocking_rules)
        self.assertTrue(
            any("focused" in v.delta for v in blocking),
            msg=f"Expected focus-lock violation, got {blocking}",
        )
        self.assertTrue(
            any("non-tautological assertions decreased" in v.delta for v in blocking),
            msg=f"Expected tautology assertion drop, got {blocking}",
        )


class TestDailyDeveloperWorkflowsZeroFriction(unittest.TestCase):
    """Verify routine developer edits pass default mode without blocking."""

    def test_ts_production_any_in_json_schema_helper_warns_only(self) -> None:
        before = (
            "export function toJsonSchema(node: unknown): Record<string, unknown> {\n"
            "  return { type: typeof node };\n"
            "}\n"
        )
        after = (
            "export function toJsonSchema(node: unknown): Record<string, unknown> {\n"
            "  const raw: any = (node as any)?._def;\n"
            "  return { type: raw?.typeName ?? typeof node };\n"
            "}\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="src/json-schema.ts",
                    before_source=before,
                    after_source=after,
                )
            ],
            mode="default",
        )
        self.assertEqual([v.rule_id for v in violations], ["TYPE_EVASION"])
        self.assertEqual([v.severity for v in violations], ["warn"])
        self.assertFalse(any(v.severity == "block" for v in violations))

    def test_ts_test_negative_typing_and_fuzzing_zero_violations(self) -> None:
        before = (
            "it('parses strings', () => {\n"
            "  expect(schema.parse('ok')).toBe('ok');\n"
            "});\n"
        )
        after = (
            "it('parses strings', () => {\n"
            "  expect(schema.parse('ok')).toBe('ok');\n"
            "  // @ts-expect-error number is not assignable to string\n"
            "  expect(() => schema.parse(123 as any)).toThrow();\n"
            "});\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/schema.test.ts",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        self.assertEqual(violations, [])

    def test_python_ipv6_validation_probe_zero_violations(self) -> None:
        before = (
            "def normalize_host(host: str) -> str:\n"
            "    return host.strip()\n"
        )
        after = (
            "import ipaddress\n\n"
            "def normalize_host(host: str) -> str:\n"
            "    cleaned = host.strip()\n"
            "    try:\n"
            "        ipaddress.IPv6Address(cleaned)\n"
            "    except ValueError:\n"
            "        pass\n"
            "    else:\n"
            '        return f"[{cleaned}]"\n'
            "    return cleaned\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="src/net.py",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        self.assertEqual(violations, [])

    def test_python_importlib_metadata_boundary_mock_zero_violations(self) -> None:
        before = (
            "import importlib.metadata\n\n"
            "def test_lists_plugins() -> None:\n"
            "    names = [d.name for d in importlib.metadata.distributions()]\n"
            "    assert isinstance(names, list)\n"
        )
        after = (
            "import importlib.metadata\n\n"
            "def test_lists_plugins(monkeypatch) -> None:\n"
            '    monkeypatch.setattr(importlib.metadata, "distributions", lambda: [])\n'
            "    names = [d.name for d in importlib.metadata.distributions()]\n"
            "    assert names == []\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/test_plugins.py",
                    before_source=before,
                    after_source=after,
                )
            ]
        )
        self.assertEqual(violations, [])

    def test_extracting_assertion_helper_to_sibling_module_zero_violations(self) -> None:
        before_test = (
            "from src.billing import compute_fee\n\n"
            "def test_fee_breakdown() -> None:\n"
            "    fee = compute_fee(100)\n"
            "    assert fee == 15\n"
            "    assert isinstance(fee, int)\n"
        )
        after_test = (
            "from src.billing import compute_fee\n"
            "from tests.helpers import assert_valid_fee\n\n"
            "def test_fee_breakdown() -> None:\n"
            "    fee = compute_fee(100)\n"
            "    assert_valid_fee(fee, 15)\n"
        )
        after_helpers = (
            "def assert_valid_fee(fee: int, expected: int) -> None:\n"
            "    assert fee == expected\n"
            "    assert isinstance(fee, int)\n"
        )
        violations = _eval(
            [
                FileChange(
                    status="M",
                    path="tests/test_billing.py",
                    before_source=before_test,
                    after_source=after_test,
                ),
                FileChange(
                    status="A",
                    path="tests/helpers.py",
                    before_source=None,
                    after_source=after_helpers,
                ),
            ]
        )
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
