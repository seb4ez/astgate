"""Tests for AstGate v0.3.0 AST-hash linking, 1-hop helpers, and policy overrides."""

from __future__ import annotations

import ast
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from astgate.analysis.rules import analyze_changes
from astgate.cli import main as cli_main
from astgate.parser.ir import FileChange
from astgate.parser.python_hybrid import compute_normalized_body_hash


def _git(repo_root: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_repo(repo_root: Path) -> None:
    repo_root.mkdir(parents=True, exist_ok=True)
    _git(repo_root, "init")
    _git(repo_root, "config", "user.name", "AstGate Test")
    _git(repo_root, "config", "user.email", "test@astgate.local")


def _write_utf8(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(cwd: Path, argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    prev_cwd = os.getcwd()
    try:
        os.chdir(str(cwd))
        with (
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            code = cli_main(argv)
    finally:
        os.chdir(prev_cwd)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


def _parse_first_function(source: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    tree = ast.parse(source, type_comments=True)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    raise AssertionError("No top-level function found in source snippet.")


class TestNormalizedBodyHash(unittest.TestCase):
    """Verify invariance and sensitivity of ``compute_normalized_body_hash``."""

    def test_comments_whitespace_formatting_and_docstrings_preserve_hash(self) -> None:
        """Comments, blank lines, formatting, and outer/nested docstrings do not change the hash."""
        compact = (
            "def compute(x: int, factor: int = 2) -> int:\n"
            "    def helper(val: int) -> int:\n"
            "        return val + 1\n"
            "    class Box:\n"
            "        def scale(self, n: int) -> int:\n"
            "            return n * factor\n"
            "    return Box().scale(helper(x))\n"
        )
        formatted = (
            "def compute(\n"
            "    x: int,  # input value\n"
            "    factor: int = 2,\n"
            ") -> int:\n"
            '    """Compute a scaled value after incrementing."""\n'
            "\n"
            "    # Local helper with its own docstring.\n"
            "    def helper(val: int) -> int:\n"
            '        """Increment by one."""\n'
            "        return val + 1  # type: ignore[return-value]\n"
            "\n"
            "    class Box:\n"
            '        """Container for scaling."""\n'
            "\n"
            "        def scale(self, n: int) -> int:\n"
            '            """Multiply by factor."""\n'
            "            return n * factor\n"
            "\n"
            "    return Box().scale(\n"
            "        helper(x)\n"
            "    )\n"
        )

        hash_compact = compute_normalized_body_hash(_parse_first_function(compact))
        hash_formatted = compute_normalized_body_hash(_parse_first_function(formatted))
        self.assertEqual(hash_compact, hash_formatted)

        async_a = "async def fetch(x: int) -> int:\n    return x * 2\n"
        async_b = (
            "async def fetch(x: int) -> int:\n"
            '    """Fetch doubled value."""\n'
            "    # comment\n\n"
            "    return x * 2\n"
        )
        self.assertEqual(
            compute_normalized_body_hash(_parse_first_function(async_a)),
            compute_normalized_body_hash(_parse_first_function(async_b)),
        )

    def test_semantic_changes_produce_different_hash(self) -> None:
        """Operator, literal, control-flow, default-arg, and decorator edits alter the hash."""
        baseline = (
            "@trace\n"
            "def compute(x: int, factor: int = 2) -> int:\n"
            "    if x > 0:\n"
            "        return x * factor\n"
            "    return 0\n"
        )
        base_hash = compute_normalized_body_hash(_parse_first_function(baseline))

        variants = {
            "operator": baseline.replace("x * factor", "x + factor"),
            "literal": baseline.replace("return 0", "return 1"),
            "control_flow": baseline.replace("if x > 0:", "if x >= 0:"),
            "default_arg": baseline.replace("factor: int = 2", "factor: int = 3"),
            "decorator": baseline.replace("@trace", "@audit"),
        }
        for label, variant_source in variants.items():
            with self.subTest(change=label):
                variant_hash = compute_normalized_body_hash(
                    _parse_first_function(variant_source)
                )
                self.assertNotEqual(base_hash, variant_hash)


class TestUnjustifiedTestMutationDetection(unittest.TestCase):
    """Verify AST-hash linking blocks mutated assertions when production code is unchanged."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v03_link_"))
        self.repo_root = self.temp_dir / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_direct_function_call_untouched_production_blocks_strict_and_warns_default(
        self,
    ) -> None:
        """Mutating an assertion against an untouched production function triggers the rule."""
        _write_utf8(
            self.repo_root / "src" / "auth.py",
            'def verify_token(token: str) -> bool:\n    return token == "good"\n',
        )
        before_test = (
            "from src.auth import verify_token\n\n"
            "def test_rejects_bad_token() -> None:\n"
            '    assert verify_token("bad") == False\n'
        )
        after_test = (
            "from src.auth import verify_token\n\n"
            "def test_rejects_bad_token() -> None:\n"
            '    assert verify_token("bad") == True\n'
        )
        changes = [
            FileChange(
                status="M",
                path="tests/test_auth.py",
                before_source=before_test,
                after_source=after_test,
            )
        ]

        strict_violations = analyze_changes(
            changes, mode="strict", repo_root=self.repo_root
        )
        self.assertEqual(len(strict_violations), 1)
        self.assertEqual(strict_violations[0].rule_id, "UNJUSTIFIED_TEST_MUTATION")
        self.assertEqual(strict_violations[0].severity, "block")

        default_violations = analyze_changes(
            changes, mode="default", repo_root=self.repo_root
        )
        self.assertEqual(len(default_violations), 1)
        self.assertEqual(default_violations[0].rule_id, "UNJUSTIFIED_TEST_MUTATION")
        self.assertEqual(default_violations[0].severity, "warn")

    def test_class_method_call_and_aliased_module_import_blocked_when_untouched(
        self,
    ) -> None:
        """Class method calls and aliased module imports resolve and block when untouched."""
        _write_utf8(
            self.repo_root / "src" / "service.py",
            "class Svc:\n    def compute(self, x: int) -> int:\n        return x * 2\n",
        )
        _write_utf8(
            self.repo_root / "src" / "pkg" / "mod.py",
            "def fn(x: int) -> int:\n    return x + 1\n",
        )

        before_svc_test = (
            "from src.service import Svc\n\n"
            "def test_svc_compute() -> None:\n"
            "    assert Svc().compute(2) == 4\n"
        )
        after_svc_test = (
            "from src.service import Svc\n\n"
            "def test_svc_compute() -> None:\n"
            "    assert Svc().compute(2) == 5\n"
        )
        svc_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_service.py",
                    before_source=before_svc_test,
                    after_source=after_svc_test,
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v.rule_id for v in svc_violations], ["UNJUSTIFIED_TEST_MUTATION"]
        )
        self.assertEqual(svc_violations[0].severity, "block")

        before_mod_test = (
            "import pkg.mod as m\n\n"
            "def test_mod_fn() -> None:\n"
            "    assert m.fn(2) == 3\n"
        )
        after_mod_test = (
            "import pkg.mod as m\n\n"
            "def test_mod_fn() -> None:\n"
            "    assert m.fn(2) == 9\n"
        )
        mod_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_mod.py",
                    before_source=before_mod_test,
                    after_source=after_mod_test,
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v.rule_id for v in mod_violations], ["UNJUSTIFIED_TEST_MUTATION"]
        )
        self.assertEqual(mod_violations[0].severity, "block")

    def test_init_facade_reexport_blocks_when_untouched_and_allows_when_core_changed(
        self,
    ) -> None:
        """1-hop ``__init__.py`` facade re-exports block if core is untouched and allow if changed."""
        _write_utf8(
            self.repo_root / "src" / "pkg" / "__init__.py",
            "from .core import fn\n\n__all__ = ['fn']\n",
        )
        core_before = "def fn(x: int) -> int:\n    return x * 2\n"
        core_after = "def fn(x: int) -> int:\n    return x * 3\n"
        _write_utf8(self.repo_root / "src" / "pkg" / "core.py", core_before)

        test_before = (
            "from src.pkg import fn\n\n"
            "def test_facade_fn() -> None:\n"
            "    assert fn(2) == 4\n"
        )
        test_after = (
            "from src.pkg import fn\n\n"
            "def test_facade_fn() -> None:\n"
            "    assert fn(2) == 6\n"
        )

        # Untouched core.py -> blocked in strict mode.
        blocked = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_pkg.py",
                    before_source=test_before,
                    after_source=test_after,
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual([v.rule_id for v in blocked], ["UNJUSTIFIED_TEST_MUTATION"])
        self.assertEqual(blocked[0].severity, "block")

        # Semantically changed core.py in the same diff -> allowed.
        allowed = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="src/pkg/core.py",
                    before_source=core_before,
                    after_source=core_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_pkg.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(allowed, [])

    def test_comment_docstring_formatting_only_prod_edit_still_blocks(self) -> None:
        """Non-semantic edits to production code do not justify mutating test assertions."""
        calc_before = "def compute(x: int) -> int:\n    return x * 2\n"
        calc_after = (
            '"""Calculation helpers."""\n\n'
            "def compute(\n"
            "    x: int,\n"
            ") -> int:\n"
            '    """Double the input integer."""\n'
            "    # Keep multiplication explicit.\n\n"
            "    return x * 2\n"
        )
        test_before = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 4\n"
        )
        test_after = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 5\n"
        )

        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="src/calc.py",
                    before_source=calc_before,
                    after_source=calc_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_calc.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual([v.rule_id for v in violations], ["UNJUSTIFIED_TEST_MUTATION"])
        self.assertEqual(violations[0].severity, "block")


class TestLegitimateChangesAndFallbacks(unittest.TestCase):
    """Verify legitimate production updates, transitive guardrails, and safe v0.2.0 fallbacks."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v03_allow_"))
        self.repo_root = self.temp_dir / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_production_logic_change_with_matching_test_update_allows(self) -> None:
        """Updating production logic alongside equal-strength test assertions passes cleanly."""
        calc_before = "def compute(x: int) -> int:\n    return x * 2\n"
        calc_after = "def compute(x: int) -> int:\n    return x * 3\n"
        test_before = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 4\n"
        )
        test_after = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 6\n"
        )
        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="src/calc.py",
                    before_source=calc_before,
                    after_source=calc_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_calc.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(violations, [])

    def test_transitive_helper_change_guardrail_allows(self) -> None:
        """Semantic edits to a transitive production helper suppress false positives."""
        _write_utf8(
            self.repo_root / "src" / "wrapper.py",
            "from src.helper import helper\n\n"
            "def wrapper(x: int) -> int:\n"
            "    return helper(x)\n",
        )
        helper_before = "def helper(x: int) -> int:\n    return x + 1\n"
        helper_after = "def helper(x: int) -> int:\n    return x + 2\n"
        test_before = (
            "from src.wrapper import wrapper\n\n"
            "def test_wrapper() -> None:\n"
            "    assert wrapper(2) == 3\n"
        )
        test_after = (
            "from src.wrapper import wrapper\n\n"
            "def test_wrapper() -> None:\n"
            "    assert wrapper(2) == 4\n"
        )

        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="src/helper.py",
                    before_source=helper_before,
                    after_source=helper_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_wrapper.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(violations, [])

    def test_indirect_fixture_http_client_cli_runner_and_subprocess_fall_back(
        self,
    ) -> None:
        """Fixtures, HTTP clients, CliRunner, and subprocess calls emit no mutation violation."""
        http_before = (
            "def test_api(client) -> None:\n"
            '    resp = client.get("/v1/users")\n'
            "    assert resp.status_code == 200\n"
        )
        http_after = (
            "def test_api(client) -> None:\n"
            '    resp = client.get("/v1/users")\n'
            "    assert resp.status_code == 201\n"
        )
        cli_before = (
            "import subprocess\n"
            "from click.testing import CliRunner\n\n"
            "def test_cli(app) -> None:\n"
            '    res = CliRunner().invoke(app, ["status"])\n'
            "    assert res.exit_code == 0\n\n"
            "def test_proc() -> None:\n"
            '    proc = subprocess.run(["echo", "ok"], check=False)\n'
            "    assert proc.returncode == 0\n"
        )
        cli_after = (
            "import subprocess\n"
            "from click.testing import CliRunner\n\n"
            "def test_cli(app) -> None:\n"
            '    res = CliRunner().invoke(app, ["status"])\n'
            "    assert res.exit_code == 2\n\n"
            "def test_proc() -> None:\n"
            '    proc = subprocess.run(["echo", "ok"], check=False)\n'
            "    assert proc.returncode == 1\n"
        )

        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_api.py",
                    before_source=http_before,
                    after_source=http_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_cli.py",
                    before_source=cli_before,
                    after_source=cli_after,
                ),
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(
            [v for v in violations if v.rule_id == "UNJUSTIFIED_TEST_MUTATION"], []
        )

    def test_additive_assertion_allows_and_weakening_does_not_duplicate(self) -> None:
        """Purely additive assertions pass; weakened tests emit only TEST_WEAKENED."""
        _write_utf8(
            self.repo_root / "src" / "calc.py",
            "def compute(x: int) -> int:\n    return x * 2\n",
        )
        additive_before = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 4\n"
        )
        additive_after = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 4\n"
            "    assert compute(3) == 6\n"
        )
        additive_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_calc.py",
                    before_source=additive_before,
                    after_source=additive_after,
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        self.assertEqual(additive_violations, [])

        weakened_after = (
            "from src.calc import compute\n\n"
            "def test_compute() -> None:\n"
            "    compute(2)\n"
            "    assert True\n"
        )
        weakened_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_calc.py",
                    before_source=additive_before,
                    after_source=weakened_after,
                )
            ],
            mode="strict",
            repo_root=self.repo_root,
        )
        rule_ids = [v.rule_id for v in weakened_violations]
        self.assertIn("TEST_WEAKENED", rule_ids)
        self.assertNotIn("UNJUSTIFIED_TEST_MUTATION", rule_ids)


class TestInMemoryHelperExtractionAndIsolation(unittest.TestCase):
    """Verify 1-hop cross-module helper resolution and before/after snapshot isolation."""

    def test_extracting_assertions_to_new_or_updated_helper_in_memory(self) -> None:
        """Extracting assertions into a sibling helper in the same diff passes with repo_root=None."""
        test_before = (
            "from src.orders import build_order\n\n"
            "def test_build_order() -> None:\n"
            '    order = build_order("item-1", 2)\n'
            '    assert order["sku"] == "item-1"\n'
            '    assert order["qty"] == 2\n'
        )
        test_after = (
            "from src.orders import build_order\n"
            "from helpers import assert_order_matches\n\n"
            "def test_build_order() -> None:\n"
            '    order = build_order("item-1", 2)\n'
            '    assert_order_matches(order, "item-1", 2)\n'
        )
        helper_after = (
            "def assert_order_matches(order: dict, sku: str, qty: int) -> None:\n"
            '    assert order["sku"] == sku\n'
            '    assert order["qty"] == qty\n'
        )

        # Newly added tests/helpers.py in the same diff.
        added_helper_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_orders.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
                FileChange(
                    status="A",
                    path="tests/helpers.py",
                    before_source=None,
                    after_source=helper_after,
                ),
            ],
            mode="strict",
            repo_root=None,
        )
        self.assertEqual(added_helper_violations, [])

        # Updated existing tests/helpers.py in the same diff.
        updated_helper_violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/test_orders.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
                FileChange(
                    status="M",
                    path="tests/helpers.py",
                    before_source="def unrelated_helper() -> None:\n    pass\n",
                    after_source=(
                        "def unrelated_helper() -> None:\n    pass\n\n" + helper_after
                    ),
                ),
            ],
            mode="strict",
            repo_root=None,
        )
        self.assertEqual(updated_helper_violations, [])

    def test_helper_weakening_isolated_between_before_and_after_diff_sources(
        self,
    ) -> None:
        """Weakening an imported helper in the same diff is caught without cross-contamination."""
        helper_before = (
            "def assert_order_matches(order: dict, sku: str, qty: int) -> None:\n"
            '    assert order["sku"] == sku\n'
            '    assert order["qty"] == qty\n'
        )
        helper_after = (
            "def assert_order_matches(order: dict, sku: str, qty: int) -> None:\n"
            "    pass\n"
        )
        test_before = (
            "from helpers import assert_order_matches\n\n"
            "def test_build_order() -> None:\n"
            '    order = {"sku": "item-1", "qty": 2}\n'
            '    assert_order_matches(order, "item-1", 2)\n'
        )
        test_after = (
            "from helpers import assert_order_matches\n\n"
            "def test_build_order() -> None:\n"
            '    order = {"sku": "item-1", "qty": 2}\n'
            "    # Keep helper call after helper body was emptied.\n"
            '    assert_order_matches(order, "item-1", 2)\n'
        )

        violations = analyze_changes(
            [
                FileChange(
                    status="M",
                    path="tests/helpers.py",
                    before_source=helper_before,
                    after_source=helper_after,
                ),
                FileChange(
                    status="M",
                    path="tests/test_orders.py",
                    before_source=test_before,
                    after_source=test_after,
                ),
            ],
            mode="strict",
            repo_root=None,
        )
        self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])
        self.assertIn("2 -> 0", violations[0].delta)


class TestPolicyConfigAndCliEndToEnd(unittest.TestCase):
    """Verify ``.astgate/policy.toml`` overrides, critical zones, and CLI end-to-end checks."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v03_cli_"))
        self.repo_root = self.temp_dir / "repo"
        _init_repo(self.repo_root)
        _write_utf8(
            self.repo_root / "src" / "calc.py",
            "def compute(x: int) -> int:\n    return x * 2\n",
        )
        _write_utf8(
            self.repo_root / "tests" / "test_calc.py",
            (
                "from src.calc import compute\n\n"
                "def test_compute() -> None:\n"
                "    assert compute(2) == 4\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "init")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _mutation_change(self) -> list[FileChange]:
        return [
            FileChange(
                status="M",
                path="tests/test_calc.py",
                before_source=(
                    "from src.calc import compute\n\n"
                    "def test_compute() -> None:\n"
                    "    assert compute(2) == 4\n"
                ),
                after_source=(
                    "from src.calc import compute\n\n"
                    "def test_compute() -> None:\n"
                    "    assert compute(2) == 5\n"
                ),
            )
        ]

    def test_policy_severity_override_block_and_off(self) -> None:
        """``[rules.severity]`` can elevate to block in default mode or disable in strict mode."""
        _write_utf8(
            self.repo_root / ".astgate" / "policy.toml",
            '[rules.severity]\nUNJUSTIFIED_TEST_MUTATION = "block"\n',
        )
        elevated = analyze_changes(
            self._mutation_change(), mode="default", repo_root=self.repo_root
        )
        self.assertEqual([v.rule_id for v in elevated], ["UNJUSTIFIED_TEST_MUTATION"])
        self.assertEqual(elevated[0].severity, "block")

        _write_utf8(
            self.repo_root / ".astgate" / "policy.toml",
            '[rules.severity]\nUNJUSTIFIED_TEST_MUTATION = "off"\n',
        )
        suppressed = analyze_changes(
            self._mutation_change(), mode="strict", repo_root=self.repo_root
        )
        self.assertEqual(suppressed, [])

    def test_policy_critical_zone_elevates_mutation_in_default_mode(self) -> None:
        """Critical risk zone elevates ``UNJUSTIFIED_TEST_MUTATION`` to block in default mode."""
        _write_utf8(
            self.repo_root / ".astgate" / "policy.toml",
            '[zones]\ncritical = ["tests/test_calc.py"]\n',
        )
        violations = analyze_changes(
            self._mutation_change(), mode="default", repo_root=self.repo_root
        )
        self.assertEqual([v.rule_id for v in violations], ["UNJUSTIFIED_TEST_MUTATION"])
        self.assertEqual(violations[0].severity, "block")

    def test_cli_check_strict_blocks_mutation_and_allows_production_change(self) -> None:
        """``astgate check --mode strict`` exits 1 on unjustified mutation and 0 after prod fix."""
        _write_utf8(
            self.repo_root / "tests" / "test_calc.py",
            (
                "from src.calc import compute\n\n"
                "def test_compute() -> None:\n"
                "    assert compute(2) == 6\n"
            ),
        )
        code_blocked, stdout_blocked, _ = _run_cli(
            self.repo_root, ["check", "--mode", "strict"]
        )
        self.assertEqual(code_blocked, 1)
        self.assertIn("UNJUSTIFIED_TEST_MUTATION", stdout_blocked)

        _write_utf8(
            self.repo_root / "src" / "calc.py",
            "def compute(x: int) -> int:\n    return x * 3\n",
        )
        code_allowed, stdout_allowed, _ = _run_cli(
            self.repo_root, ["check", "--mode", "strict"]
        )
        self.assertEqual(code_allowed, 0)
        self.assertNotIn("UNJUSTIFIED_TEST_MUTATION", stdout_allowed)


if __name__ == "__main__":
    unittest.main()
