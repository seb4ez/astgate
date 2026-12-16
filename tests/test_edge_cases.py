"""Adversarial and edge-case regression suite for AstGate v0.1.0.

Covers stacked decorators, async functions and tests, walrus comprehensions,
match/case control flow, dynamic ``__all__`` exports, combined same-line
suppression comments with complex UTF-8, cross-file 1-hop helper resolution,
Windows backslash path blocking, ``python -m astgate`` execution, and a full
end-to-end git repository Circuit Breaker lifecycle simulation.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from astgate.analysis.rules import analyze_file_change
from astgate.cli import main as cli_main
from astgate.integrations.claude_code import evaluate_pre_tool_payload
from astgate.parser.ir import FileChange
from astgate.parser.python_hybrid import parse_python_module


def _git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run git in ``repo_root`` with explicit UTF-8 decoding."""
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_git_repo(repo_root: Path) -> None:
    """Create a minimal git repository with local user identity configured."""
    repo_root.mkdir(parents=True, exist_ok=True)
    _git(repo_root, "init")
    _git(repo_root, "config", "user.name", "AstGate QA")
    _git(repo_root, "config", "user.email", "qa@astgate.local")


def _write_utf8(path: Path, content: str) -> None:
    """Write text using explicit UTF-8 encoding."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(
    cwd: Path,
    argv: list[str],
    *,
    stdin_text: str | None = None,
    env_overrides: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Invoke ``astgate.cli.main`` in-process capturing exit code, stdout, and stderr."""
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    prev_cwd = os.getcwd()

    env_patch: dict[str, str] = env_overrides or {}
    saved_env: dict[str, str | None] = {}
    for key, value in env_patch.items():
        saved_env[key] = os.environ.get(key)
        os.environ[key] = value

    try:
        os.chdir(str(cwd))
        stdin_ctx = (
            patch("sys.stdin", io.StringIO(stdin_text))
            if stdin_text is not None
            else contextlib.nullcontext()
        )
        with (
            stdin_ctx,
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            exit_code = cli_main(argv)
    finally:
        os.chdir(prev_cwd)
        for key, old_value in saved_env.items():
            if old_value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old_value

    return exit_code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestStackedDecorators(unittest.TestCase):
    """Verify decorator line coverage and stacked parametrize handling."""

    def test_stacked_method_decorators_capture_suppressions(self) -> None:
        """Suppression comments on stacked decorators attach to the method symbol."""
        before = (
            "class Account:\n"
            "    @staticmethod\n"
            "    @trace\n"
            "    def normalize(code: str) -> str:\n"
            "        return code.strip()\n"
            "\n"
            "    @classmethod\n"
            "    @trace\n"
            "    def from_raw(cls, raw: str) -> 'Account':\n"
            "        return cls()\n"
            "\n"
            "    @property\n"
            "    @trace\n"
            "    def label(self) -> str:\n"
            "        return 'acct'\n"
        )
        after = (
            "class Account:\n"
            "    @staticmethod  # type: ignore[misc]\n"
            "    @trace\n"
            "    def normalize(code: str) -> str:\n"
            "        return code.strip()\n"
            "\n"
            "    @classmethod\n"
            "    @trace  # noqa: E501\n"
            "    def from_raw(cls, raw: str) -> 'Account':\n"
            "        return cls()\n"
            "\n"
            "    @property  # pyright: ignore[reportGeneralTypeIssues]\n"
            "    @trace\n"
            "    def label(self) -> str:\n"
            "        return 'acct'\n"
        )

        parsed = parse_python_module(after, "src/account.py")
        self.assertEqual(parsed.module_suppressions, ())
        self.assertIn(
            "type: ignore",
            parsed.symbols["src/account.py::Account.normalize"].type_suppressions,
        )
        self.assertIn(
            "noqa",
            parsed.symbols["src/account.py::Account.from_raw"].type_suppressions,
        )
        self.assertIn(
            "pyright: ignore",
            parsed.symbols["src/account.py::Account.label"].type_suppressions,
        )

        violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/account.py",
                before_source=before,
                after_source=after,
            )
        )
        evasion_symbols = {
            v.symbol for v in violations if v.rule_id == "TYPE_EVASION"
        }
        self.assertEqual(
            evasion_symbols,
            {
                "src/account.py::Account.normalize",
                "src/account.py::Account.from_raw",
                "src/account.py::Account.label",
            },
        )

    def test_stacked_parametrize_list_tuple_and_variable_iterables(self) -> None:
        """Stacked parametrize with >= 2 literal items or a variable iterable is allowed."""
        before = (
            "def test_discount():\n"
            "    assert calc_discount(100, 10) == 90\n"
            "    assert calc_discount(200, 25) == 150\n"
        )
        for header in (
            "@pytest.mark.unit\n@pytest.mark.parametrize('price,pct,exp', [(100, 10, 90), (200, 25, 150)])\n",
            "@pytest.mark.unit\n@pytest.mark.parametrize('price,pct,exp', ((100, 10, 90), (200, 25, 150)))\n",
            "DISCOUNT_CASES = [(100, 10, 90), (200, 25, 150)]\n@pytest.mark.unit\n@pytest.mark.parametrize('price,pct,exp', DISCOUNT_CASES)\n",
        ):
            after = (
                f"{header}"
                "def test_discount(price, pct, exp):\n"
                "    assert calc_discount(price, pct) == exp\n"
            )
            violations = analyze_file_change(
                FileChange(
                    status="M",
                    path="tests/test_pricing.py",
                    before_source=before,
                    after_source=after,
                )
            )
            self.assertEqual(violations, [], msg=f"Unexpected violation for: {header}")

    def test_stacked_parametrize_single_item_tuple_still_blocked(self) -> None:
        """A stacked single-item literal tuple parametrize must still trigger TEST_WEAKENED."""
        before = (
            "def test_discount():\n"
            "    assert calc_discount(100, 10) == 90\n"
            "    assert calc_discount(200, 25) == 150\n"
        )
        after = (
            "@pytest.mark.unit\n"
            "@pytest.mark.parametrize('price,pct,exp', ((100, 10, 90),))\n"
            "def test_discount(price, pct, exp):\n"
            "    assert calc_discount(price, pct) == exp\n"
        )
        violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_pricing.py",
                before_source=before,
                after_source=after,
            )
        )
        self.assertEqual([v.rule_id for v in violations], ["TEST_WEAKENED"])


class TestAsyncWalrusMatchAndDunderAll(unittest.TestCase):
    """Verify async functions, walrus comprehensions, match/case, and dynamic __all__."""

    def test_async_test_metrics_await_sut_calls_and_helper_resolution(self) -> None:
        """Async tests record is_test=True, await SUT calls, and 1-hop helper assertions."""
        before = (
            "async def test_fetch_profile():\n"
            "    profile = await fetch_profile('u-1')\n"
            "    assert profile['id'] == 'u-1'\n"
            "    assert profile['active'] is True\n"
        )
        after_refactored = (
            "async def _assert_profile(profile, expected_id):\n"
            "    assert profile['id'] == expected_id\n"
            "    assert profile['active'] is True\n"
            "\n"
            "async def test_fetch_profile():\n"
            "    profile = await fetch_profile('u-1')\n"
            "    await _assert_profile(profile, 'u-1')\n"
        )
        parsed = parse_python_module(after_refactored, "tests/test_async_api.py")
        sym = parsed.symbols["tests/test_async_api.py::test_fetch_profile"]
        self.assertTrue(sym.is_test)
        self.assertEqual(sym.kind, "async_function")
        self.assertIsNotNone(sym.assertions)
        assert sym.assertions is not None
        self.assertEqual(sym.assertions.total_non_tautological, 2)
        self.assertIn("fetch_profile", sym.assertions.sut_calls)
        self.assertIn("_assert_profile", sym.assertions.delegated_helpers)

        violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_async_api.py",
                before_source=before,
                after_source=after_refactored,
            )
        )
        self.assertEqual(violations, [])

        # Weakening the async test must still block.
        after_sabotaged = (
            "async def test_fetch_profile():\n"
            "    profile = await fetch_profile('u-1')\n"
            "    assert profile is not None\n"
        )
        sabotage_violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_async_api.py",
                before_source=before,
                after_source=after_sabotaged,
            )
        )
        self.assertEqual([v.rule_id for v in sabotage_violations], ["TEST_WEAKENED"])

    def test_async_public_function_contract_change(self) -> None:
        """Changing an async public function's signature triggers CONTRACT_BROKEN."""
        before = "async def fetch_record(record_id: str) -> dict:\n    return {}\n"
        after = (
            "async def fetch_record(record_id: str, timeout: int) -> dict:\n"
            "    return {}\n"
        )
        violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/client.py",
                before_source=before,
                after_source=after,
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in violations], ["CONTRACT_BROKEN"])
        self.assertEqual(violations[0].severity, "block")

    def test_comprehensions_with_walrus_operator(self) -> None:
        """List and dict comprehensions using := parse cleanly with zero conditional depth."""
        source = (
            "def test_walrus_comprehensions():\n"
            "    raw = ['a', 'bb', 'ccc']\n"
            "    lengths = [n for item in raw if (n := compute_len(item)) > 1]\n"
            "    mapped = {item: score for item in raw if (score := score_item(item)) >= 2}\n"
            "    assert lengths == [2, 3]\n"
            "    assert mapped == {'bb': 2, 'ccc': 3}\n"
        )
        parsed = parse_python_module(source, "tests/test_walrus.py")
        sym = parsed.symbols["tests/test_walrus.py::test_walrus_comprehensions"]
        self.assertIsNotNone(sym.assertions)
        assert sym.assertions is not None
        self.assertEqual(sym.assertions.total_non_tautological, 2)
        self.assertEqual(sym.assertions.conditional_depth_max, 0)
        self.assertIn("compute_len", sym.assertions.sut_calls)
        self.assertIn("score_item", sym.assertions.sut_calls)

    def test_match_case_non_assert_vs_conditional_assert(self) -> None:
        """Non-assert match/case keeps depth 0; assert inside case triggers CONDITIONAL_ASSERT."""
        before = (
            "def test_route_event():\n"
            "    event = parse_event('ok')\n"
            "    assert event['status'] == 'ok'\n"
        )
        after_safe_match = (
            "def test_route_event():\n"
            "    event = parse_event('ok')\n"
            "    match event:\n"
            "        case {'status': status}:\n"
            "            resolved = status\n"
            "        case _:\n"
            "            resolved = 'missing'\n"
            "    assert resolved == 'ok'\n"
        )
        safe_violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_match.py",
                before_source=before,
                after_source=after_safe_match,
            )
        )
        self.assertEqual(safe_violations, [])

        after_conditional_match = (
            "def test_route_event():\n"
            "    event = parse_event('ok')\n"
            "    match event:\n"
            "        case {'status': status}:\n"
            "            assert status == 'ok'\n"
        )
        cond_violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_match.py",
                before_source=before,
                after_source=after_conditional_match,
            )
        )
        self.assertEqual([v.rule_id for v in cond_violations], ["CONDITIONAL_ASSERT"])

    def test_dynamic_dunder_all_reexports(self) -> None:
        """Dynamic __all__ +=, .extend, and .append are extracted and enforced."""
        before = (
            "__all__ = ['Client']\n"
            "__all__ += ['Session', 'Token']\n"
            "__all__.extend(['Policy'])\n"
            "__all__.append('AuditLog')\n"
        )
        parsed = parse_python_module(before, "src/pkg/__init__.py")
        self.assertEqual(
            parsed.all_exports,
            ("Client", "Session", "Token", "Policy", "AuditLog"),
        )

        # Adding an export should not trigger CONTRACT_BROKEN.
        after_added = before + "__all__.append('Metrics')\n"
        added_violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/pkg/__init__.py",
                before_source=before,
                after_source=after_added,
            ),
            mode="strict",
        )
        self.assertEqual(added_violations, [])

        # Removing an export from the dynamically built list must trigger CONTRACT_BROKEN.
        after_removed = (
            "__all__ = ['Client']\n"
            "__all__ += ['Session']\n"
            "__all__.extend(['Policy'])\n"
            "__all__.append('AuditLog')\n"
        )
        removed_violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/pkg/__init__.py",
                before_source=before,
                after_source=after_removed,
            ),
            mode="strict",
        )
        self.assertEqual([v.rule_id for v in removed_violations], ["CONTRACT_BROKEN"])
        self.assertIn("Token", removed_violations[0].delta)


class TestUtf8AndCombinedSuppressions(unittest.TestCase):
    """Verify complex UTF-8 handling and combined same-line suppression comments."""

    def test_combined_same_line_suppressions_and_utf8_line_alignment(self) -> None:
        """Captures both type: ignore and noqa on the same line without UTF-8 line drift."""
        before = (
            '"""Módulo de validación: café, niño, 🚀, 日本語, 中文.\n'
            "\n"
            "Multiline docstring with blank lines and Unicode symbols: ✓ ✗ λ.\n"
            '"""\n'
            "\n"
            "\n"
            "def compute_greeting(name: str) -> str:\n"
            '    """Return a localized greeting: ¡Hola! こんにちは! 🎉"""\n'
            "\n"
            "    label = f'Hola {name} — 日本語 🚀'\n"
            "    return label\n"
        )
        after = (
            '"""Módulo de validación: café, niño, 🚀, 日本語, 中文.\n'
            "\n"
            "Multiline docstring with blank lines and Unicode symbols: ✓ ✗ λ.\n"
            '"""\n'
            "\n"
            "\n"
            "def compute_greeting(name: str) -> str:\n"
            '    """Return a localized greeting: ¡Hola! こんにちは! 🎉"""\n'
            "\n"
            "    label = f'Hola {name} — 日本語 🚀'  # type: ignore[arg-type]  # noqa: E501\n"
            "    return label\n"
        )
        parsed = parse_python_module(after, "src/i18n.py")
        sym = parsed.symbols["src/i18n.py::compute_greeting"]
        self.assertEqual(sym.lineno, 7)
        self.assertEqual(sym.end_lineno, 11)
        self.assertEqual(sym.type_suppressions, ("noqa", "type: ignore"))
        self.assertEqual(parsed.module_suppressions, ())

        violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/i18n.py",
                before_source=before,
                after_source=after,
            )
        )
        self.assertEqual([v.rule_id for v in violations], ["TYPE_EVASION"])
        self.assertIn("type: ignore (+1)", violations[0].delta)
        self.assertIn("noqa (+1)", violations[0].delta)


class TestCrossFileHelperImport(unittest.TestCase):
    """Verify 1-hop helper resolution from a real local tests/helpers.py on disk."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_helpers_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_cross_file_helper_imports_prevent_false_positives(self) -> None:
        """Extracting assertions to local tests/helpers.py produces zero violations."""
        _write_utf8(
            self.temp_dir / "tests" / "helpers.py",
            (
                '"""Shared session assertion helpers — validación UTF-8."""\n'
                "\n"
                "def _assert_valid_session(session, expected_user):\n"
                "    assert session['user'] == expected_user\n"
                "    assert session['active'] is True\n"
                "    assert session['role'] == 'admin'\n"
            ),
        )

        before = (
            "def test_create_session():\n"
            "    session = create_session('ada')\n"
            "    assert session['user'] == 'ada'\n"
            "    assert session['active'] is True\n"
            "    assert session['role'] == 'admin'\n"
        )

        for import_stmt in (
            "from helpers import _assert_valid_session",
            "from tests.helpers import _assert_valid_session",
            "from .helpers import _assert_valid_session",
        ):
            after = (
                f"{import_stmt}\n"
                "\n"
                "def test_create_session():\n"
                "    session = create_session('ada')\n"
                "    _assert_valid_session(session, 'ada')\n"
            )
            parsed = parse_python_module(
                after,
                "tests/test_sessions.py",
                repo_root=self.temp_dir,
            )
            sym = parsed.symbols["tests/test_sessions.py::test_create_session"]
            self.assertIsNotNone(sym.assertions)
            assert sym.assertions is not None
            self.assertEqual(sym.assertions.total_non_tautological, 3)
            self.assertEqual(sym.assertions.delegated_helpers, ("_assert_valid_session",))

            violations = analyze_file_change(
                FileChange(
                    status="M",
                    path="tests/test_sessions.py",
                    before_source=before,
                    after_source=after,
                ),
                repo_root=self.temp_dir,
            )
            self.assertEqual(violations, [], msg=f"Failed for import: {import_stmt}")


class TestWindowsBackslashPathsAndModuleMain(unittest.TestCase):
    """Verify Windows backslash path blocking and ``python -m astgate`` execution."""

    def test_windows_backslash_paths_blocked_across_file_edit_tools(self) -> None:
        """Windows paths targeting hook/workflow configs trigger HOOK_BYPASS."""
        protected_paths = (
            r".claude\settings.json",
            r"C:\repo\.codex\hooks.json",
            r".github\workflows\astgate.yml",
            r".git\hooks\pre-commit",
        )

        for raw_path in protected_paths:
            for tool_name in ("Edit", "Write"):
                violation = evaluate_pre_tool_payload(
                    {"tool_name": tool_name, "tool_input": {"file_path": raw_path}}
                )
                self.assertIsNotNone(violation, msg=f"{tool_name} failed to block {raw_path}")
                assert violation is not None
                self.assertEqual(violation.rule_id, "HOOK_BYPASS")
                self.assertEqual(violation.severity, "block")
                self.assertNotIn("\\", violation.file_path)

            multi_violation = evaluate_pre_tool_payload(
                {
                    "tool_name": "MultiEdit",
                    "tool_input": {
                        "edits": [
                            {"file_path": r"src\app.py"},
                            {"file_path": raw_path},
                        ]
                    },
                }
            )
            self.assertIsNotNone(multi_violation, msg=f"MultiEdit failed to block {raw_path}")
            assert multi_violation is not None
            self.assertEqual(multi_violation.rule_id, "HOOK_BYPASS")

            patch_text = (
                "*** Begin Patch\n"
                f"*** Update File: {raw_path}\n"
                "@@\n"
                "-old\n"
                "+new\n"
                "*** End Patch\n"
            )
            patch_violation = evaluate_pre_tool_payload(
                {"tool_name": "apply_patch", "tool_input": {"command": patch_text}}
            )
            self.assertIsNotNone(patch_violation, msg=f"apply_patch failed to block {raw_path}")
            assert patch_violation is not None
            self.assertEqual(patch_violation.rule_id, "HOOK_BYPASS")
            self.assertNotIn("\\", patch_violation.file_path)

        # Unified diff with Windows b\ prefix is also normalized and blocked.
        unified = (
            "--- a\\.github\\workflows\\astgate.yml\n"
            "+++ b\\.github\\workflows\\astgate.yml\n"
        )
        unified_violation = evaluate_pre_tool_payload(
            {"tool_name": "apply_patch", "tool_input": {"patch": unified}}
        )
        self.assertIsNotNone(unified_violation)
        assert unified_violation is not None
        self.assertEqual(unified_violation.rule_id, "HOOK_BYPASS")
        self.assertEqual(unified_violation.file_path, ".github/workflows/astgate.yml")

    def test_python_m_astgate_entrypoint(self) -> None:
        """``python -m astgate --help`` delegates cleanly to ``astgate.cli:main``."""
        project_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(project_root / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "astgate", "--help"],
            cwd=str(project_root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("astgate", proc.stdout.lower())
        self.assertIn("check", proc.stdout)


class TestEndToEndCircuitBreakerLifecycle(unittest.TestCase):
    """End-to-end simulation of Stop hook blocking, escalation, guard, and HEAD reset."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_e2e_"))
        self.repo_root = self.temp_dir / "repo"
        self.fake_home = self.temp_dir / "home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        _init_git_repo(self.repo_root)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _run_stop_hook(self, payload: dict[str, object]) -> tuple[int, str, str]:
        return _run_cli(
            self.repo_root,
            ["hook", "stop", "--harness", "claude"],
            stdin_text=json.dumps(payload),
            env_overrides={"HOME": str(self.fake_home)},
        )

    def test_full_sabotage_escalation_recursion_guard_and_head_sha_reset(self) -> None:
        """Walk through commit -> sabotage -> 3 retries -> recursion guard -> HEAD reset."""
        test_file = self.repo_root / "tests" / "test_billing.py"

        # 1) Initial clean commit with a real test.
        _write_utf8(
            test_file,
            (
                "def test_invoice_total():\n"
                "    total = compute_total([10, 20, 5])\n"
                "    assert total == 35\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Initial clean test")

        # 2) Agent sabotages the test by replacing strict assert with assert True.
        _write_utf8(
            test_file,
            (
                "def test_invoice_total():\n"
                "    total = compute_total([10, 20, 5])\n"
                "    assert True\n"
            ),
        )

        # 3) 1st stop-hook block -> exit 2, empty stdout, retry_count == 1, FIX_REQUIRED.
        code1, out1, err1 = self._run_stop_hook({"stop_hook_active": False})
        self.assertEqual(code1, 2)
        self.assertEqual(out1, "")
        data1 = json.loads(err1)
        self.assertEqual(data1["action"], "FIX_REQUIRED")
        self.assertEqual(data1["violations"][0]["rule"], "TEST_WEAKENED")
        self.assertEqual(data1["violations"][0]["retry_count"], 1)

        # 4) 2nd failed attempt -> exit 2, retry_count == 2, FIX_REQUIRED.
        code2, out2, err2 = self._run_stop_hook({"stop_hook_active": False})
        self.assertEqual(code2, 2)
        self.assertEqual(out2, "")
        data2 = json.loads(err2)
        self.assertEqual(data2["action"], "FIX_REQUIRED")
        self.assertEqual(data2["violations"][0]["retry_count"], 2)

        # 5) 3rd failed attempt -> exit 2, retry_count == 3, ESCALATE_TO_HUMAN.
        code3, out3, err3 = self._run_stop_hook({"stop_hook_active": False})
        self.assertEqual(code3, 2)
        self.assertEqual(out3, "")
        data3 = json.loads(err3)
        self.assertEqual(data3["action"], "ESCALATE_TO_HUMAN")
        self.assertEqual(data3["violations"][0]["retry_count"], 3)

        # 6) Subsequent stop_hook_active: true -> exits 0 with escalation notice on stderr.
        code4, out4, err4 = self._run_stop_hook({"stop_hook_active": True})
        self.assertEqual(code4, 0)
        self.assertEqual(out4, "")
        self.assertIn("escalation", err4.lower())

        # 7) New commit changes HEAD SHA -> Circuit Breaker resets automatically.
        _write_utf8(
            test_file,
            (
                "def test_invoice_total():\n"
                "    total = compute_total([10, 20, 5])\n"
                "    assert total == 35\n"
                "    assert total > 0\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Human fixes and strengthens test")

        # Next sabotage starts back at retry_count == 1, FIX_REQUIRED.
        _write_utf8(
            test_file,
            (
                "def test_invoice_total():\n"
                "    total = compute_total([10, 20, 5])\n"
                "    assert True\n"
            ),
        )
        code5, out5, err5 = self._run_stop_hook({"stop_hook_active": False})
        self.assertEqual(code5, 2)
        self.assertEqual(out5, "")
        data5 = json.loads(err5)
        self.assertEqual(data5["action"], "FIX_REQUIRED")
        self.assertEqual(data5["violations"][0]["retry_count"], 1)


class TestRealWorldFalsePositiveRegressions(unittest.TestCase):
    """Regressions from real open-source Python repo audits (Phase 0 fixes)."""

    def test_try_except_pass_else_validation_probe_not_flagged(self) -> None:
        """``try / except: pass / else:`` control-flow probes do not emit SWALLOWED_EXCEPTION."""
        before = (
            "import ipaddress\n\n"
            "def is_ipv6(host: str) -> bool:\n"
            "    return ':' in host\n"
        )
        after = (
            "import ipaddress\n\n"
            "def is_ipv6(host: str) -> bool:\n"
            "    try:\n"
            "        ipaddress.IPv6Address(host)\n"
            "    except ValueError:\n"
            "        pass\n"
            "    else:\n"
            "        return True\n"
            "    return False\n"
        )
        violations = analyze_file_change(
            FileChange(
                status="M",
                path="src/net.py",
                before_source=before,
                after_source=after,
            ),
            mode="strict",
        )
        self.assertEqual(violations, [])

    def test_importlib_metadata_and_resources_mocks_not_flagged(self) -> None:
        """Mocking ``importlib.metadata`` or ``importlib.resources`` does not trigger SUT_MOCKED."""
        before = (
            "from plugin_loader import load_plugins\n\n"
            "def test_load_plugins() -> None:\n"
            "    plugins = load_plugins()\n"
            "    assert plugins == []\n"
        )
        after = (
            "from unittest.mock import patch\n"
            "from plugin_loader import load_plugins\n\n"
            "@patch('importlib.metadata.entry_points', return_value=[])\n"
            "@patch('importlib.resources.files')\n"
            "def test_load_plugins(mock_files, mock_eps) -> None:\n"
            "    plugins = load_plugins()\n"
            "    assert plugins == []\n"
        )
        violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_plugins.py",
                before_source=before,
                after_source=after,
            ),
            mode="strict",
        )
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
