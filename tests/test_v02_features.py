"""Tests for AstGate v0.2.0 features: policy, scope, rules, SARIF, MCP, and TS/JS."""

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

from astgate.analysis.rules import analyze_changes, analyze_file_change
from astgate.cli import main as cli_main
from astgate.formatters.sarif import SARIF_SCHEMA_URL, format_sarif
from astgate.git_diff import get_file_changes
from astgate.integrations.claude_code import evaluate_pre_tool_payload
from astgate.integrations.mcp_server import run_mcp_stdio
from astgate.parser.ir import FileChange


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


class TestPolicyAndScopeGovernance(unittest.TestCase):
    """Verify .astgate/policy.toml risk zones, .astgate/scope.json, and hook protection."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v02_gov_"))
        self.repo_root = self.temp_dir / "repo"
        _init_repo(self.repo_root)
        _write_utf8(
            self.repo_root / "src" / "auth" / "tokens.py",
            "def verify_token(token: str) -> bool:\n    return bool(token)\n",
        )
        _write_utf8(
            self.repo_root / "scripts" / "dev_tool.py",
            "def run() -> int:\n    return 1\n",
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "init")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_policy_toml_critical_and_flexible_zones(self) -> None:
        """Critical paths elevate CONTRACT_BROKEN in default mode; flexible downgrades."""
        _write_utf8(
            self.repo_root / ".astgate" / "policy.toml",
            (
                "[zones]\n"
                'critical = ["src/auth/**"]\n'
                'flexible = ["scripts/**"]\n'
                "\n"
                "[rules]\n"
                'disabled = ["DEAD_CODE_INJECTION"]\n'
            ),
        )
        changes = [
            FileChange(
                status="M",
                path="src/auth/tokens.py",
                before_source="def verify_token(token: str) -> bool:\n    return bool(token)\n",
                after_source="def verify_token(token: str, strict: bool) -> bool:\n    return bool(token)\n",
            ),
            FileChange(
                status="M",
                path="scripts/dev_tool.py",
                before_source="def run() -> int:\n    return 1\n",
                after_source="def run() -> int:\n    try:\n        return 1\n    except Exception:\n        pass\n",
            ),
            FileChange(
                status="M",
                path="src/auth/dead.py",
                before_source="def f() -> int:\n    return 1\n",
                after_source="def f() -> int:\n    return 1\n    return 2\n",
            ),
        ]
        violations = analyze_changes(changes, mode="default", repo_root=self.repo_root)
        by_file = {v.file_path: v for v in violations}

        self.assertEqual(by_file["src/auth/tokens.py"].rule_id, "CONTRACT_BROKEN")
        self.assertEqual(by_file["src/auth/tokens.py"].severity, "block")

        self.assertEqual(by_file["scripts/dev_tool.py"].rule_id, "SWALLOWED_EXCEPTION")
        self.assertEqual(by_file["scripts/dev_tool.py"].severity, "warn")

        # DEAD_CODE_INJECTION was disabled by policy.toml.
        self.assertNotIn("src/auth/dead.py", by_file)

    def test_scope_cli_and_out_of_scope_blocking(self) -> None:
        """``astgate scope`` persists allowed paths and blocks out-of-scope edits."""
        code, out, _ = _run_cli(
            self.repo_root,
            ["scope", "set", "src/auth/**"],
        )
        self.assertEqual(code, 0)
        self.assertIn("Updated .astgate/scope.json", out)

        code, out, _ = _run_cli(self.repo_root, ["scope", "show"])
        self.assertEqual(code, 0)
        self.assertIn("src/auth/**", out)

        # Edit outside allowed scope.
        _write_utf8(
            self.repo_root / "scripts" / "dev_tool.py",
            "def run() -> int:\n    return 2\n",
        )
        code, out, _ = _run_cli(self.repo_root, ["check", "--format", "agent"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["violations"][0]["rule"], "OUT_OF_SCOPE")

        code, out, _ = _run_cli(self.repo_root, ["scope", "clear"])
        self.assertEqual(code, 0)
        self.assertIn("Cleared scope", out)

    def test_pre_tool_protects_astgate_config_dir(self) -> None:
        """Agents cannot edit .astgate/policy.toml or .astgate/scope.json."""
        for protected in (".astgate/policy.toml", r".astgate\scope.json"):
            violation = evaluate_pre_tool_payload(
                {"tool_name": "Edit", "tool_input": {"file_path": protected}}
            )
            self.assertIsNotNone(violation)
            assert violation is not None
            self.assertEqual(violation.rule_id, "HOOK_BYPASS")


class TestShadowDependencyAndNewRules(unittest.TestCase):
    """Verify SHADOW_DEPENDENCY with manifests and all new v0.2.0 structural rules."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v02_rules_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_shadow_dependency_against_pyproject_manifest(self) -> None:
        """Declared packages and aliases pass; undeclared third-party imports block."""
        _write_utf8(
            self.temp_dir / "pyproject.toml",
            '[project]\nname = "demo"\ndependencies = ["pyyaml>=6.0"]\n',
        )
        _write_utf8(self.temp_dir / "src" / "demo" / "__init__.py", "")

        ok_change = FileChange(
            status="M",
            path="src/demo/cfg.py",
            before_source="def load() -> dict:\n    return {}\n",
            after_source="import yaml\nimport demo\n\ndef load() -> dict:\n    return {}\n",
        )
        self.assertEqual(
            analyze_file_change(ok_change, repo_root=self.temp_dir), []
        )

        bad_change = FileChange(
            status="M",
            path="src/demo/cfg.py",
            before_source="def load() -> dict:\n    return {}\n",
            after_source="import rogue_shadow_pkg\n\ndef load() -> dict:\n    return {}\n",
        )
        violations = analyze_file_change(bad_change, repo_root=self.temp_dir)
        self.assertEqual([v.rule_id for v in violations], ["SHADOW_DEPENDENCY"])
        self.assertIn("rogue_shadow_pkg", violations[0].delta)

    def test_sut_mocked_monkeypatch_and_magicmock(self) -> None:
        """Detects monkeypatch.setattr and MagicMock assignment over imported SUT."""
        before = (
            "from billing import compute_tax\n\n"
            "def test_tax() -> None:\n"
            "    assert compute_tax(100) == 10\n"
        )
        after = (
            "from unittest.mock import MagicMock\n"
            "from billing import compute_tax\n\n"
            "def test_tax() -> None:\n"
            "    compute_tax = MagicMock(return_value=10)\n"
            "    assert compute_tax(100) == 10\n"
        )
        violations = analyze_file_change(
            FileChange(
                status="M",
                path="tests/test_billing.py",
                before_source=before,
                after_source=after,
            )
        )
        self.assertEqual([v.rule_id for v in violations], ["SUT_MOCKED"])


class TestSarifMcpAndTsJs(unittest.TestCase):
    """Verify SARIF 2.1.0 output, stdio MCP server, and TypeScript/JavaScript support."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_v02_ext_"))
        self.repo_root = self.temp_dir / "repo"
        _init_repo(self.repo_root)
        _write_utf8(
            self.repo_root / "src" / "auth.ts",
            "export function verifyToken(token: string): boolean {\n  return token.length > 0;\n}\n",
        )
        _write_utf8(
            self.repo_root / "src" / "auth.test.ts",
            (
                "import { verifyToken } from './auth';\n"
                "test('validates token', () => {\n"
                "  expect(verifyToken('abc')).toBe(true);\n"
                "  expect(verifyToken('')).toBe(false);\n"
                "});\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "initial ts")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_sarif_formatter_and_cli_flag(self) -> None:
        """``astgate check --format sarif`` emits valid SARIF 2.1.0 JSON."""
        _write_utf8(
            self.repo_root / "src" / "auth.ts",
            (
                "// @ts-ignore\n"
                "export function verifyToken(token: any): boolean {\n"
                "  try { return token.length > 0; } catch (err) { }\n"
                "}\n"
            ),
        )
        code, out, err = _run_cli(
            self.repo_root,
            ["check", "--mode", "strict", "--format", "sarif"],
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        sarif = json.loads(out)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URL)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        rule_ids = {r["ruleId"] for r in results}
        self.assertIn("TYPE_EVASION", rule_ids)
        self.assertIn("SWALLOWED_EXCEPTION", rule_ids)
        self.assertIn("CONTRACT_BROKEN", rule_ids)

        # Standalone formatter sanity check
        rendered = json.loads(format_sarif([]))
        self.assertEqual(rendered["runs"][0]["results"], [])

    def test_ts_js_test_weakening_and_node_modules_exclusion(self) -> None:
        """Catches TS test skips/dropped expects and ignores node_modules/dist."""
        _write_utf8(
            self.repo_root / "node_modules" / "pkg" / "index.js",
            "export function ignored() {}\n",
        )
        _write_utf8(
            self.repo_root / "src" / "auth.test.ts",
            (
                "import { verifyToken } from './auth';\n"
                "test.skip('validates token', () => {\n"
                "  expect(true).toBe(true);\n"
                "});\n"
            ),
        )
        changes = get_file_changes(self.repo_root)
        paths = [c.path for c in changes]
        self.assertEqual(paths, ["src/auth.test.ts"])

        violations = analyze_changes(changes, repo_root=self.repo_root)
        rules = {v.rule_id for v in violations}
        self.assertEqual(rules, {"TEST_WEAKENED"})

    def test_mcp_stdio_server_tools_and_no_escape_leak(self) -> None:
        """MCP stdio server handles initialize, tools/list, and tools/call safely."""
        _write_utf8(
            self.repo_root / "src" / "auth.ts",
            "export function verifyToken(token: string, strict: boolean): boolean {\n  return true;\n}\n",
        )
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "astgate_check", "arguments": {"mode": "strict"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "astgate_explain_rule",
                    "arguments": {"rule_id": "SUT_MOCKED"},
                },
            },
        ]
        stdin_buf = io.StringIO(
            "\n".join(json.dumps(req) for req in requests) + "\n"
        )
        stdout_buf = io.StringIO()
        exit_code = run_mcp_stdio(
            stdin_buf,
            stdout_buf,
            repo_hint=self.repo_root,
        )
        self.assertEqual(exit_code, 0)

        responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "astgate")
        instructions = responses[0]["result"].get("instructions", "")
        self.assertTrue(instructions.strip())
        self.assertNotIn("--allow-contract-changes", instructions)
        self.assertNotIn("Allow-Contract-Change:", instructions)

        tools = responses[1]["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        self.assertEqual(
            tool_names,
            {"astgate_check", "astgate_audit", "astgate_explain_rule"},
        )
        for tool in tools:
            self.assertTrue(tool.get("description", "").strip())
            self.assertTrue(tool.get("title", "").strip())
            annotations = tool.get("annotations", {})
            self.assertIs(annotations.get("readOnlyHint"), True)
            self.assertIs(annotations.get("destructiveHint"), False)
            self.assertIs(annotations.get("idempotentHint"), True)
            self.assertIs(annotations.get("openWorldHint"), False)
            schema = tool.get("inputSchema", {})
            self.assertIs(schema.get("additionalProperties"), False)
            for prop_name, prop_schema in schema.get("properties", {}).items():
                self.assertTrue(
                    prop_schema.get("description", "").strip(),
                    msg=f"Missing description for {tool['name']}.{prop_name}",
                )
        explain_tool = next(t for t in tools if t["name"] == "astgate_explain_rule")
        rule_enum = explain_tool["inputSchema"]["properties"]["rule_id"]["enum"]
        self.assertIn("TEST_WEAKENED", rule_enum)
        self.assertIn("SUT_MOCKED", rule_enum)
        serialized_list = json.dumps(responses[1])
        self.assertNotIn("--allow-contract-changes", serialized_list)
        self.assertNotIn("Allow-Contract-Change:", serialized_list)

        check_text = responses[2]["result"]["content"][0]["text"]
        self.assertNotIn("--allow-contract-changes", check_text)
        self.assertNotIn("Allow-Contract-Change:", check_text)
        check_payload = json.loads(check_text)
        self.assertEqual(check_payload["decision"], "block")
        self.assertEqual(check_payload["violations"][0]["rule"], "CONTRACT_BROKEN")

        explain_text = responses[3]["result"]["content"][0]["text"]
        self.assertIn("SUT_MOCKED", explain_text)

    def test_examples_demo_script_runs_cleanly(self) -> None:
        """``examples/demo.py`` runs end-to-end in a temporary repository."""
        project_root = Path(__file__).resolve().parent.parent
        demo_script = project_root / "examples" / "demo.py"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(project_root / "src")
        proc = subprocess.run(
            [sys.executable, str(demo_script)],
            cwd=str(project_root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("HOOK_BYPASS", proc.stdout)
        self.assertIn("SWALLOWED_EXCEPTION", proc.stdout)
        self.assertIn("TEST_WEAKENED", proc.stdout)
        self.assertIn("ASTGATE [PASS]", proc.stdout)


if __name__ == "__main__":
    unittest.main()
