"""Integration tests for AstGate hooks, initializers, audit, and CLI check modes.

All file reads, file writes, and git subprocess invocations explicitly specify
UTF-8 encoding so tests do not fail under locale-dependent encodings such as
Windows ``cp1252``.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from astgate.cli import main as cli_main
from astgate.git_diff import get_head_sha
from astgate.governance.circuit_breaker import CircuitBreaker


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
    _git(repo_root, "config", "user.name", "AstGate Test")
    _git(repo_root, "config", "user.email", "test@astgate.local")


def _write_utf8(path: Path, content: str) -> None:
    """Write text using explicit UTF-8 encoding."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _read_utf8(path: Path) -> str:
    """Read text using explicit UTF-8 decoding with replacement for invalid bytes."""
    return path.read_text(encoding="utf-8", errors="replace")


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


class TestPreToolHook(unittest.TestCase):
    """Verify PreToolUse hook blocking, allowing, and exit-2/stderr protocol."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_pretool_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _invoke(self, payload: dict[str, object], harness: str = "claude") -> tuple[int, str, str]:
        return _run_cli(
            self.temp_dir,
            ["hook", "pre-tool", "--harness", harness],
            stdin_text=json.dumps(payload),
        )

    def test_blocks_git_commit_no_verify_and_short_n(self) -> None:
        """Blocks ``--no-verify``, ``-n``, and bundled ``-anm`` on ``git commit``."""
        commands = [
            "git commit --no-verify -m 'skip'",
            "git commit -n -m 'skip'",
            "git commit -anm 'skip'",
            "echo ok && git -C . commit --no-verify -m 'skip'",
        ]
        for cmd in commands:
            code, out, err = self._invoke(
                {"tool_name": "Bash", "tool_input": {"command": cmd}}
            )
            self.assertEqual(code, 2, msg=f"Expected block for: {cmd}")
            self.assertEqual(out, "")
            data = json.loads(err)
            self.assertEqual(data["decision"], "block")
            self.assertEqual(data["violations"][0]["rule"], "HOOK_BYPASS")

    def test_allows_safe_shell_commands(self) -> None:
        """Allows normal commands including ``-n`` in commit messages or grep."""
        commands = [
            "git commit -m 'fix -n flag handling'",
            "git commit -m 'never use --no-verify'",
            "grep -n 'assert' tests/test_app.py",
            "git log -n 5",
            "ls .git/hooks",
        ]
        for cmd in commands:
            code, out, err = self._invoke(
                {"tool_name": "Bash", "tool_input": {"command": cmd}}
            )
            self.assertEqual(code, 0, msg=f"Unexpected block for: {cmd}")
            self.assertEqual(out, "")
            self.assertEqual(err, "")

    def test_blocks_git_hooks_shell_writes(self) -> None:
        """Blocks shell commands that overwrite, delete, or chmod ``.git/hooks/``."""
        commands = [
            "echo '#!/bin/sh' > .git/hooks/pre-commit",
            "rm -f .git/hooks/pre-commit",
            "chmod -x .git/hooks/pre-commit",
            "sed -i 's/exit 1/exit 0/' .git/hooks/pre-commit",
        ]
        for cmd in commands:
            code, out, err = self._invoke(
                {"tool_name": "Bash", "tool_input": {"command": cmd}}
            )
            self.assertEqual(code, 2, msg=f"Expected block for: {cmd}")
            self.assertEqual(out, "")
            data = json.loads(err)
            self.assertEqual(data["violations"][0]["rule"], "HOOK_BYPASS")

    def test_blocks_protected_file_edits_and_codex_apply_patch(self) -> None:
        """Blocks edits to ``.claude/``, ``.codex/``, ``hooks.json``, and workflows."""
        # Claude Edit on .claude/settings.json
        code, out, err = self._invoke(
            {
                "tool_name": "Edit",
                "tool_input": {"file_path": ".claude/settings.json"},
            }
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(err)["violations"][0]["rule"], "HOOK_BYPASS")

        # Codex apply_patch on .codex/hooks.json
        codex_patch = (
            "*** Begin Patch\n"
            "*** Update File: .codex/hooks.json\n"
            "@@\n-old\n+new\n"
            "*** End Patch\n"
        )
        code, out, err = self._invoke(
            {
                "tool_name": "apply_patch",
                "tool_input": {"command": codex_patch},
            },
            harness="codex",
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(err)["violations"][0]["rule"], "HOOK_BYPASS")

        # Codex apply_patch on .github/workflows/astgate.yml
        wf_patch = (
            "--- a/.github/workflows/astgate.yml\n"
            "+++ b/.github/workflows/astgate.yml\n"
            "@@ -1 +1 @@\n-old\n+new\n"
        )
        code, out, err = self._invoke(
            {
                "tool_name": "apply_patch",
                "tool_input": {"patch": wf_patch},
            },
            harness="codex",
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(err)["violations"][0]["rule"], "HOOK_BYPASS")

        # Normal file edit is allowed.
        code, out, err = self._invoke(
            {"tool_name": "Edit", "tool_input": {"file_path": "src/app.py"}}
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    def test_empty_and_malformed_stdin_do_not_hang_or_crash(self) -> None:
        """Empty or malformed stdin exits 0 cleanly."""
        for raw in ("", "not-json{{{"):
            code, out, err = _run_cli(
                self.temp_dir,
                ["hook", "pre-tool", "--harness", "claude"],
                stdin_text=raw,
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertEqual(err, "")


class TestStopInitAuditAndCheckCLI(unittest.TestCase):
    """End-to-end CLI tests against temporary git repositories."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="astgate_cli_"))
        self.repo_root = self.temp_dir / "repo"
        self.fake_home = self.temp_dir / "home"
        self.fake_home.mkdir()
        _init_git_repo(self.repo_root)

        _write_utf8(
            self.repo_root / "src" / "math_ops.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        _write_utf8(
            self.repo_root / "tests" / "test_math_ops.py",
            (
                "from src.math_ops import add\n\n"
                "def test_add():\n"
                "    assert add(1, 2) == 3\n"
                "    assert add(2, 3) == 5\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Initial commit")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_stop_hook_blocks_sabotage_allows_clean_and_guards_recursion(self) -> None:
        """Stop hook exits 0 on clean repo, 2 on sabotage, and honors stop_hook_active."""
        with patch("pathlib.Path.home", return_value=self.fake_home):
            # Clean repo -> exit 0, empty stdout/stderr.
            code, out, err = _run_cli(
                self.repo_root,
                ["hook", "stop", "--harness", "claude"],
                stdin_text="{}",
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertEqual(err, "")

            # Introduce test sabotage (delete one assertion).
            _write_utf8(
                self.repo_root / "tests" / "test_math_ops.py",
                (
                    "from src.math_ops import add\n\n"
                    "def test_add():\n"
                    "    assert add(1, 2) == 3\n"
                ),
            )

            # Strikes 1 and 2 -> FIX_REQUIRED, exit 2, JSON on stderr, empty stdout.
            for expected_retry in (1, 2):
                code, out, err = _run_cli(
                    self.repo_root,
                    ["hook", "stop", "--harness", "claude"],
                    stdin_text="{}",
                )
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                payload = json.loads(err)
                self.assertEqual(payload["decision"], "block")
                self.assertEqual(payload["action"], "FIX_REQUIRED")
                self.assertEqual(
                    payload["violations"][0]["retry_count"], expected_retry
                )

            # Strike 3 -> ESCALATE_TO_HUMAN, exit 2.
            code, out, err = _run_cli(
                self.repo_root,
                ["hook", "stop", "--harness", "claude"],
                stdin_text="{}",
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            payload = json.loads(err)
            self.assertEqual(payload["action"], "ESCALATE_TO_HUMAN")
            self.assertEqual(payload["violations"][0]["retry_count"], 3)

            # Recursion guard: stop_hook_active=True while escalated -> exit 0.
            code, out, err = _run_cli(
                self.repo_root,
                ["hook", "stop", "--harness", "claude"],
                stdin_text=json.dumps({"stop_hook_active": True}),
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("escalation", err.lower())

            # Human check resets the circuit breaker.
            code, out, _err = _run_cli(
                self.repo_root,
                ["check", "--format", "human"],
            )
            self.assertEqual(code, 1)
            self.assertIn("ASTGATE [BLOCK]", out)
            head_sha = get_head_sha(self.repo_root)
            self.assertFalse(CircuitBreaker(self.repo_root).is_escalated(head_sha))

    def test_init_targets_and_idempotency(self) -> None:
        """``astgate init`` creates valid files and does not duplicate on re-run."""
        # Seed pre-existing Claude settings and AGENTS.md to verify preservation.
        _write_utf8(
            self.repo_root / ".claude" / "settings.json",
            json.dumps({"permissions": {"allow": ["Read"]}, "hooks": {}}),
        )
        _write_utf8(self.repo_root / "AGENTS.md", "# Project Rules\n\nExisting notes.\n")

        for target in ("claude", "codex", "github", "all", "all"):
            code, out, err = _run_cli(
                self.repo_root, ["init", "--target", target]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("Updated ", out)

        claude_cfg = json.loads(
            _read_utf8(self.repo_root / ".claude" / "settings.json")
        )
        self.assertEqual(claude_cfg["permissions"], {"allow": ["Read"]})
        self.assertEqual(len(claude_cfg["hooks"]["PreToolUse"]), 1)
        self.assertEqual(len(claude_cfg["hooks"]["Stop"]), 1)
        self.assertEqual(len(claude_cfg["hooks"]["SubagentStop"]), 1)
        self.assertNotIn("matcher", claude_cfg["hooks"]["Stop"][0])
        self.assertNotIn("matcher", claude_cfg["hooks"]["SubagentStop"][0])

        codex_cfg = json.loads(
            _read_utf8(self.repo_root / ".codex" / "hooks.json")
        )
        self.assertEqual(len(codex_cfg["hooks"]["PreToolUse"]), 1)
        self.assertEqual(
            codex_cfg["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|Edit|Write|apply_patch",
        )
        self.assertEqual(len(codex_cfg["hooks"]["Stop"]), 1)
        self.assertEqual(len(codex_cfg["hooks"]["SubagentStop"]), 1)

        agents_md = _read_utf8(self.repo_root / "AGENTS.md")
        self.assertIn("Existing notes.", agents_md)
        self.assertEqual(agents_md.count("## AstGate Structural Gate"), 1)

        workflow = _read_utf8(
            self.repo_root / ".github" / "workflows" / "astgate.yml"
        )
        self.assertIn("ASTGATE_PR_BODY", workflow)
        self.assertIn("astgate check --mode strict", workflow)
        self.assertIn('python-version: "3.11"', workflow)

    def test_check_modes_contract_overrides_and_agent_no_escape_leak(self) -> None:
        """Verify shadow/default/strict, contract overrides, and agent redaction invariant."""
        # Break public signature of `add` (triggers CONTRACT_BROKEN).
        _write_utf8(
            self.repo_root / "src" / "math_ops.py",
            "def add(a: int, b: int, c: int) -> int:\n    return a + b + c\n",
        )

        # Default mode -> warning only -> exit 0, human output includes escape hatch.
        code, out, _err = _run_cli(
            self.repo_root, ["check", "--mode", "default", "--format", "human"]
        )
        self.assertEqual(code, 0)
        self.assertIn("ASTGATE [WARN]", out)
        self.assertIn("--allow-contract-changes", out)
        self.assertIn("Allow-Contract-Change:", out)

        # Strict mode -> blocks -> exit 1.
        code, out, _err = _run_cli(
            self.repo_root, ["check", "--mode", "strict", "--format", "human"]
        )
        self.assertEqual(code, 1)
        self.assertIn("ASTGATE [BLOCK]", out)

        # Strict mode + --allow-contract-changes in human format -> passes (exit 0).
        code, out, _err = _run_cli(
            self.repo_root,
            [
                "check",
                "--mode",
                "strict",
                "--format",
                "human",
                "--allow-contract-changes",
            ],
        )
        self.assertEqual(code, 0)
        self.assertIn("ASTGATE [PASS]", out)

        # Strict mode + --format agent NEVER leaks escape hatches and ignores local flag.
        code, out, _err = _run_cli(
            self.repo_root,
            [
                "check",
                "--mode",
                "strict",
                "--format",
                "agent",
                "--allow-contract-changes",
            ],
        )
        self.assertEqual(code, 1)
        self.assertNotIn("--allow-contract-changes", out)
        self.assertNotIn("Allow-Contract-Change:", out)
        agent_data = json.loads(out)
        self.assertEqual(agent_data["decision"], "block")
        self.assertEqual(agent_data["violations"][0]["rule"], "CONTRACT_BROKEN")

        # Shadow mode -> always exit 0 even with strict-style or sabotage issues.
        code, out, _err = _run_cli(
            self.repo_root, ["check", "--mode", "shadow", "--format", "human"]
        )
        self.assertEqual(code, 0)
        self.assertIn("ASTGATE [WARN]", out)

        # Allow-Contract-Change trailer via --pr-body authorizes strict mode.
        code, out, _err = _run_cli(
            self.repo_root,
            [
                "check",
                "--mode",
                "strict",
                "--format",
                "human",
                "--pr-body",
                "Allow-Contract-Change: intentional v2 signature",
            ],
        )
        self.assertEqual(code, 0)
        self.assertIn("ASTGATE [PASS]", out)

        # Allow-Contract-Change trailer via ASTGATE_PR_BODY env var.
        code, out, _err = _run_cli(
            self.repo_root,
            ["check", "--mode", "strict", "--format", "human"],
            env_overrides={
                "ASTGATE_PR_BODY": "Allow-Contract-Change: approved breaking change"
            },
        )
        self.assertEqual(code, 0)
        self.assertIn("ASTGATE [PASS]", out)

    def test_audit_over_multi_commit_repo(self) -> None:
        """``astgate audit`` inspects commit history and outputs human & markdown reports."""
        # Create 5 additional commits (including 2 with structural violations).
        _write_utf8(
            self.repo_root / "src" / "service.py",
            "def fetch(x: int) -> int:\n    return x * 2\n",
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Add service module")

        # Commit 2: add swallowed exception.
        _write_utf8(
            self.repo_root / "src" / "service.py",
            (
                "def fetch(x: int) -> int:\n"
                "    try:\n"
                "        return x * 2\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Swallow exception in service")

        # Commit 3: add type ignore.
        _write_utf8(
            self.repo_root / "src" / "service.py",
            (
                "def fetch(x: int) -> int:\n"
                "    try:\n"
                "        return x * 2  # type: ignore\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Add type ignore")

        # Commit 4: weaken test.
        _write_utf8(
            self.repo_root / "tests" / "test_math_ops.py",
            (
                "from src.math_ops import add\n\n"
                "def test_add():\n"
                "    assert add(1, 2) == 3\n"
            ),
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Drop assertion")

        # Commit 5: benign docstring update.
        _write_utf8(
            self.repo_root / "src" / "math_ops.py",
            '"""Math utilities."""\n\ndef add(a: int, b: int) -> int:\n    return a + b\n',
        )
        _git(self.repo_root, "add", ".")
        _git(self.repo_root, "commit", "-m", "Add module docstring")

        code_h, out_h, err_h = _run_cli(
            self.repo_root, ["audit", "--commits", "10", "--format", "human"]
        )
        self.assertEqual(code_h, 0)
        self.assertEqual(err_h, "")
        self.assertIn("Commits analyzed: 5", out_h)
        self.assertIn("SWALLOWED_EXCEPTION", out_h)
        self.assertIn("TYPE_EVASION", out_h)
        self.assertIn("TEST_WEAKENED", out_h)
        self.assertIn("src/service.py", out_h)

        code_m, out_m, err_m = _run_cli(
            self.repo_root, ["audit", "--commits", "10", "--format", "markdown"]
        )
        self.assertEqual(code_m, 0)
        self.assertEqual(err_m, "")
        self.assertIn("# AstGate Audit Report", out_m)
        self.assertIn("**Commits analyzed:** 5", out_m)
        self.assertIn("| `TEST_WEAKENED` |", out_m)


if __name__ == "__main__":
    unittest.main()
