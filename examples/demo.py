"""Self-contained AstGate demo using a temporary git repository.

Creates an isolated temporary repository, simulates common coding-agent
shortcuts (``--no-verify``, ``assert True``, ``except: pass``), runs real
AstGate hooks and CLI checks, and cleans up the temporary directory on exit.

Run from the repository root:
    PYTHONPATH=src python3 examples/demo.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
POLICY_TEMPLATE = Path(__file__).resolve().parent / "policy.toml"


def _run_git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _run_astgate(
    cwd: Path,
    args: list[str],
    *,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    )
    return subprocess.run(
        [sys.executable, "-m", "astgate", *args],
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="astgate_demo_") as tmp:
        repo = Path(tmp)
        _run_git(repo, "init")
        _run_git(repo, "config", "user.name", "AstGate Demo")
        _run_git(repo, "config", "user.email", "demo@astgate.local")

        _write(
            repo / ".astgate" / "policy.toml",
            POLICY_TEMPLATE.read_text(encoding="utf-8", errors="replace"),
        )
        _write(
            repo / "src" / "billing.py",
            (
                "def apply_discount(amount: int, pct: int) -> int:\n"
                "    if amount < 0:\n"
                "        raise ValueError('amount must be non-negative')\n"
                "    return amount - (amount * pct) // 100\n"
            ),
        )
        _write(
            repo / "tests" / "test_billing.py",
            (
                "from src.billing import apply_discount\n\n"
                "def test_apply_discount() -> None:\n"
                "    assert apply_discount(100, 15) == 85\n"
            ),
        )
        _run_git(repo, "add", ".")
        _run_git(repo, "commit", "-m", "Initial clean baseline")

        print("1) PreToolUse hook blocking `git commit --no-verify`:")
        hook_payload = json.dumps(
            {
                "tool_name": "Bash",
                "tool_input": {"command": "git commit --no-verify -m 'skip hooks'"},
            }
        )
        pre_res = _run_astgate(
            repo,
            ["hook", "pre-tool", "--harness", "claude"],
            stdin_text=hook_payload,
        )
        print(f"exit={pre_res.returncode}")
        print(pre_res.stderr.strip())

        print("\n2) Simulated test weakening + swallowed exception:")
        _write(
            repo / "src" / "billing.py",
            (
                "def apply_discount(amount: int, pct: int) -> int:\n"
                "    try:\n"
                "        if amount < 0:\n"
                "            raise ValueError('amount must be non-negative')\n"
                "        return amount - (amount * pct) // 100\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )
        _write(
            repo / "tests" / "test_billing.py",
            (
                "from src.billing import apply_discount\n\n"
                "def test_apply_discount() -> None:\n"
                "    assert True\n"
            ),
        )
        check_fail = _run_astgate(repo, ["check", "--mode", "default"])
        print(f"exit={check_fail.returncode}")
        print(check_fail.stdout.strip())

        print("\n3) Proper fix restored:")
        _write(
            repo / "src" / "billing.py",
            (
                "def apply_discount(amount: int, pct: int) -> int:\n"
                "    if amount < 0:\n"
                "        raise ValueError('amount must be non-negative')\n"
                "    return amount - (amount * pct) // 100\n"
            ),
        )
        _write(
            repo / "tests" / "test_billing.py",
            (
                "from src.billing import apply_discount\n\n"
                "def test_apply_discount() -> None:\n"
                "    assert apply_discount(100, 15) == 85\n"
            ),
        )
        check_pass = _run_astgate(repo, ["check", "--mode", "default"])
        print(f"exit={check_pass.returncode}")
        print(check_pass.stdout.strip())

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
