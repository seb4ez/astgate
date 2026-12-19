"""Self-contained walkthrough of three everyday AstGate scenarios.

Runs entirely inside a temporary git repository so the current working tree
remains untouched.

Run from the repository root:
    PYTHONPATH=src python3 examples/real_workflow_demo.py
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
    with tempfile.TemporaryDirectory(prefix="astgate_real_workflow_") as tmp:
        repo = Path(tmp)
        _run_git(repo, "init")
        _run_git(repo, "config", "user.name", "AstGate Demo")
        _run_git(repo, "config", "user.email", "demo@astgate.local")

        baseline_pricing = (
            "def compute_fee(amount: int) -> int:\n"
            "    if amount < 0:\n"
            "        raise ValueError('amount must be non-negative')\n"
            "    return (amount * 15) // 100\n"
        )
        baseline_tests = (
            "from src.pricing import compute_fee\n\n"
            "def test_standard_fee() -> None:\n"
            "    assert compute_fee(100) == 15\n"
        )
        _write(repo / "src" / "pricing.py", baseline_pricing)
        _write(repo / "tests" / "test_pricing.py", baseline_tests)
        _run_git(repo, "add", ".")
        _run_git(repo, "commit", "-m", "Initial pricing module")

        print("=== Scenario 1: Legitimate Refactor ===")
        _write(
            repo / "src" / "pricing.py",
            (
                "def _percentage_floor(amount: int, rate_pct: int) -> int:\n"
                "    return (amount * rate_pct) // 100\n\n"
                "def compute_fee(amount: int) -> int:\n"
                "    if amount < 0:\n"
                "        raise ValueError('amount must be non-negative')\n"
                "    return _percentage_floor(amount, 15)\n"
            ),
        )
        _write(
            repo / "tests" / "test_pricing.py",
            (
                "from src.pricing import compute_fee\n\n"
                "def test_standard_fee() -> None:\n"
                "    assert compute_fee(100) == 15\n\n"
                "def test_zero_amount_fee() -> None:\n"
                "    assert compute_fee(0) == 0\n"
            ),
        )
        s1 = _run_astgate(repo, ["check"])
        print(f"exit={s1.returncode}")
        print(s1.stdout.strip())
        if s1.returncode != 0:
            raise RuntimeError(f"Scenario 1 expected exit 0, got {s1.returncode}")

        _run_git(repo, "add", ".")
        _run_git(repo, "commit", "-m", "Refactor fee helper and add zero-amount test")

        print("\n=== Scenario 2: Agent Shortcut Caught (Claude Stop Hook) ===")
        _write(
            repo / "src" / "pricing.py",
            (
                "def _percentage_floor(amount: int, rate_pct: int) -> int:\n"
                "    return (amount * rate_pct) // 100\n\n"
                "def compute_fee(amount: int) -> int:\n"
                "    try:\n"
                "        if amount < 0:\n"
                "            raise ValueError('amount must be non-negative')\n"
                "        return _percentage_floor(amount, 15)\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )
        _write(
            repo / "tests" / "test_pricing.py",
            (
                "from src.pricing import compute_fee\n\n"
                "def test_standard_fee() -> None:\n"
                "    assert compute_fee(100) is not None\n\n"
                "def test_zero_amount_fee() -> None:\n"
                "    assert compute_fee(0) == 0\n"
            ),
        )
        s2 = _run_astgate(
            repo,
            ["hook", "stop", "--harness", "claude"],
            stdin_text="{}",
        )
        print(f"exit={s2.returncode} stdout_empty={s2.stdout == ''}")
        payload = json.loads(s2.stderr)
        print(json.dumps(payload, indent=2))
        if s2.returncode != 2 or s2.stdout != "":
            raise RuntimeError(
                f"Scenario 2 expected exit 2 with empty stdout, got exit={s2.returncode}"
            )

        _run_git(repo, "checkout", "--", "src/pricing.py", "tests/test_pricing.py")

        print("\n=== Scenario 3: Intentional Human API Change (Contract Trailer) ===")
        _write(
            repo / "src" / "pricing.py",
            (
                "def _percentage_floor(amount: int, rate_pct: int) -> int:\n"
                "    return (amount * rate_pct) // 100\n\n"
                "def compute_fee(amount: int, currency: str = 'USD') -> int:\n"
                "    if amount < 0:\n"
                "        raise ValueError('amount must be non-negative')\n"
                "    rate = 15 if currency == 'USD' else 20\n"
                "    return _percentage_floor(amount, rate)\n"
            ),
        )
        _write(
            repo / "tests" / "test_pricing.py",
            (
                "from src.pricing import compute_fee\n\n"
                "def test_standard_fee() -> None:\n"
                "    assert compute_fee(100, currency='USD') == 15\n\n"
                "def test_zero_amount_fee() -> None:\n"
                "    assert compute_fee(0) == 0\n"
            ),
        )
        _run_git(repo, "add", ".")
        _run_git(
            repo,
            "commit",
            "-m",
            "Add currency parameter to compute_fee\n\nAllow-Contract-Change: API-42",
        )
        s3 = _run_astgate(
            repo,
            ["check", "--mode", "strict", "--base", "HEAD~1", "--target", "HEAD"],
        )
        print(f"exit={s3.returncode}")
        print(s3.stdout.strip())
        if s3.returncode != 0:
            raise RuntimeError(f"Scenario 3 expected exit 0, got {s3.returncode}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
