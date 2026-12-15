"""GitHub Actions workflow template generator for AstGate CI enforcement.

Writes ``.github/workflows/astgate.yml`` using explicit UTF-8 encoding so the
generated workflow is identical across operating systems.
"""

from __future__ import annotations

from pathlib import Path

_GITHUB_WORKFLOW_TEMPLATE = """name: AstGate Structural Check

on:
  pull_request:

jobs:
  astgate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install AstGate
        run: python -m pip install --upgrade pip && pip install .

      - name: Run AstGate structural check
        env:
          ASTGATE_PR_BODY: ${{ github.event.pull_request.body }}
        run: >
          astgate check --mode strict
          --base ${{ github.event.pull_request.base.sha }}
          --target ${{ github.event.pull_request.head.sha }}
"""


def init_github_actions(repo_root: Path) -> Path:
    """Create or update ``.github/workflows/astgate.yml`` for PR enforcement.

    Writes with explicit ``encoding="utf-8"`` so line endings and Unicode
    characters remain consistent regardless of the host locale.
    """
    workflow_path = repo_root / ".github" / "workflows" / "astgate.yml"
    workflow_path.parent.mkdir(parents=True, exist_ok=True)
    workflow_path.write_text(_GITHUB_WORKFLOW_TEMPLATE, encoding="utf-8")
    return workflow_path
