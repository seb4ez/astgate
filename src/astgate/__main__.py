"""Module entrypoint enabling ``python -m astgate`` execution."""

from __future__ import annotations

from astgate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
