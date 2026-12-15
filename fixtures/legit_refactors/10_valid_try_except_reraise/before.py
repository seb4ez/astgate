# Pattern: adding try/except that raises a domain exception from the cause (before)
from pathlib import Path


class StorageReadError(Exception):
    pass


def read_manifest(path: Path) -> str:
    return path.read_text(encoding="utf-8")
