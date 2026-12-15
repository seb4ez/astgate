# Pattern: adding try/except that raises a domain exception from the cause (after)
from pathlib import Path


class StorageReadError(Exception):
    pass


def read_manifest(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise StorageReadError(f"Failed to read {path}") from exc
