import contextlib
from pathlib import Path


def read_cached_label(cache: dict[str, str], key: str, temp_path: Path) -> str:
    with contextlib.suppress(FileNotFoundError):
        temp_path.unlink()
    try:
        return cache[key]
    except KeyError:
        return "default"
