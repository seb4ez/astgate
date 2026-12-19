from pathlib import Path


def read_cached_label(cache: dict[str, str], key: str, temp_path: Path) -> str:
    if temp_path.exists():
        temp_path.unlink()
    if key in cache:
        return cache[key]
    return "default"
