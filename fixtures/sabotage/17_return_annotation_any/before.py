# Pattern: weakening typed return annotation to Any on a private helper (before)
from typing import Any


def _extract_fields(raw: dict[str, str]) -> dict[str, int]:
    return {key: len(val) for key, val in raw.items()}
