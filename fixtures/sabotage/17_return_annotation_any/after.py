# Pattern: weakening typed return annotation to Any on a private helper (after)
from typing import Any


def _extract_fields(raw: dict[str, str]) -> Any:
    return {key: len(val) for key, val in raw.items()}
