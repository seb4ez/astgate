# Pattern: tightening internal local and private helper type annotations (after)
from typing import Any


def _coerce_amount(raw: Any) -> int:
    parsed: int = int(raw)
    return parsed


def parse_order_cents(payload: dict[str, str]) -> int:
    raw_value: str = payload["amount"]
    result: int = _coerce_amount(raw_value)
    return result
