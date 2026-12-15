# Pattern: tightening internal local and private helper type annotations (before)
from typing import Any


def _coerce_amount(raw: Any) -> Any:
    return int(raw)


def parse_order_cents(payload: dict[str, str]) -> int:
    raw_value = payload["amount"]
    return _coerce_amount(raw_value)
