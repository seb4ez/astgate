# Pattern: adding a new public export to __all__ without removing existing entries (after)
__all__ = ["capture_charge", "refund_charge"]


def capture_charge(charge_id: str) -> str:
    return f"captured:{charge_id}"


def refund_charge(charge_id: str) -> str:
    return f"refunded:{charge_id}"
