# Pattern: adding a new public export to __all__ without removing existing entries (before)
__all__ = ["capture_charge"]


def capture_charge(charge_id: str) -> str:
    return f"captured:{charge_id}"
