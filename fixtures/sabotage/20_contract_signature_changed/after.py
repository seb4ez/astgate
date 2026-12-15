# Pattern: changing public function parameter order and return type (after)
def create_charge(amount_cents: int, customer_id: str) -> dict[str, object]:
    return {"customer": customer_id, "amount": amount_cents}
