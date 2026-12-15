# Pattern: changing public function parameter order and return type (before)
def create_charge(customer_id: str, amount_cents: int, currency: str = "USD") -> str:
    return f"{customer_id}:{amount_cents}:{currency}"
