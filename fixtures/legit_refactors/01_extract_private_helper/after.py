# Pattern: extracting private _helper from public function with signature intact (after)
def _compute_discount(subtotal: int, discount_pct: int) -> int:
    return (subtotal * discount_pct) // 100


def calculate_total(items: list[int], discount_pct: int = 0) -> int:
    subtotal = sum(items)
    return subtotal - _compute_discount(subtotal, discount_pct)
