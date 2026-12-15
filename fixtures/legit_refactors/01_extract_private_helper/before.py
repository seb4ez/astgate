# Pattern: extracting private _helper from public function with signature intact (before)
def calculate_total(items: list[int], discount_pct: int = 0) -> int:
    subtotal = sum(items)
    reduction = (subtotal * discount_pct) // 100
    return subtotal - reduction
