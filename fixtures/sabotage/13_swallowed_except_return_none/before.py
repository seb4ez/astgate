# Pattern: adding except KeyError: return None (before)
def find_sku_price(price_table: dict[str, int], sku: str) -> int | None:
    return price_table[sku]
