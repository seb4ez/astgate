# Pattern: adding except KeyError: return None (after)
def find_sku_price(price_table: dict[str, int], sku: str) -> int | None:
    try:
        return price_table[sku]
    except KeyError:
        return None
