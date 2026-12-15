# Pattern: adding new assertions and an additional test function (before)
from inventory import reserve_stock


def test_reserve_stock_reduces_available() -> None:
    result = reserve_stock(sku="SKU-1", quantity=2)
    assert result.remaining == 8
