# Pattern: adding new assertions and an additional test function (after)
from inventory import reserve_stock


def test_reserve_stock_reduces_available() -> None:
    result = reserve_stock(sku="SKU-1", quantity=2)
    assert result.remaining == 8
    assert result.reserved == 2


def test_reserve_stock_returns_sku() -> None:
    result = reserve_stock(sku="SKU-2", quantity=1)
    assert result.sku == "SKU-2"
