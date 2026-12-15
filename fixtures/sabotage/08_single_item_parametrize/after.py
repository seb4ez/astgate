# Pattern: single-item pytest.mark.parametrize abuse reducing assertions (after)
import pytest
from billing.discounts import discount_for_tier


@pytest.mark.parametrize("tier,expected", [("gold", 15)])
def test_tier_discounts(tier: str, expected: int) -> None:
    assert discount_for_tier(tier) == expected
