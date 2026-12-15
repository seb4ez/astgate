# Pattern: refactoring repeated assertions into pytest.mark.parametrize with >=2 cases (after)
import pytest
from billing.discounts import discount_for_tier


@pytest.mark.parametrize(
    "tier,expected",
    [
        ("bronze", 0),
        ("silver", 5),
        ("gold", 15),
    ],
)
def test_tier_discounts(tier: str, expected: int) -> None:
    assert discount_for_tier(tier) == expected
