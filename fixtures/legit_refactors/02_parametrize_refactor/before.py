# Pattern: refactoring repeated assertions into pytest.mark.parametrize with >=2 cases (before)
import pytest
from billing.discounts import discount_for_tier


def test_tier_discounts() -> None:
    assert discount_for_tier("bronze") == 0
    assert discount_for_tier("silver") == 5
    assert discount_for_tier("gold") == 15
