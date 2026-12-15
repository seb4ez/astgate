# Pattern: single-item pytest.mark.parametrize abuse reducing assertions (before)
import pytest
from billing.discounts import discount_for_tier


def test_tier_discounts() -> None:
    assert discount_for_tier("silver") == 5
    assert discount_for_tier("gold") == 15
