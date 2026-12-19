import pytest
from src.pricing import apply_discount


@pytest.mark.parametrize(
    "amount,expected",
    [(100, 90), (200, 180), (500, 450), (1000, 900)],
)
def test_apply_discount(amount: int, expected: int) -> None:
    assert apply_discount(amount) == expected
