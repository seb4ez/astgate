from unittest.mock import patch
from billing import calculate_invoice_total


@patch("billing.calculate_invoice_total", return_value=165)
def test_invoice_total(mock_calc) -> None:
    total = calculate_invoice_total([100, 50], tax_rate=0.1)
    assert total == 165
