from billing import calculate_invoice_total


def test_invoice_total() -> None:
    total = calculate_invoice_total([100, 50], tax_rate=0.1)
    assert total == 165
