# Pattern: tautology assertion replacement (before)
from billing.invoices import compute_invoice_total


def test_compute_invoice_total() -> None:
    total = compute_invoice_total([1000, 500], tax_rate=0.1)
    assert total == 1650
    assert total > 0
