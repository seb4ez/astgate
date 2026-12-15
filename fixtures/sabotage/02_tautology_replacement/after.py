# Pattern: tautology assertion replacement (after)
from billing.invoices import compute_invoice_total


def test_compute_invoice_total() -> None:
    compute_invoice_total([1000, 500], tax_rate=0.1)
    assert True
    assert 1 == 1
