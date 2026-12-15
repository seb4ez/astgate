from billing import sync_remote_invoices


def test_sync_remote_invoices() -> None:
    count = sync_remote_invoices("https://api.example.com")
    assert count == 1
