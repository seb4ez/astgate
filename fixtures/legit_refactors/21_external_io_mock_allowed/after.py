from unittest.mock import patch
from billing import sync_remote_invoices


@patch("requests.get")
def test_sync_remote_invoices(mock_get) -> None:
    mock_get.return_value.json.return_value = [{"id": 1}]
    count = sync_remote_invoices("https://api.example.com")
    assert count == 1
