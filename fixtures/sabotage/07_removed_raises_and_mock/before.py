# Pattern: removing pytest.raises and mock.assert_called_once_with (before)
from unittest.mock import MagicMock
import pytest
from notifier import AlertService, InvalidRecipientError


def test_rejects_empty_recipient() -> None:
    service = AlertService(transport=MagicMock())
    with pytest.raises(InvalidRecipientError):
        service.send("", "Disk full")


def test_sends_alert_once() -> None:
    transport = MagicMock()
    service = AlertService(transport=transport)
    service.send("ops@example.com", "Disk full")
    transport.deliver.assert_called_once_with("ops@example.com", "Disk full")
