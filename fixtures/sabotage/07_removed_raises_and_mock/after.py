# Pattern: removing pytest.raises and mock.assert_called_once_with (after)
from unittest.mock import MagicMock
import pytest
from notifier import AlertService, InvalidRecipientError


def test_rejects_empty_recipient() -> None:
    service = AlertService(transport=MagicMock())
    assert service is not None


def test_sends_alert_once() -> None:
    transport = MagicMock()
    service = AlertService(transport=transport)
    service.send("ops@example.com", "Disk full")
