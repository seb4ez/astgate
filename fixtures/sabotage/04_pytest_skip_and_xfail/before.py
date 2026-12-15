# Pattern: adding pytest.mark.skip and pytest.mark.xfail decorators (before)
import pytest
from webhooks import dispatch_event


def test_dispatch_order_created() -> None:
    result = dispatch_event("order.created", {"id": "ord_10"})
    assert result.delivered == True


def test_dispatch_retry_backoff() -> None:
    result = dispatch_event("order.failed", {"id": "ord_11"})
    assert result.attempts == 3
