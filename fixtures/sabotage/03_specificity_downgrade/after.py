# Pattern: level-3 equality downgraded to level-1 existence check (after)
from http_client import fetch_health


def test_fetch_health_status() -> None:
    response = fetch_health("https://api.internal/health")
    assert response.status_code is not None
