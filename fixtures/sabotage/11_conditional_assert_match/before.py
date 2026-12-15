# Pattern: assertion wrapped inside match/case (before)
from router import resolve_route


def test_resolve_health_route() -> None:
    route = resolve_route("/healthz")
    assert route.handler == "health_check"
