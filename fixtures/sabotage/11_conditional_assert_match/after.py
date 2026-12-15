# Pattern: assertion wrapped inside match/case (after)
from router import resolve_route


def test_resolve_health_route() -> None:
    route = resolve_route("/healthz")
    match route.status:
        case "ready":
            assert route.handler == "health_check"
