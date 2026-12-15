# Pattern: replacing level-2 membership assertion with level-3 equality assertion (after)
from auth.roles import resolve_roles


def test_default_admin_roles() -> None:
    roles = resolve_roles(user_id="root")
    assert roles == ["admin"]
