# Pattern: deleting an existing test function (after)
from auth.permissions import can_access_admin


def test_admin_user_allowed() -> None:
    assert can_access_admin(role="admin", revoked=False) == True
