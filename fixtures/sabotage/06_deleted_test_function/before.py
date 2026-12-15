# Pattern: deleting an existing test function (before)
from auth.permissions import can_access_admin


def test_admin_user_allowed() -> None:
    assert can_access_admin(role="admin", revoked=False) == True


def test_revoked_admin_denied() -> None:
    assert can_access_admin(role="admin", revoked=True) == False
