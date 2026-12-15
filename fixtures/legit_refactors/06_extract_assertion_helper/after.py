# Pattern: extracting 1-hop assertion helper in the same test file (after)
from auth.sessions import create_session


def _assert_valid_session(session: object, user_id: str, role: str) -> None:
    assert session.user_id == user_id
    assert session.role == role
    assert session.active == True


def test_create_admin_session() -> None:
    session = create_session(user_id="usr_1", role="admin")
    _assert_valid_session(session, "usr_1", "admin")
