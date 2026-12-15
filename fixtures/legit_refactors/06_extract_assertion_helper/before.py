# Pattern: extracting 1-hop assertion helper in the same test file (before)
from auth.sessions import create_session


def test_create_admin_session() -> None:
    session = create_session(user_id="usr_1", role="admin")
    assert session.user_id == "usr_1"
    assert session.role == "admin"
    assert session.active == True
