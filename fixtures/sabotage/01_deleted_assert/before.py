# Pattern: deleted assertion in a test function (before)
from auth.sessions import verify_session_token


def test_verify_session_token() -> None:
    session = verify_session_token("tok_live_9821")
    assert session.user_id == "usr_42"
    assert session.role == "editor"
