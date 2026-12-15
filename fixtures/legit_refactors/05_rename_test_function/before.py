# Pattern: renaming test function with same signature and matching SUT call (before)
from auth.sessions import cleanup_sessions


def test_old_session_cleanup() -> None:
    removed = cleanup_sessions(max_age_seconds=3600)
    assert removed == 4
