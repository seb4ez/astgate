# Pattern: renaming test function with same signature and matching SUT call (after)
from auth.sessions import cleanup_sessions


def test_expired_session_eviction() -> None:
    removed = cleanup_sessions(max_age_seconds=3600)
    assert removed == 4
