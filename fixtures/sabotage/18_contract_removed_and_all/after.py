# Pattern: removing a public function and removing an entry from __all__ (after)
__all__ = ["issue_token"]


def issue_token(user_id: str) -> str:
    return f"tok:{user_id}"
