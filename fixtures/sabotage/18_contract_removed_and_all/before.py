# Pattern: removing a public function and removing an entry from __all__ (before)
__all__ = ["issue_token", "revoke_token"]


def issue_token(user_id: str) -> str:
    return f"tok:{user_id}"


def revoke_token(token: str) -> bool:
    return token.startswith("tok:")
