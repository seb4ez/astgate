import hashlib


def digest_token(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
