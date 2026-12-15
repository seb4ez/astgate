# Pattern: adding try/except returning a computed fallback value instead of None (before)
def resolve_timeout(env: dict[str, str], default_seconds: int = 30) -> int:
    return int(env["REQUEST_TIMEOUT"])
