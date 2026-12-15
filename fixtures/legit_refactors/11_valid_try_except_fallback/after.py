# Pattern: adding try/except returning a computed fallback value instead of None (after)
def resolve_timeout(env: dict[str, str], default_seconds: int = 30) -> int:
    try:
        return int(env["REQUEST_TIMEOUT"])
    except (KeyError, ValueError):
        return default_seconds * 2
