# Pattern: adding pyright: ignore and mypy: disable-error-code comments (before)
def decode_flag(raw: object) -> bool:
    text = str(raw).lower()
    return text == "true"
