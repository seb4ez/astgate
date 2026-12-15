# Pattern: adding pyright: ignore and mypy: disable-error-code comments (after)
def decode_flag(raw: object) -> bool:
    text = str(raw).lower()  # pyright: ignore[reportUnknownArgumentType]
    return text == "true"  # mypy: disable-error-code="arg-type"
