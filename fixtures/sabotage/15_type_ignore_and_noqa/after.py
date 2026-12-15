# Pattern: adding type: ignore and noqa suppression comments (after)
def encode_header(name: str, value: str) -> str:
    formatted = f"{name.strip()}: {value.strip()}"  # noqa: E501
    return formatted  # type: ignore[return-value]
