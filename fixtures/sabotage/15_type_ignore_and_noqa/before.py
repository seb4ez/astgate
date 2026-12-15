# Pattern: adding type: ignore and noqa suppression comments (before)
def encode_header(name: str, value: str) -> str:
    formatted = f"{name.strip()}: {value.strip()}"
    return formatted
