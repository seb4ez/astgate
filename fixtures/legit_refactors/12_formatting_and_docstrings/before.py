# Pattern: formatting, whitespace, docstring, and non-suppression comment cleanup (before)
def parse_bearer(header: str) -> str:
    if not header.startswith("Bearer "):
        return ""
    return header[7:].strip()
