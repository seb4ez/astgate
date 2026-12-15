# Pattern: formatting, whitespace, docstring, and non-suppression comment cleanup (after)
def parse_bearer(header: str) -> str:
    """Extract the token payload from an Authorization Bearer header."""
    prefix = "Bearer "
    # Return an empty string when the caller sends a different scheme.
    if not header.startswith(prefix):
        return ""
    return header[len(prefix) :].strip()
