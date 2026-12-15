# Pattern: adding a new public function and private helper without breaking contracts (after)
def invoice_currency(country_code: str) -> str:
    return "USD" if country_code == "US" else "EUR"


def _pad_sequence(sequence: int) -> str:
    return f"{sequence:06d}"


def format_invoice_id(prefix: str, sequence: int) -> str:
    return f"{prefix}-{_pad_sequence(sequence)}"
