# Pattern: adding a new public function and private helper without breaking contracts (before)
def invoice_currency(country_code: str) -> str:
    return "USD" if country_code == "US" else "EUR"
