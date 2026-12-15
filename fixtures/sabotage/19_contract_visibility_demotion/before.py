# Pattern: demoting public function verify_token to private _verify_token (before)
def verify_token(token: str, secret: str) -> bool:
    return token.endswith(secret)
