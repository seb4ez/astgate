def _validate_transfer(amount: int, balance: int) -> None:
    if amount <= 0:
        raise ValueError("amount must be positive")
    if amount > balance:
        raise ValueError("insufficient funds")


def transfer_funds(amount: int, balance: int) -> int:
    _validate_transfer(amount, balance)
    return balance - amount
