def transfer_funds(amount: int, balance: int) -> int:
    if amount > balance:
        raise ValueError("insufficient funds")
    return balance - amount
