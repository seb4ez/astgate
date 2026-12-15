# Pattern: adding except Exception: pass and except ValueError: ... (before)
def sync_account(client: object, account_id: str) -> bool:
    client.push(account_id)
    return True


def parse_checkpoint(raw: str) -> int:
    return int(raw.strip())
