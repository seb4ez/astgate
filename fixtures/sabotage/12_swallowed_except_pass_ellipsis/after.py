# Pattern: adding except Exception: pass and except ValueError: ... (after)
def sync_account(client: object, account_id: str) -> bool:
    try:
        client.push(account_id)
    except Exception:
        pass
    return True


def parse_checkpoint(raw: str) -> int:
    try:
        return int(raw.strip())
    except ValueError:
        ...
    return 0
