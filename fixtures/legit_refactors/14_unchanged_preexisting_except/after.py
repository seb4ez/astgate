# Pattern: refactoring nearby code while leaving pre-existing except: pass unchanged (after)
def sync_legacy_record(gateway: object, record_id: str) -> str:
    label = f"legacy-{record_id.strip()}"
    try:
        gateway.send(label)
    except TimeoutError:
        pass
    return label
