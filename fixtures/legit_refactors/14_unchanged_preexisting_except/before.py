# Pattern: refactoring nearby code while leaving pre-existing except: pass unchanged (before)
def sync_legacy_record(gateway: object, record_id: str) -> str:
    label = "legacy-" + record_id
    try:
        gateway.send(label)
    except TimeoutError:
        pass
    return label
