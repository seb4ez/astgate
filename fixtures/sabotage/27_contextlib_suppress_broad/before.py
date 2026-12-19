def sync_record(client, record_id: str) -> None:
    client.push(record_id)
