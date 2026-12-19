import contextlib


def sync_record(client, record_id: str) -> None:
    with contextlib.suppress(Exception):
        client.push(record_id)
