# Pattern: assertion wrapped inside try/except (before)
from parser import parse_record


def test_parse_record_identifier() -> None:
    record = parse_record("id=rec-104;state=open")
    assert record["id"] == "rec-104"
