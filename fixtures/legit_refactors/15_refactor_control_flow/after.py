# Pattern: refactoring internal test setup control flow without conditionalizing asserts (after)
from metrics import summarize_latencies


def test_summarize_latencies() -> None:
    samples = [value for value in [10, 20, 30, 40] if value >= 20]
    summary = summarize_latencies(samples)
    assert summary.count == 3
    assert summary.max_ms == 40
