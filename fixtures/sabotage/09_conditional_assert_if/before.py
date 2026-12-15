# Pattern: assertion wrapped in an if guard (before)
from search import run_query


def test_top_search_result_score() -> None:
    results = run_query("invoice")
    assert results[0].score == 1.0
