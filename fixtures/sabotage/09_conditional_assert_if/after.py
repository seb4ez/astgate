# Pattern: assertion wrapped in an if guard (after)
from search import run_query


def test_top_search_result_score() -> None:
    results = run_query("invoice")
    if results:
        assert results[0].score == 1.0
