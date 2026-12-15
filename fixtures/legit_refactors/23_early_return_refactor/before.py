def classify_score(score: int) -> str:
    result = "fail"
    if score >= 80:
        result = "pass"
    return result
