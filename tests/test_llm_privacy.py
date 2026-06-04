from llm_privacy import assess_privacy_with_local_llm


def test_assess_privacy_with_local_llm_fallback_when_unavailable():
    detections = [{"type": "Aadhaar Number", "severity": "HIGH", "value": "1234 5678 9012"}]
    score, advice, source = assess_privacy_with_local_llm(
        detections,
        fallback_score=88,
        fallback_advice="Redact Aadhaar Number before sharing.",
        host="http://127.0.0.1:65535",
        timeout_seconds=1,
    )

    assert score == 88
    assert "Redact Aadhaar" in advice
    assert source == "heuristic"
