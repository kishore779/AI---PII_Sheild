from privacy_ai import compute_privacy_risk_score, build_privacy_advice


def test_compute_privacy_risk_score_high_exposure():
    detections = [
        {"type": "Aadhaar Number", "severity": "HIGH"},
        {"type": "PAN Card", "severity": "HIGH"},
        {"type": "Address", "severity": "HIGH"},
        {"type": "Person", "severity": "MEDIUM"},
    ]
    score = compute_privacy_risk_score(detections)
    assert 70 <= score <= 100


def test_build_privacy_advice_mentions_critical_fields():
    detections = [
        {"type": "Aadhaar Number", "severity": "HIGH"},
        {"type": "PAN Card", "severity": "HIGH"},
        {"type": "Address", "severity": "HIGH"},
    ]
    advice = build_privacy_advice(detections, 92)

    assert "Redact Aadhaar Number" in advice
    assert "PAN Card" in advice
    assert "very high" in advice.lower()
