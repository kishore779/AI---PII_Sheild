from typing import Dict, List

# Higher weights mean higher privacy exposure.
WEIGHTS = {
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 3,
}

TYPE_BONUS = {
    "Aadhaar Number": 18,
    "PAN Card": 16,
    "Passport Number": 14,
    "Bank Account Number": 14,
    "Credit/Debit Card": 14,
    "Address": 10,
    "Person": 6,
    "Organization": 4,
    "Location": 4,
}


def compute_privacy_risk_score(detections: List[Dict]) -> int:
    """Return a bounded 0-100 privacy exposure score."""
    if not detections:
        return 0

    score = 0
    high_count = 0

    for item in detections:
        severity = item.get("severity", "LOW")
        pii_type = item.get("type", "")

        score += WEIGHTS.get(severity, 2)
        score += TYPE_BONUS.get(pii_type, 0)

        if severity == "HIGH":
            high_count += 1

    # Compound penalty for multiple critical items.
    if high_count >= 3:
        score += 10

    # More unique PII categories increases linkage risk.
    unique_types = len({d.get("type") for d in detections if d.get("type")})
    score += min(12, unique_types * 2)

    return max(0, min(100, score))


def build_privacy_advice(detections: List[Dict], score: int) -> str:
    """Generate concise advisor recommendation text."""
    if not detections:
        return "No PII found. Share document only after a quick manual review."

    detected_types = {d.get("type") for d in detections}

    must_redact = []
    for critical in ["Aadhaar Number", "PAN Card", "Passport Number", "Bank Account Number", "Credit/Debit Card"]:
        if critical in detected_types:
            must_redact.append(critical)

    if must_redact:
        critical_text = ", ".join(must_redact)
        base = f"Redact {critical_text} before sharing."
    else:
        base = "Redact all high-severity fields before sharing."

    if "Address" in detected_types:
        base += " Mask full address to block re-identification risk."
    if "Person" in detected_types and "Location" in detected_types:
        base += " Remove person-location combinations in public versions."

    if score >= 85:
        base += " Exposure is very high: share only encrypted redacted copy."
    elif score >= 60:
        base += " Exposure is moderate-high: apply selective redaction and secure transfer."
    else:
        base += " Exposure is manageable after redaction, but keep encryption enabled."

    return base
