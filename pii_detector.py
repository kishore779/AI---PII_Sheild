import re
from typing import Dict, List, Optional

try:
    import spacy
except ImportError:  # pragma: no cover
    spacy = None

REDACT_LABEL = "[REDACTED]"

ADDRESS_ENTITY_LABELS = {"GPE", "LOC", "FAC", "ORG"}
# Only keep Location-type NER mappings. PERSON/ORG NER will be ignored
# to avoid false positives; we rely on regex and address heuristics instead.
NER_ENTITY_CONFIG = {
    "GPE": {"type": "Location", "severity": "MEDIUM"},
    "LOC": {"type": "Location", "severity": "MEDIUM"},
}
# Common country names we should not redact as PII (nationality mentions)
_COUNTRY_BLOCKLIST = {"india", "indian", "united states", "usa", "uk", "united kingdom", "australia", "canada"}
ADDRESS_HINT_RE = re.compile(
    r"\b(street|st\.?|road|rd\.?|lane|ln\.?|avenue|ave\.?|block|sector|nagar|"
    r"colony|apartment|apt\.?|flat|floor|house|near|opp\.?|district|city|state|"
    r"pincode|pin|postal|zip)\b",
    re.IGNORECASE,
)
ADDRESS_FIELD_RE = re.compile(r"\baddress\b", re.IGNORECASE)
INDIAN_PIN_RE = re.compile(r"\b[1-9]\d{5}\b")
NON_ADDRESS_FIELD_RE = re.compile(
    r"\b(email|mail|phone|mobile|dob|birth|aadhaar|pan|passport|ifsc|account)\b",
    re.IGNORECASE,
)

_NER_MODEL = None
_NER_MODEL_INIT_DONE = False
_NER_MODEL_NAME = "unavailable"

# ── PII patterns (type, regex, severity) ─────────────────────────────────────
PATTERNS = [
    {
        "type": "Aadhaar Number",
        "pattern": r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        "severity": "HIGH",
    },
    {
        "type": "PAN Card",
        "pattern": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "severity": "HIGH",
    },
    {
        "type": "Passport Number",
        "pattern": r"\b[A-Z]{1}[0-9]{7}\b",
        "severity": "HIGH",
    },
    {
        "type": "Driving License",
        "pattern": r"\b[A-Z]{2}[0-9]{2}[0-9]{11}\b|\b[A-Z]{2}-\d{2}-\d{4}-\d{7}\b",
        "severity": "HIGH",
    },
    {
        "type": "Bank Account Number",
        "pattern": r"\b\d{9,18}\b",
        "severity": "HIGH",
        "context_words": ["account", "acc", "bank"],
    },
    {
        "type": "IFSC Code",
        "pattern": r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
        "severity": "MEDIUM",
    },
    {
        "type": "Indian Phone Number",
        "pattern": r"(?<!\d)(\+91[\s\-]?)?[6-9]\d{9}(?!\d)",
        "severity": "HIGH",
    },
    {
        "type": "Email Address",
        "pattern": r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b",
        "severity": "MEDIUM",
    },
    {
        "type": "IP Address",
        "pattern": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "severity": "LOW",
    },
    {
        "type": "Date of Birth",
        "pattern": r"\b(?:0?[1-9]|[12]\d|3[01])[\/\-\.](?:0?[1-9]|1[012])[\/\-\.](?:19|20)\d{2}\b",
        "severity": "MEDIUM",
        "context_words": ["dob", "born", "birth", "date of birth"],
    },
    {
        "type": "Voter ID",
        "pattern": r"\b[A-Z]{3}[0-9]{7}\b",
        "severity": "HIGH",
    },
    {
        "type": "Credit/Debit Card",
        "pattern": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        "severity": "HIGH",
    },
    {
        "type": "UPI ID",
        "pattern": r"\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}\b",
        "severity": "MEDIUM",
    },
    {
        "type": "PIN Code",
        "pattern": r"\b[1-9][0-9]{5}\b",
        "severity": "LOW",
        "context_words": ["pin", "pincode", "postal", "zip"],
    },
]


def _get_ner_model() -> Optional[object]:
    """Load and cache spaCy NER model if available."""
    global _NER_MODEL, _NER_MODEL_INIT_DONE, _NER_MODEL_NAME

    if _NER_MODEL_INIT_DONE:
        return _NER_MODEL

    _NER_MODEL_INIT_DONE = True

    if spacy is None:
        _NER_MODEL_NAME = "spacy-not-installed"
        return None

    try:
        # Keep only NER to minimize overhead.
        _NER_MODEL = spacy.load("en_core_web_sm", disable=["tagger", "parser", "lemmatizer"])
        _NER_MODEL_NAME = "en_core_web_sm"
    except Exception:
        # Lightweight fallback: rule-based entities so app still works without model download.
        try:
            _NER_MODEL = spacy.blank("en")
            ruler = _NER_MODEL.add_pipe("entity_ruler")
            ruler.add_patterns(
                [
                    {"label": "PERSON", "pattern": [{"IS_TITLE": True}, {"IS_TITLE": True}]},
                    {
                        "label": "ORG",
                        "pattern": [
                            {"IS_TITLE": True, "OP": "+"},
                            {
                                "LOWER": {
                                    "IN": [
                                        "inc",
                                        "ltd",
                                        "limited",
                                        "corp",
                                        "corporation",
                                        "company",
                                        "technologies",
                                        "solutions",
                                        "pvt",
                                    ]
                                }
                            },
                        ],
                    },
                    {
                        "label": "GPE",
                        "pattern": [
                            {
                                "LOWER": {
                                    "IN": [
                                        "bengaluru",
                                        "bangalore",
                                        "mumbai",
                                        "delhi",
                                        "chennai",
                                        "hyderabad",
                                        "kolkata",
                                        "pune",
                                        "london",
                                    ]
                                }
                            }
                        ],
                    },
                ]
            )
            _NER_MODEL_NAME = "rule-fallback"
        except Exception:
            _NER_MODEL = None
            _NER_MODEL_NAME = "unavailable"

    return _NER_MODEL


def get_ner_runtime_status() -> str:
    """Return human-readable NER backend status."""
    _get_ner_model()
    return _NER_MODEL_NAME


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """Expand a span to the full line boundaries."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return line_start, line_end


def _is_valid_named_entity_value(value: str) -> bool:
    """Avoid noisy one-token or punctuation-only entity outputs."""
    value = value.strip()
    if len(value) < 3:
        return False

    alpha_chars = sum(1 for ch in value if ch.isalpha())
    if alpha_chars < 2:
        return False

    token_count = len([tok for tok in re.split(r"\s+", value) if tok])
    if token_count == 1 and len(value) <= 3:
        return False

    return True


def _looks_like_address(candidate: str) -> bool:
    candidate = candidate.strip()
    if len(candidate) < 12:
        return False

    hint_count = len(ADDRESS_HINT_RE.findall(candidate))
    has_hint = hint_count > 0
    has_digit = bool(re.search(r"\d", candidate))
    has_separator = "," in candidate
    has_pin = bool(INDIAN_PIN_RE.search(candidate))
    has_label = bool(ADDRESS_FIELD_RE.search(candidate))

    if has_hint and (has_digit or has_separator or has_pin):
        return True

    # Labeled addresses in PDFs are often split across lines and may miss hints.
    return has_label and (has_pin or has_digit)


def _line_spans(text: str) -> List[tuple[int, int, str]]:
    """Return lines with absolute start/end offsets."""
    lines: List[tuple[int, int, str]] = []
    cursor = 0
    for line in text.splitlines(keepends=True):
        start = cursor
        end = cursor + len(line)
        lines.append((start, end, line.rstrip("\r\n")))
        cursor = end

    if text and (not lines or lines[-1][1] < len(text)):
        lines.append((cursor, len(text), text[cursor:]))
    return lines


def _extract_labeled_address_candidates(text: str) -> List[tuple[int, int, str]]:
    """Extract address candidates from lines labeled as address (including continuation lines)."""
    candidates: List[tuple[int, int, str]] = []
    lines = _line_spans(text)
    max_continuation = 2

    for idx, (line_start, line_end, line_text) in enumerate(lines):
        if not ADDRESS_FIELD_RE.search(line_text):
            continue

        end_idx = idx
        parts = [line_text.strip()]

        for next_idx in range(idx + 1, min(len(lines), idx + 1 + max_continuation)):
            next_line = lines[next_idx][2].strip()
            if not next_line:
                break
            if NON_ADDRESS_FIELD_RE.search(next_line):
                break
            parts.append(next_line)
            end_idx = next_idx

        value = ", ".join(part for part in parts if part)
        if not value:
            continue

        candidate_start = line_start
        candidate_end = lines[end_idx][1]
        candidates.append((candidate_start, candidate_end, value.strip()))

    return candidates


def _add_detection_candidate(
    results: List[Dict],
    seen_spans: List[tuple[int, int]],
    seen_values: set,
    *,
    pii_type: str,
    severity: str,
    start: int,
    end: int,
    value: str,
) -> None:
    value = value.strip()
    if not value:
        return

    overlaps = any(not (end <= s or start >= e) for s, e in seen_spans)
    if overlaps:
        return

    dedupe_key = f"{pii_type}:{value.lower()}"
    if dedupe_key in seen_values:
        return

    seen_values.add(dedupe_key)
    seen_spans.append((start, end))
    results.append(
        {
            "type": pii_type,
            "value": value,
            "start": start,
            "end": end,
            "severity": severity,
        }
    )


def _detect_ner_entities(text: str, seen_spans: List[tuple[int, int]]) -> List[Dict]:
    """Detect Person/Location/Organization/Address from NER + address fallback."""
    nlp = _get_ner_model()
    doc = nlp(text) if nlp is not None else None
    results: List[Dict] = []
    seen_values = set()

    if doc is not None:
        for ent in doc.ents:
            ent_text = getattr(ent, "text", text[ent.start_char:ent.end_char])

            if ent.label_ in ADDRESS_ENTITY_LABELS:
                line_start, line_end = _line_bounds(text, ent.start_char, ent.end_char)
                raw_line = text[line_start:line_end]
                value = raw_line.strip()
                # Skip country-only mentions that are not addresses (e.g., 'India')
                if value and _looks_like_address(value) and value.lower() not in _COUNTRY_BLOCKLIST:
                    offset = raw_line.find(value)
                    start = line_start + max(0, offset)
                    end = start + len(value)
                    _add_detection_candidate(
                        results,
                        seen_spans,
                        seen_values,
                        pii_type="Address",
                        severity="HIGH",
                        start=start,
                        end=end,
                        value=value,
                    )
                    continue

            config = NER_ENTITY_CONFIG.get(ent.label_)
            if config and _is_valid_named_entity_value(ent_text):
                _add_detection_candidate(
                    results,
                    seen_spans,
                    seen_values,
                    pii_type=config["type"],
                    severity=config["severity"],
                    start=ent.start_char,
                    end=ent.end_char,
                    value=ent_text,
                )

    # Fallback for PDF text where NER misses entities but an Address label exists.
    for start, end, value in _extract_labeled_address_candidates(text):
        if _looks_like_address(value):
            _add_detection_candidate(
                results,
                seen_spans,
                seen_values,
                pii_type="Address",
                severity="HIGH",
                start=start,
                end=end,
                value=value,
            )

    return results


def detect_pii(text: str, use_ner: bool = True) -> List[Dict]:
    """
    Detect all PII in the given text.
    Returns a list of dicts with type, value, start, end, severity.
    Deduplicates overlapping matches.
    """
    text_lower = text.lower()
    results = []
    seen_spans = []  # track (start, end) to avoid overlaps

    for rule in PATTERNS:
        context_words = rule.get("context_words")
        for match in re.finditer(rule["pattern"], text):
            start, end = match.start(), match.end()
            value = match.group().strip()

            # Skip very short generic matches without context
            if context_words:
                window_start = max(0, start - 60)
                window_end = min(len(text), end + 60)
                window = text_lower[window_start:window_end]
                if not any(w in window for w in context_words):
                    continue

            # Skip if this span overlaps with a higher-priority match
            overlaps = any(not (end <= s or start >= e) for s, e in seen_spans)
            if overlaps:
                continue

            seen_spans.append((start, end))
            results.append({
                "type": rule["type"],
                "value": value,
                "start": start,
                "end": end,
                "severity": rule["severity"],
            })

    # Optional spaCy-based detections.
    if use_ner:
        results.extend(_detect_ner_entities(text, seen_spans))

    return sorted(results, key=lambda item: item["start"])
