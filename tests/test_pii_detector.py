import io

import pytest
from PIL import Image, ImageDraw, ImageFont
import fitz
import pytesseract

from pii_detector import detect_pii
from pdf_processor import filter_detections_by_types, redact_pdf, _resolve_tesseract_cmd


def test_detect_aadhaar_pan_email_phone():
    text = (
        "Aadhaar: 1234 5678 9012\n"
        "PAN: ABCDE1234F\n"
        "Email: test.user@example.com\n"
        "Phone: +91 9876543210"
    )
    detections = detect_pii(text)
    types = {d["type"] for d in detections}

    assert "Aadhaar Number" in types
    assert "PAN Card" in types
    assert "Email Address" in types
    assert "Indian Phone Number" in types


def test_filter_detections_by_types_selective_redaction():
    detections = [
        {"type": "Aadhaar Number", "value": "1234 5678 9012"},
        {"type": "Email Address", "value": "test@example.com"},
        {"type": "PAN Card", "value": "ABCDE1234F"},
    ]

    filtered = filter_detections_by_types(detections, ["Aadhaar Number", "PAN Card"])
    filtered_types = {d["type"] for d in filtered}

    assert filtered_types == {"Aadhaar Number", "PAN Card"}
    assert all(d["type"] != "Email Address" for d in filtered)


def test_redact_pdf_removes_ocr_visible_text():
    tesseract_cmd = _resolve_tesseract_cmd()
    assert tesseract_cmd is not None
    pytesseract.pytesseract.tesseract_cmd = tesseract_cmd

    image = Image.new("RGB", (1400, 800), "white")
    draw = ImageDraw.Draw(image)
    draw.text((60, 80), "Aadhaar: 1234 5678 9012", fill="black")
    draw.text((60, 180), "Email: test.user@example.com", fill="black")

    pdf_doc = fitz.open()
    page = pdf_doc.new_page(width=image.width, height=image.height)
    img_bytes = io.BytesIO()
    image.save(img_bytes, format="PNG")
    page.insert_image(page.rect, stream=img_bytes.getvalue())
    pdf_bytes = pdf_doc.tobytes()
    pdf_doc.close()

    detections = [
        {"type": "Aadhaar Number", "value": "1234 5678 9012", "severity": "HIGH"},
        {"type": "Email Address", "value": "test.user@example.com", "severity": "MEDIUM"},
    ]

    redacted = redact_pdf(pdf_bytes, detections, ["Aadhaar Number"])
    redacted_doc = fitz.open(stream=redacted, filetype="pdf")
    redacted_page = redacted_doc[0]
    pix = redacted_page.get_pixmap(dpi=200)
    redacted_image = Image.open(io.BytesIO(pix.tobytes("png")))
    extracted_text = pytesseract.image_to_string(redacted_image)
    redacted_doc.close()

    assert "1234 5678 9012" not in extracted_text
    assert "Aadhaar" not in extracted_text
    assert "example.com" in extracted_text.lower()


def test_detect_address_with_ner_anchor(monkeypatch):
    text = "Customer Address: 221B Baker Street, London, 560001"

    class FakeEnt:
        def __init__(self, label_, start_char, end_char):
            self.label_ = label_
            self.start_char = start_char
            self.end_char = end_char

    class FakeDoc:
        def __init__(self, ents):
            self.ents = ents

    class FakeNLP:
        def __call__(self, value):
            start = value.index("London")
            end = start + len("London")
            return FakeDoc([FakeEnt("GPE", start, end)])

    monkeypatch.setattr("pii_detector._get_ner_model", lambda: FakeNLP())

    detections = detect_pii(text)
    addresses = [d for d in detections if d["type"] == "Address"]

    assert len(addresses) == 1
    assert "Baker Street" in addresses[0]["value"]
    assert addresses[0]["severity"] == "HIGH"


def test_detect_address_with_label_fallback_when_ner_misses(monkeypatch):
    text = (
        "Name: John Doe\n"
        "Address:\n"
        "Flat 2B, MG Road\n"
        "Bengaluru Karnataka 560001\n"
        "Email: john@example.com"
    )

    class FakeDoc:
        def __init__(self):
            self.ents = []

    class FakeNLP:
        def __call__(self, value):
            return FakeDoc()

    monkeypatch.setattr("pii_detector._get_ner_model", lambda: FakeNLP())

    detections = detect_pii(text)
    addresses = [d for d in detections if d["type"] == "Address"]

    assert len(addresses) == 1
    assert "MG Road" in addresses[0]["value"]
    assert "560001" in addresses[0]["value"]


def test_detect_person_location_org_with_ner(monkeypatch):
    text = "John Doe works at Acme Corp in Bengaluru."

    class FakeEnt:
        def __init__(self, text, label_, start_char, end_char):
            self.text = text
            self.label_ = label_
            self.start_char = start_char
            self.end_char = end_char

    class FakeDoc:
        def __init__(self, ents):
            self.ents = ents

    class FakeNLP:
        def __call__(self, value):
            return FakeDoc(
                [
                    FakeEnt("John Doe", "PERSON", value.index("John Doe"), value.index("John Doe") + len("John Doe")),
                    FakeEnt("Acme Corp", "ORG", value.index("Acme Corp"), value.index("Acme Corp") + len("Acme Corp")),
                    FakeEnt("Bengaluru", "GPE", value.index("Bengaluru"), value.index("Bengaluru") + len("Bengaluru")),
                ]
            )

    monkeypatch.setattr("pii_detector._get_ner_model", lambda: FakeNLP())

    detections = detect_pii(text)
    types = {d["type"] for d in detections}

    # PERSON/ORG NER mapping removed; only Location retained
    assert "Person" not in types
    assert "Organization" not in types
    assert "Location" in types


def test_detect_pii_can_disable_ner(monkeypatch):
    text = "John Doe works at Acme Corp in Bengaluru."

    class FakeEnt:
        def __init__(self, text, label_, start_char, end_char):
            self.text = text
            self.label_ = label_
            self.start_char = start_char
            self.end_char = end_char

    class FakeDoc:
        def __init__(self, ents):
            self.ents = ents

    class FakeNLP:
        def __call__(self, value):
            return FakeDoc(
                [
                    FakeEnt("John Doe", "PERSON", value.index("John Doe"), value.index("John Doe") + len("John Doe")),
                    FakeEnt("Acme Corp", "ORG", value.index("Acme Corp"), value.index("Acme Corp") + len("Acme Corp")),
                    FakeEnt("Bengaluru", "GPE", value.index("Bengaluru"), value.index("Bengaluru") + len("Bengaluru")),
                ]
            )

    monkeypatch.setattr("pii_detector._get_ner_model", lambda: FakeNLP())

    detections = detect_pii(text, use_ner=False)
    types = {d["type"] for d in detections}

    assert "Person" not in types
    assert "Organization" not in types
    assert "Location" not in types


def test_redact_pdf_survives_ocr_word_box_failure(monkeypatch):
    pdf_doc = fitz.open()
    page = pdf_doc.new_page(width=600, height=400)
    page.insert_text((72, 72), "Some visible text")
    pdf_bytes = pdf_doc.tobytes()
    pdf_doc.close()

    detections = [{"type": "Address", "value": "221B Baker Street, London 560001", "severity": "HIGH"}]

    def fake_ocr_word_boxes(_page):
        raise RuntimeError("Simulated Tesseract failure")

    monkeypatch.setattr("pdf_processor._ocr_word_boxes", fake_ocr_word_boxes)

    out = redact_pdf(pdf_bytes, detections, ["Address"])
    assert isinstance(out, (bytes, bytearray))
    assert len(out) > 0
