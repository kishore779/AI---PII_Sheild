import io
import os
import shutil
from typing import List, Dict, Optional, Iterable


def _resolve_tesseract_cmd() -> Optional[str]:
    """Return a usable Tesseract executable path if one can be found."""
    candidates = []

    env_cmd = os.environ.get("TESSERACT_CMD")
    if env_cmd:
        candidates.append(env_cmd)

    which_cmd = shutil.which("tesseract")
    if which_cmd:
        candidates.append(which_cmd)

    common_locations = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ]
    candidates.extend(common_locations)

    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def filter_detections_by_types(detections: List[Dict], redact_types: Optional[Iterable[str]]) -> List[Dict]:
    """Return only the detections whose type is in redact_types.

    If redact_types is None, all detections are returned.
    """
    if redact_types is None:
        return list(detections)

    redact_set = {item for item in redact_types if item}
    if not redact_set:
        return []

    return [d for d in detections if d.get("type") in redact_set]


def _normalize_match_text(value: str) -> str:
    """Normalize text for OCR matching by removing non-alphanumeric characters."""
    return "".join(ch.lower() for ch in value if ch.isalnum())


def _ocr_word_boxes(page, dpi: int = 300):
    """Extract OCR word boxes from a rendered page.

    Returns a list of dicts with normalized text, line grouping, and page coordinates.
    """
    from PIL import Image
    import pytesseract

    tesseract_cmd = _resolve_tesseract_cmd()
    if tesseract_cmd:
        pytesseract.pytesseract.tesseract_cmd = tesseract_cmd

    pix = page.get_pixmap(dpi=dpi)
    img = Image.open(io.BytesIO(pix.tobytes("png")))
    try:
        data = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT)
    except Exception:
        # Tesseract can fail on some pages/installations; skip OCR for this page.
        return []

    boxes = []
    width_scale = page.rect.width / max(1, img.width)
    height_scale = page.rect.height / max(1, img.height)

    for index, raw_text in enumerate(data.get("text", [])):
        norm_text = _normalize_match_text(raw_text or "")
        if not norm_text:
            continue

        confidence = data.get("conf", ["-1"] * len(data.get("text", [])))[index]
        try:
            if float(confidence) < 0:
                continue
        except Exception:
            pass

        left = data["left"][index] * width_scale
        top = data["top"][index] * height_scale
        right = (data["left"][index] + data["width"][index]) * width_scale
        bottom = (data["top"][index] + data["height"][index]) * height_scale

        boxes.append(
            {
                "text": raw_text,
                "norm": norm_text,
                "rect": (left, top, right, bottom),
                "line_key": (data.get("block_num", [0])[index], data.get("par_num", [0])[index], data.get("line_num", [0])[index]),
            }
        )

    return boxes


def _rect_from_boxes(boxes):
    """Create a fitz.Rect that encloses all provided OCR boxes."""
    left = min(box["rect"][0] for box in boxes)
    top = min(box["rect"][1] for box in boxes)
    right = max(box["rect"][2] for box in boxes)
    bottom = max(box["rect"][3] for box in boxes)

    import fitz

    return fitz.Rect(left, top, right, bottom)


def _ocr_redaction_rects(page, value: str):
    """Find OCR-derived rectangles on a page that match a value."""
    target = _normalize_match_text(value)
    if not target:
        return []

    matches = []
    try:
        boxes = _ocr_word_boxes(page)
    except Exception:
        return matches
    if not boxes:
        return matches

    by_line = {}
    for box in boxes:
        by_line.setdefault(box["line_key"], []).append(box)

    for line_boxes in by_line.values():
        norms = [box["norm"] for box in line_boxes]
        for start_index in range(len(line_boxes)):
            combined = ""
            for end_index in range(start_index, len(line_boxes)):
                combined += norms[end_index]
                if combined == target:
                    matches.append(_rect_from_boxes(line_boxes[start_index : end_index + 1]))
                    break
                if not target.startswith(combined):
                    break

    return matches


def _detect_faces_and_qr(np_img):
    """Return list of rectangles (x1,y1,x2,y2) for faces and QR codes in the image."""
    rects = []
    try:
        import cv2
        import numpy as np

        # Faces - Haar cascade
        try:
            cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
            face_cascade = cv2.CascadeClassifier(cascade_path)
            gray = cv2.cvtColor(np_img, cv2.COLOR_BGR2GRAY)
            faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(30, 30))
            for (x, y, w, h) in faces:
                rects.append((int(x), int(y), int(x + w), int(y + h)))
        except Exception:
            pass

        # QR codes - use OpenCV QRCodeDetector (supports multiple)
        try:
            detector = cv2.QRCodeDetector()
            ok, points = detector.detect(np_img)
            if ok and points is not None:
                # points is Nx4x2 or shape (4,N,2) depending on version
                # Normalize to list of quad points
                if isinstance(points, (list, tuple)) or points.ndim == 3:
                    pts = points
                    # if shape (N,4,2)
                    if pts.ndim == 3 and pts.shape[0] >= 1:
                        for quad in pts:
                            xs = quad[:, 0]
                            ys = quad[:, 1]
                            rects.append((int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())))
                else:
                    # fallback single QR
                    xs = points[:, 0]
                    ys = points[:, 1]
                    rects.append((int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())))
        except Exception:
            # try detectAndDecodeMulti as fallback
            try:
                retval, decoded_info, points, _ = detector.detectAndDecodeMulti(np_img)
                if retval and points is not None:
                    for quad in points:
                        xs = quad[:, 0]
                        ys = quad[:, 1]
                        rects.append((int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())))
            except Exception:
                pass

    except Exception:
        # OpenCV not available or error
        rects = []

    return rects

def extract_text_from_pdf(pdf_file) -> str:
    """Extract all text from a PDF file object or path."""
    try:
        import fitz  # PyMuPDF
        if isinstance(pdf_file, (str, bytes)):
            doc = fitz.open(stream=pdf_file, filetype="pdf") if isinstance(pdf_file, bytes) else fitz.open(pdf_file)
        else:
            data = pdf_file.read()
            doc = fitz.open(stream=data, filetype="pdf")
        text = ""
        for page in doc:
            text += page.get_text()

        # If no text extracted (likely scanned PDF), fall back to OCR using pytesseract
        if not text.strip():
            try:
                from PIL import Image
                import pytesseract

                tesseract_cmd = _resolve_tesseract_cmd()
                if tesseract_cmd:
                    pytesseract.pytesseract.tesseract_cmd = tesseract_cmd

                ocr_text = []
                for page in doc:
                    # render page to a PNG image in memory
                    pix = page.get_pixmap(dpi=300)
                    img_bytes = pix.tobytes("png")
                    img = Image.open(io.BytesIO(img_bytes))
                    ocr_text.append(pytesseract.image_to_string(img))

                doc.close()
                return "\n".join(ocr_text)
            except Exception:
                # If pytesseract / PIL not available or OCR fails, return whatever we have
                doc.close()
                return text

        doc.close()
        return text
    except ImportError:
        # Fallback to PyPDF2
        import PyPDF2
        reader = PyPDF2.PdfReader(pdf_file)
        return "".join(page.extract_text() or "" for page in reader.pages)


def redact_pdf(
    pdf_bytes: bytes,
    detections: List[Dict],
    redact_types: Optional[Iterable[str]] = None,
    blur_visual_elements: bool = False,
) -> bytes:
    """
    Redact all detected PII from the PDF.
    Returns the redacted PDF as bytes.
    """
    try:
        import fitz

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        redactions = filter_detections_by_types(detections, redact_types)

        unique_values = list(dict.fromkeys(item.get("value", "") for item in redactions if item.get("value")))

        for page in doc:
            page_has_annotations = False

            for value in unique_values:
                # Search for the text on this page
                areas = page.search_for(value)
                if not areas:
                    areas = _ocr_redaction_rects(page, value)
                for rect in areas:
                    # Draw a black redaction box
                    page.add_redact_annot(rect, text="[REDACTED]", fontsize=8, fill=(0, 0, 0), text_color=(1, 1, 1))
                    page_has_annotations = True

            # Apply redactions
            if page_has_annotations:
                page.apply_redactions()

            if blur_visual_elements:
                # Optional heavy step: face/QR detection + blur.
                try:
                    import cv2
                    import numpy as np

                    pix = page.get_pixmap(dpi=200)
                    img_arr = np.frombuffer(pix.tobytes("png"), np.uint8)
                    img = cv2.imdecode(img_arr, cv2.IMREAD_COLOR)

                    rects = _detect_faces_and_qr(img)
                    for (x1, y1, x2, y2) in rects:
                        h, w = img.shape[:2]
                        ex = int(max(10, 0.05 * (x2 - x1)))
                        ey = int(max(10, 0.05 * (y2 - y1)))
                        sx = max(0, x1 - ex)
                        sy = max(0, y1 - ey)
                        ex2 = min(w, x2 + ex)
                        ey2 = min(h, y2 + ey)
                        roi = img[sy:ey2, sx:ex2]
                        if roi.size == 0:
                            continue
                        k = max(15, int(min(roi.shape[0], roi.shape[1]) / 3) | 1)
                        blurred = cv2.GaussianBlur(roi, (k, k), 0)
                        img[sy:ey2, sx:ex2] = blurred

                    ok, png = cv2.imencode('.png', img)
                    if ok:
                        page.insert_image(page.rect, stream=png.tobytes())
                except Exception:
                    pass

        out = io.BytesIO()
        doc.save(out)
        doc.close()
        return out.getvalue()

    except ImportError:
        # If PyMuPDF not available, return original with a note
        return pdf_bytes
