import os
import shutil
import re
import io
import streamlit as st
from datetime import datetime
from encryption import encrypt_text, decrypt_text, generate_key, load_key
from pii_detector import detect_pii, REDACT_LABEL, get_ner_runtime_status
from pdf_processor import extract_text_from_pdf, redact_pdf, _resolve_tesseract_cmd
from privacy_ai import compute_privacy_risk_score, build_privacy_advice
from llm_privacy import assess_privacy_with_local_llm

# ── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PII Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Sora:wght@300;400;600;700&display=swap');

:root {
    --bg: #0a0a0f;
    --surface: #13131a;
    --card: #1a1a24;
    --border: #2a2a3a;
    --accent: #7c3aed;
    --accent2: #06b6d4;
    --danger: #ef4444;
    --success: #10b981;
    --warning: #f59e0b;
    --text: #e2e8f0;
    --muted: #64748b;
}

html, body, [class*="css"] {
    font-family: 'Sora', sans-serif;
    background-color: var(--bg);
    color: var(--text);
}

.stApp { background: var(--bg); }

/* Header */
.hero {
    text-align: center;
    padding: 3rem 0 2rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 2rem;
}
.hero h1 {
    font-family: 'Space Mono', monospace;
    font-size: 3rem;
    font-weight: 700;
    background: linear-gradient(135deg, #7c3aed, #06b6d4);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin-bottom: 0.5rem;
    letter-spacing: -1px;
}
.hero p { color: var(--muted); font-size: 1.1rem; font-weight: 300; }

/* Cards */
.pii-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.2rem 1.5rem;
    margin: 0.5rem 0;
    display: flex;
    align-items: center;
    gap: 1rem;
    transition: border-color 0.2s;
}
.pii-card:hover { border-color: var(--accent); }
.pii-label {
    font-family: 'Space Mono', monospace;
    font-size: 0.7rem;
    color: var(--accent2);
    text-transform: uppercase;
    letter-spacing: 1px;
    min-width: 130px;
}
.pii-value {
    font-family: 'Space Mono', monospace;
    font-size: 0.9rem;
    color: var(--text);
    background: rgba(124,58,237,0.1);
    padding: 4px 10px;
    border-radius: 6px;
    border: 1px solid rgba(124,58,237,0.3);
    flex: 1;
    word-break: break-all;
}
.pii-encrypted {
    font-family: 'Space Mono', monospace;
    font-size: 0.75rem;
    color: var(--success);
    background: rgba(16,185,129,0.08);
    padding: 4px 10px;
    border-radius: 6px;
    border: 1px solid rgba(16,185,129,0.2);
    flex: 1;
    word-break: break-all;
    max-width: 300px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

/* Stats row */
.stat-box {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem;
    text-align: center;
}
.stat-num {
    font-family: 'Space Mono', monospace;
    font-size: 2rem;
    font-weight: 700;
    color: var(--accent2);
}
.stat-label { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }

/* Badge */
.badge {
    display: inline-block;
    font-family: 'Space Mono', monospace;
    font-size: 0.65rem;
    padding: 3px 8px;
    border-radius: 20px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    font-weight: 700;
}
.badge-high { background: rgba(239,68,68,0.15); color: var(--danger); border: 1px solid rgba(239,68,68,0.3); }
.badge-medium { background: rgba(245,158,11,0.15); color: var(--warning); border: 1px solid rgba(245,158,11,0.3); }
.badge-low { background: rgba(16,185,129,0.15); color: var(--success); border: 1px solid rgba(16,185,129,0.3); }

/* Audit log */
.log-entry {
    font-family: 'Space Mono', monospace;
    font-size: 0.78rem;
    color: var(--muted);
    border-left: 2px solid var(--border);
    padding: 4px 12px;
    margin: 4px 0;
}
.log-time { color: var(--accent); margin-right: 8px; }

/* Streamlit overrides */
.stFileUploader > div { border: 2px dashed var(--border) !important; background: var(--card) !important; border-radius: 12px !important; }
.stFileUploader > div:hover { border-color: var(--accent) !important; }
div[data-testid="stDownloadButton"] button {
    background: linear-gradient(135deg, var(--accent), var(--accent2)) !important;
    color: white !important;
    border: none !important;
    border-radius: 8px !important;
    font-family: 'Space Mono', monospace !important;
    font-size: 0.85rem !important;
    padding: 0.6rem 1.5rem !important;
    width: 100%;
}
div[data-testid="stButton"] button {
    background: var(--card) !important;
    color: var(--text) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
    font-family: 'Space Mono', monospace !important;
    font-size: 0.8rem !important;
}
div[data-testid="stButton"] button:hover { border-color: var(--accent) !important; }

.section-title {
    font-family: 'Space Mono', monospace;
    font-size: 0.75rem;
    color: var(--accent2);
    text-transform: uppercase;
    letter-spacing: 2px;
    margin: 1.5rem 0 0.75rem;
    padding-bottom: 0.5rem;
    border-bottom: 1px solid var(--border);
}

hr { border-color: var(--border) !important; }
</style>
""", unsafe_allow_html=True)

# ── Session state ─────────────────────────────────────────────────────────────
if "audit_log" not in st.session_state:
    st.session_state.audit_log = []
if "fernet_key" not in st.session_state:
    st.session_state.fernet_key = generate_key()

def log(msg):
    ts = datetime.now().strftime("%H:%M:%S")
    st.session_state.audit_log.append((ts, msg))


# ── OCR Diagnostics (sidebar) ───────────────────────────────────────────────
with st.sidebar.expander("OCR Diagnostics", expanded=False):
    try:
        import pytesseract

        # Resolve the real executable first so diagnostics are not misleading.
        tesseract_cmd = _resolve_tesseract_cmd()
        if tesseract_cmd:
            pytesseract.pytesseract.tesseract_cmd = tesseract_cmd

        # Tesseract version (if callable)
        try:
            t_version = pytesseract.get_tesseract_version()
        except Exception:
            t_version = None

        # Known binary locations
        detected_paths = []

        # Value set by pytesseract when user configured it in code or resolved above.
        t_cmd = getattr(pytesseract.pytesseract, 'tesseract_cmd', None)
        if t_cmd and os.path.exists(t_cmd):
            detected_paths.append(t_cmd)

        # check PATH
        which_path = shutil.which('tesseract')
        if which_path and os.path.exists(which_path) and which_path not in detected_paths:
            detected_paths.append(which_path)

        # common Windows defaults
        common = [r"C:\Program Files\Tesseract-OCR\tesseract.exe", r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"]
        for p in common:
            if os.path.exists(p) and p not in detected_paths:
                detected_paths.append(p)

        if t_version:
            st.success(f"Tesseract: {t_version}")
        else:
            st.warning("Tesseract not detected or version unknown in Python environment.")

        if detected_paths:
            st.write("Detected Tesseract binary paths:")
            for p in detected_paths:
                st.code(p, language="text")
        else:
            st.info("No Tesseract binary found on PATH or common install locations.")
            st.write("If you expect OCR to work, install Tesseract and restart the app. See README.")
    except Exception:
        st.info("`pytesseract` not installed in the Python environment. Install via `pip install pytesseract` to enable OCR diagnostics.")

with st.sidebar.expander("AI Options", expanded=True):
    enable_spacy_ner = st.checkbox(
        "Enable spaCy NER (Person/Org/Location/Address)",
        value=True,
        help="Turn off to use regex-only detection.",
    )
    use_local_llm = st.checkbox(
        "Use local LLM for risk/advice (Ollama)",
        value=False,
        help="Requires Ollama running locally. Falls back to heuristic if unavailable.",
    )
    local_llm_model = st.text_input("Local LLM model", value="phi3:mini", disabled=not use_local_llm)
    local_llm_host = st.text_input("Ollama host", value="http://localhost:11434", disabled=not use_local_llm)
    use_cloud_llm = st.checkbox(
        "Use cloud LLM for risk/advice (OpenAI)",
        value=False,
        help="Provide an API key to enable cloud LLM-based advisor. Falls back to heuristic on error.",
    )
    openai_api_key = st.text_input("OpenAI API Key", value=os.environ.get("OPENAI_API_KEY", ""), type="password", disabled=not use_cloud_llm)
    openai_model = st.text_input("OpenAI model", value="gpt-3.5-turbo", disabled=not use_cloud_llm)

# ── Hero ──────────────────────────────────────────────────────────────────────
st.markdown("""
<div class="hero">
    <h1>🛡️ PII SHIELD</h1>
    <p>AI-powered PII detection · AES encryption · Redacted PDF export</p>
</div>
""", unsafe_allow_html=True)

# ── Upload ────────────────────────────────────────────────────────────────────
uploaded_file = st.file_uploader(
    "Drop your PDF here",
    type=["pdf"],
    help="Supports PDF files. Your file is processed locally and never stored."
)

if uploaded_file:
    log(f"File uploaded: {uploaded_file.name}")
    pdf_bytes = uploaded_file.read()

    with st.spinner("Extracting text from PDF..."):
        text = extract_text_from_pdf(io.BytesIO(pdf_bytes))

    if not text.strip():
        # Provide a helpful message about OCR availability (Tesseract engine)
        ocr_available = False
        try:
            import pytesseract
            try:
                # Try using the PATH-installed tesseract first
                _ = pytesseract.get_tesseract_version()
                ocr_available = True
            except Exception:
                # Try common Windows install locations before giving up
                tried = []
                common_paths = [
                    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
                    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
                ]
                for p in common_paths:
                    tried.append(p)
                    try:
                        pytesseract.pytesseract.tesseract_cmd = p
                        _ = pytesseract.get_tesseract_version()
                        ocr_available = True
                        break
                    except Exception:
                        continue
        except Exception:
            ocr_available = False

        if not ocr_available:
            st.error("No selectable text found. This PDF looks scanned.\n\nInstall the Tesseract OCR engine (see README) and ensure it's on your PATH to enable OCR fallback.")
        else:
            st.error("No selectable text found. OCR will be attempted, but extraction still failed — try a different file or verify Tesseract is functioning.")

        st.stop()

    with st.spinner("Detecting PII..."):
        detections = detect_pii(text, use_ner=enable_spacy_ner)

    ner_status = get_ner_runtime_status() if enable_spacy_ner else "disabled"

    heuristic_score = compute_privacy_risk_score(detections)
    heuristic_advice = build_privacy_advice(detections, heuristic_score)
    llm_source = "heuristic"
    if use_local_llm:
        exposure_score, privacy_advice, llm_source = assess_privacy_with_local_llm(
            detections,
            heuristic_score,
            heuristic_advice,
            model=local_llm_model.strip() or "phi3:mini",
            host=local_llm_host.strip() or "http://localhost:11434",
        )
    elif use_cloud_llm:
        from llm_privacy import assess_privacy_with_openai

        exposure_score, privacy_advice, llm_source = assess_privacy_with_openai(
            detections,
            api_key=openai_api_key.strip(),
            fallback_score=heuristic_score,
            fallback_advice=heuristic_advice,
            model=openai_model.strip() or "gpt-3.5-turbo",
        )
    else:
        exposure_score, privacy_advice = heuristic_score, heuristic_advice

    log(f"Detection complete — {len(detections)} PII items found")

    # ── Stats row ──────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">Scan Summary</div>', unsafe_allow_html=True)
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for d in detections:
        severity_counts[d["severity"]] = severity_counts.get(d["severity"], 0) + 1

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(f'<div class="stat-box"><div class="stat-num">{len(detections)}</div><div class="stat-label">Total PII Found</div></div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div class="stat-box"><div class="stat-num" style="color:#ef4444">{severity_counts["HIGH"]}</div><div class="stat-label">High Severity</div></div>', unsafe_allow_html=True)
    with c3:
        st.markdown(f'<div class="stat-box"><div class="stat-num" style="color:#f59e0b">{severity_counts["MEDIUM"]}</div><div class="stat-label">Medium Severity</div></div>', unsafe_allow_html=True)
    with c4:
        st.markdown(f'<div class="stat-box"><div class="stat-num" style="color:#10b981">{severity_counts["LOW"]}</div><div class="stat-label">Low Severity</div></div>', unsafe_allow_html=True)

    # ── AI Insights ───────────────────────────────────────────────────────
    st.markdown('<div class="section-title">AI Privacy Insights</div>', unsafe_allow_html=True)
    risk_color = "#ef4444" if exposure_score >= 85 else ("#f59e0b" if exposure_score >= 60 else "#10b981")
    st.markdown(
        f'<div class="stat-box"><div class="stat-num" style="color:{risk_color}">{exposure_score}/100</div><div class="stat-label">Exposure Score</div></div>',
        unsafe_allow_html=True,
    )
    st.info(f"Recommendation: {privacy_advice}")
    if ner_status == "disabled":
        st.info("NER backend: disabled by user (regex-only mode)")
    elif ner_status == "en_core_web_sm":
        st.success("NER backend: spaCy `en_core_web_sm` loaded")
    elif ner_status == "rule-fallback":
        st.warning("NER backend: spaCy model missing, using fast rule fallback. Install `en_core_web_sm` for better accuracy.")
    else:
        st.warning("NER backend unavailable. Install spaCy and `en_core_web_sm` to improve Person/Org/Location detection.")

    if use_local_llm and llm_source == "local-llm":
        st.success(f"Risk advisor source: local LLM (`{local_llm_model}` via Ollama)")
    elif use_local_llm:
        st.warning("Risk advisor source: heuristic fallback (local LLM unavailable)")
    else:
        st.info("Risk advisor source: heuristic (local, no API key)")

    # Option 3: AI Privacy Advisor summary (small LLM)
    from llm_privacy import generate_summary_with_local_llm

    heuristic_summary_lines = []
    if detections:
        # build simple heuristic summary
        counts = {}
        for d in detections:
            counts[d.get("type")] = counts.get(d.get("type"), 0) + 1
        heuristic_summary_lines.append("This document contains:")
        for k, v in counts.items():
            heuristic_summary_lines.append(f"• {v} {k}{'s' if v>1 else ''}")

        heuristic_summary_lines.append("")
        heuristic_summary_lines.append("Recommendation:")
        if any(t in counts for t in ["Aadhaar Number", "PAN Card"]):
            heuristic_summary_lines.append("Hide Aadhaar and PAN before sharing externally.")
        else:
            heuristic_summary_lines.append("Apply selective redaction for high-severity items before sharing.")

    heuristic_summary = "\n".join(heuristic_summary_lines) or "No PII detected."
    summary_text, summary_source = generate_summary_with_local_llm(detections, heuristic_summary, model=local_llm_model, host=local_llm_host) if use_local_llm else (heuristic_summary, "heuristic")

    st.markdown('<div class="section-title">AI Privacy Advisor (Summary)</div>', unsafe_allow_html=True)
    st.code(summary_text)

    if not detections:
        st.success("✅ No PII detected in this document.")
    else:
        # ── PII Table ──────────────────────────────────────────────────────
        st.markdown('<div class="section-title">Detected PII & Encrypted Values</div>', unsafe_allow_html=True)

        severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        detections_sorted = sorted(detections, key=lambda x: severity_order.get(x["severity"], 3))
        detected_types = sorted({item["type"] for item in detections_sorted})

        st.markdown('<div class="section-title">Selective Redaction</div>', unsafe_allow_html=True)
        st.caption("Choose which detected PII types should be redacted in the exported PDF. Unselected types stay visible.")
        st.info("Text PDFs use direct redaction. Scanned PDFs use OCR-based redaction.")
        blur_visual_elements = st.checkbox(
            "Enable face/QR blur (slower)",
            value=False,
            help="Turn on only when you need image-level anonymization. Keeping it off is much faster.",
        )
        redact_types = st.multiselect(
            "Redact these PII types",
            options=detected_types,
            default=detected_types,
            help="Example: select Aadhaar but keep Email visible.",
        )

        selected_count = len(redact_types)
        st.info(
            f"{selected_count} of {len(detected_types)} detected PII types selected for redaction. "
            + ("All detected types will be redacted." if selected_count == len(detected_types) else "Only selected types will be removed from the exported PDF.")
        )

        for item in detections_sorted:
            badge_class = f"badge-{item['severity'].lower()}"
            encrypted_val = encrypt_text(item["value"], st.session_state.fernet_key)
            short_enc = encrypted_val[:40] + "..."

            st.markdown(f"""
            <div class="pii-card">
                <span class="pii-label">{item['type']}</span>
                <span class="badge {badge_class}">{item['severity']}</span>
                <span class="pii-value">{item['value']}</span>
                <span style="color:#64748b;font-size:0.8rem">→</span>
                <span class="pii-encrypted" title="{encrypted_val}">{short_enc}</span>
            </div>
            """, unsafe_allow_html=True)

        # ── Downloads ──────────────────────────────────────────────────────
        st.markdown('<div class="section-title">Export</div>', unsafe_allow_html=True)
        col1, col2, col3 = st.columns(3)

        with col1:
            with st.spinner("Generating redacted PDF..."):
                redacted_bytes = redact_pdf(
                    pdf_bytes,
                    detections,
                    redact_types,
                    blur_visual_elements=blur_visual_elements,
                )
            st.download_button(
                "⬇ Download Redacted PDF",
                data=redacted_bytes,
                file_name=f"REDACTED_{uploaded_file.name}",
                mime="application/pdf"
            )
            log(f"Redacted PDF generated for types: {', '.join(redact_types) if redact_types else 'none'}")

        with col2:
            # Encryption key download
            st.download_button(
                "🔑 Download Encryption Key",
                data=st.session_state.fernet_key,
                file_name="pii_shield.key",
                mime="application/octet-stream"
            )
            log("Encryption key downloaded")

        with col3:
            # Report
            report_lines = [f"PII Shield Report — {datetime.now().strftime('%Y-%m-%d %H:%M')}", "="*50, ""]
            report_lines.append("AI Privacy Risk Score")
            report_lines.append(f"Exposure Score: {exposure_score}/100")
            report_lines.append("AI Privacy Advisor")
            report_lines.append(f"Advisor Source: {llm_source}")
            report_lines.append(f"Recommendation: {privacy_advice}")
            report_lines.append("")
            for item in detections_sorted:
                enc = encrypt_text(item["value"], st.session_state.fernet_key)
                report_lines.append(f"Type:      {item['type']}")
                report_lines.append(f"Severity:  {item['severity']}")
                report_lines.append(f"Value:     {item['value']}")
                report_lines.append(f"Encrypted: {enc}")
                report_lines.append("")
            report_txt = "\n".join(report_lines)
            st.download_button(
                "📄 Download Report",
                data=report_txt,
                file_name="pii_report.txt",
                mime="text/plain"
            )
            log("Report downloaded")

    # ── Decrypt tool ───────────────────────────────────────────────────────
    st.markdown('<div class="section-title">Decrypt a Value</div>', unsafe_allow_html=True)
    col_a, col_b = st.columns([3, 1])
    with col_a:
        cipher_input = st.text_input("Paste encrypted token here", placeholder="gAAAAA...")
    with col_b:
        key_file = st.file_uploader("Upload .key file", type=["key"], label_visibility="visible")

    if cipher_input and key_file:
        try:
            key_bytes = key_file.read()
            decrypted = decrypt_text(cipher_input, key_bytes)
            st.success(f"🔓 Decrypted: **{decrypted}**")
            log("Token decrypted successfully")
        except Exception:
            st.error("Decryption failed — wrong key or corrupted token.")

    # ── Audit Log ──────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">Audit Log</div>', unsafe_allow_html=True)
    for ts, msg in reversed(st.session_state.audit_log[-10:]):
        st.markdown(f'<div class="log-entry"><span class="log-time">[{ts}]</span>{msg}</div>', unsafe_allow_html=True)

else:
    st.markdown("""
    <div style="text-align:center; padding:3rem; color:#475569;">
        <div style="font-size:3rem; margin-bottom:1rem;">📂</div>
        <div style="font-family:'Space Mono',monospace; font-size:0.9rem;">Upload a PDF to begin scanning</div>
        <div style="font-size:0.8rem; margin-top:0.5rem;">Supports: Aadhaar · PAN · Passport · Phone · Email · DOB · IP · and more</div>
    </div>
    """, unsafe_allow_html=True)
