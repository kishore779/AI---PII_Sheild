<<<<<<< HEAD
# 🛡️ PII Shield — AI-Powered PII Detection & Encryption

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-%23FF4B4B.svg?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![AES Encryption](https://img.shields.io/badge/Security-AES%20256-green?style=for-the-badge)](#)

## 🔍 Overview

PII Shield is a Streamlit web app that:
1. Accepts a PDF upload
2. Extracts all text using PyMuPDF
3. Detects PII using **regex + NER** (address detection via spaCy)
4. **Encrypts** each value using **AES-128 (Fernet)**
5. Generates a **redacted PDF** with `[REDACTED]` boxes
6. Provides a **decrypt tool** for authorized users with the key file

## 🚀 Features

| Feature | Detail |
|---|---|
| PII Detection | Regex-based IDs + contact fields, plus NER-based Address detection |
| Encryption | AES-128 via `cryptography.Fernet` — secure, industry-standard |
| Redacted PDF | Black-box redaction using PyMuPDF with `[REDACTED]` label |
| Severity Levels | HIGH / MEDIUM / LOW per PII type |
| Audit Log | Session-level log of all actions |
| Decrypt Tool | Paste token + upload `.key` file to decrypt |
| Report Export | Download a `.txt` summary of all detected + encrypted values |

## 🔧 Installation

```bash
git clone https://github.com/kishore779/pii-detection-encryption
cd pii-detection-encryption
pip install -r requirements.txt
python -m spacy download en_core_web_sm
streamlit run app.py
```

If the spaCy model is not installed, the app still runs; only NER-based Address detection will be skipped.

## 📂 Project Structure

```
pii-detection-encryption/
├── app.py              # Main Streamlit UI
├── pii_detector.py     # Regex + optional NER-based address detection
├── encryption.py       # AES-128 Fernet encrypt/decrypt
├── pdf_processor.py    # PDF text extraction + redaction
├── requirements.txt
└── README.md
```

## 🔐 PII Types Detected

- **HIGH**: Aadhaar, PAN Card, Passport, Driving License, Phone Number, Voter ID, Credit/Debit Card, Bank Account
- **MEDIUM**: Email Address, Date of Birth, IFSC Code, UPI ID
- **LOW**: IP Address, PIN Code
- **NER (HIGH)**: Address (when spaCy model is available)

## 🔑 Encryption Details

- **Algorithm**: AES-128-CBC via `cryptography.fernet.Fernet`
- **Key**: Generated fresh per session, downloadable as `.key` file
- **Token**: Base64-encoded, includes timestamp and HMAC signature

## 📌 Future Enhancements

- [ ] Support DOCX and TXT files
- [ ] NER-based name/organization detection using spaCy
- [ ] Multi-factor authentication for decryption
- [ ] Cloud storage integration (S3 / GCS)
- [ ] Real-time PII detection in text input

---
🔒 Built by Kishore P S · [GitHub](https://github.com/kishore779)

## 🏁 Hackathon Demo

Quick checklist and demo flow you can present in a 5–7 minute slot:

- **One-liner:** Upload a PDF → auto-detect PII → encrypt values → download redacted PDF.
- **Demo steps:**
	1. Start the app: `streamlit run app.py`.
	2. Upload a sample PDF containing emails/IDs/phone numbers.
	3. Show the PII summary, download the redacted PDF, and download the `.key` file.
	4. Demonstrate the decrypt tool by pasting an encrypted token and uploading the key.
- **Why it's cool:** Local-first processing (no cloud), deterministic redaction, downloadable encrypted tokens for secure audits.

### Presentation notes (30–60s each)

- Problem: Sensitive PII in documents spreads easily and is hard to audit.
- Solution: `PII Shield` automates detection, redaction, and per-value encryption with an audit trail.
- Technical highlights: PyMuPDF for extraction/redaction, regex-based high-recall detection, `cryptography.Fernet` for per-session tokens.
- Next steps (what to mention if asked): OCR for scanned PDFs, NER for names, CI/tests, Docker for deployment.

=======
# AI---PII_Sheild
>>>>>>> 95b341fee90058fdf20746c6795916c80b1e0004
