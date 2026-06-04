import json
import re
from typing import Dict, List, Tuple
from urllib import request, error
import os
from typing import Optional

try:
    import openai
except Exception:
    openai = None


def _extract_json_block(text: str) -> Dict:
    match = re.search(r"\{[\s\S]*\}", text)
    if not match:
        raise ValueError("No JSON block found in LLM response")
    return json.loads(match.group(0))


def assess_privacy_with_local_llm(
    detections: List[Dict],
    fallback_score: int,
    fallback_advice: str,
    model: str = "phi3:mini",
    host: str = "http://localhost:11434",
    timeout_seconds: int = 12,
) -> Tuple[int, str, str]:
    """Use local Ollama model for score/advice; fallback safely on any error.

    Returns: (score, advice, source)
    """
    if not detections:
        return fallback_score, fallback_advice, "heuristic"

    prompt = {
        "task": "privacy_risk_assessment",
        "instructions": [
            "You are a privacy risk assessor.",
            "Return strictly JSON only.",
            "Schema: {\"score\": <0-100 int>, \"advice\": <short string>}.",
            "Keep advice under 35 words.",
        ],
        "detections": [
            {
                "type": item.get("type", ""),
                "severity": item.get("severity", "LOW"),
                "value_preview": str(item.get("value", ""))[:60],
            }
            for item in detections
        ],
    }

    body = json.dumps(
        {
            "model": model,
            "prompt": json.dumps(prompt),
            "stream": False,
            "options": {"temperature": 0.1},
        }
    ).encode("utf-8")

    req = request.Request(
        url=f"{host.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with request.urlopen(req, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
            raw_text = payload.get("response", "")
            parsed = _extract_json_block(raw_text)

            score = int(parsed.get("score", fallback_score))
            score = max(0, min(100, score))

            advice = str(parsed.get("advice", "")).strip() or fallback_advice
            return score, advice, "local-llm"
    except (error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError):
        return fallback_score, fallback_advice, "heuristic"


def generate_summary_with_local_llm(
    detections: List[Dict],
    fallback_text: str,
    model: str = "phi3:mini",
    host: str = "http://localhost:11434",
    timeout_seconds: int = 8,
) -> Tuple[str, str]:
    """Return (summary_text, source) using local Ollama; fallback to heuristic_text on error."""
    if not detections:
        return fallback_text, "heuristic"

    prompt = {
        "task": "summary",
        "instructions": [
            "You are a concise assistant.",
            "Return a human-readable summary that lists counts per PII type and a short recommendation.",
        ],
        "detections": [
            {"type": d.get("type"), "value": d.get("value")[:60]} for d in detections
        ],
    }

    body = json.dumps({"model": model, "prompt": json.dumps(prompt), "stream": False}).encode("utf-8")
    req = request.Request(url=f"{host.rstrip('/')}/api/generate", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with request.urlopen(req, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
            raw_text = payload.get("response", "")
            return raw_text, "local-llm"
    except Exception:
        return fallback_text, "heuristic"


def assess_privacy_with_openai(
    detections: List[Dict],
    api_key: str,
    fallback_score: int,
    fallback_advice: str,
    model: str = "gpt-3.5-turbo",
    timeout_seconds: int = 12,
) -> Tuple[int, str, str]:
    """Call OpenAI chat completion to get score and advice. Safe fallback on errors."""
    if not detections:
        return fallback_score, fallback_advice, "heuristic"

    if not api_key:
        return fallback_score, fallback_advice, "heuristic"

    # prefer openai package if available
    try:
        if openai is None:
            raise RuntimeError("openai package not installed")

        openai.api_key = api_key
        messages = [
            {"role": "system", "content": "You are a concise privacy risk assessor."},
            {
                "role": "user",
                "content": (
                    "Given the following detections as JSON, return ONLY a JSON object with keys 'score' (0-100) and 'advice' (short string)."
                ),
            },
            {"role": "user", "content": json.dumps(detections[:20])},
        ]

        resp = openai.ChatCompletion.create(model=model, messages=messages, temperature=0.1, request_timeout=timeout_seconds)
        text = resp.choices[0].message.content
        parsed = _extract_json_block(text)
        score = int(parsed.get("score", fallback_score))
        score = max(0, min(100, score))
        advice = str(parsed.get("advice", "")).strip() or fallback_advice
        return score, advice, "openai"
    except Exception:
        return fallback_score, fallback_advice, "heuristic"
