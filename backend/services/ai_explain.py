"""Optional Gemini explanation helper for flagged code snippets (off by default)."""

import json
import os
import urllib.request
from typing import Optional

GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "gemini-2.5-flash:generateContent"
)


def explain_finding(snippet: str) -> Optional[str]:
    """Return a 2-sentence plain-English explanation via Gemini, or None."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key or not snippet or not str(snippet).strip():
        return None

    short_snippet = str(snippet).strip()[:500]
    prompt = (
        "In 2 plain-English sentences, explain why this Python snippet "
        "looks suspicious in a third-party package:\n\n" + short_snippet
    )
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        GEMINI_URL,
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        return text or None
    except Exception:
        return None
