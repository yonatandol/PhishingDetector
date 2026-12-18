"""Optional Gemini AI contextual phishing analyzer (Hybrid Layer 2).

Uses Python's standard library (urllib) to call the Gemini REST API with
structured JSON output, a short timeout, and automatic graceful fallback so
scanning never breaks if GEMINI_API_KEY is unset or the API is unreachable.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any

from .models import Indicator, ParsedEmail

logger = logging.getLogger("phishing_detector.ai")

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)


@dataclass
class AIAnalysis:
    """Structured contextual assessment returned by Gemini AI."""

    enabled: bool = False
    used: bool = False
    model: str = ""
    verdict: str = ""  # SAFE | SUSPICIOUS | PHISHING
    risk_score: int | None = None  # 0-100
    summary: str = ""
    reasons: list[str] | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "used": self.used,
            "model": self.model,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "reasons": self.reasons or [],
            "error": self.error,
        }


def analyze_with_gemini(
    parsed: ParsedEmail,
    rule_indicators: list[Indicator],
    rule_score: int,
    *,
    api_key: str | None = None,
    model: str | None = None,
    timeout_seconds: float = 8.0,
) -> AIAnalysis:
    """Ask Gemini for a contextual phishing verdict and plain-English explanation."""
    key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
    chosen_model = (model or os.getenv("GEMINI_MODEL", "") or DEFAULT_GEMINI_MODEL).strip()

    if not key:
        return AIAnalysis(enabled=False, used=False, model=chosen_model)

    body_snippet = (parsed.body or parsed.raw_text or "")[:3000]
    attachment_names = [a.filename for a in parsed.attachments]
    rule_summary = [f"{ind.title} (+{ind.weight})" for ind in rule_indicators[:6]]

    prompt = (
        "You are a senior email security analyst. Analyze the following email for phishing, "
        "social engineering, Business Email Compromise (BEC), credential harvesting, or malware delivery.\n"
        "Consider BOTH subtle polite manipulation (even with no links) AND legitimate automated security alerts "
        "(avoid false positives on real Google/Microsoft/bank notifications from official domains).\n\n"
        f"Sender Display Name: {parsed.sender_display_name}\n"
        f"Sender Email: {parsed.sender}\n"
        f"Reply-To: {parsed.reply_to}\n"
        f"Subject: {parsed.subject}\n"
        f"Attachments: {attachment_names}\n"
        f"Technical Rule Findings (score {rule_score}/100): {rule_summary}\n"
        f"Email Body:\n{body_snippet}\n\n"
        "Return ONLY valid JSON with these exact keys:\n"
        '{"verdict": "SAFE" | "SUSPICIOUS" | "PHISHING", '
        '"risk_score": <integer 0-100>, '
        '"summary": "<1-2 concise plain-English sentences for a non-technical user>", '
        '"reasons": ["<short plain-English bullet>", ...]}'
    )

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }

    url = f"{GEMINI_ENDPOINT_TEMPLATE.format(model=chosen_model)}?key={key}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw = json.loads(resp.read().decode("utf-8"))

        text_out = (
            raw.get("candidates", [{}])[0]
            .get("content", {})
            .get("parts", [{}])[0]
            .get("text", "")
            .strip()
        )
        parsed_json = json.loads(text_out)

        verdict = str(parsed_json.get("verdict", "SUSPICIOUS")).upper().strip()
        if verdict not in {"SAFE", "SUSPICIOUS", "PHISHING"}:
            verdict = "SUSPICIOUS"

        ai_score_raw = parsed_json.get("risk_score")
        ai_score = max(0, min(100, int(ai_score_raw))) if ai_score_raw is not None else None
        summary = str(parsed_json.get("summary", "")).strip()
        reasons = [str(r).strip() for r in (parsed_json.get("reasons") or []) if str(r).strip()][:5]

        return AIAnalysis(
            enabled=True,
            used=True,
            model=chosen_model,
            verdict=verdict,
            risk_score=ai_score,
            summary=summary,
            reasons=reasons,
        )
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
        logger.warning(
            "Gemini AI analysis failed; falling back to deterministic rules",
            extra={"fields": {"error": str(exc), "model": chosen_model}},
        )
        return AIAnalysis(
            enabled=True,
            used=False,
            model=chosen_model,
            error=f"AI unavailable ({type(exc).__name__}); using rule-based analysis.",
        )
