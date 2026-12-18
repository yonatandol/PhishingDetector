"""Core phishing detection engine orchestrating parsing, rule checks, optional AI, and risk scoring."""

from __future__ import annotations

import time
from typing import Iterable

from .ai_analyzer import analyze_with_gemini
from .models import Indicator, ParsedEmail, ScanResult
from .parser import build_parsed_email, parse_email_bytes, parse_email_text
from .rules import (
    check_attachments,
    check_spoofed_sender,
    check_suspicious_links,
    check_suspicious_wording,
    extract_urls,
)


def _score_to_risk_level(score: int) -> tuple[str, str, bool, str]:
    """Map a 0-100 risk score to (risk_level, simple_verdict, is_phishing, verdict)."""
    if score >= 75:
        return "CRITICAL", "PHISHING", True, "High-confidence phishing attempt — do not click links or open attachments."
    if score >= 50:
        return "HIGH", "PHISHING", True, "Likely phishing attempt — do not click links or open attachments."
    if score >= 25:
        return "MEDIUM", "SUSPICIOUS", False, "Suspicious signals found — verify the sender before taking action."
    return "LOW", "SAFE", False, "Looks legitimate — no major phishing indicators detected."


def _build_plain_summary(simple_verdict: str, indicators: list[Indicator]) -> str:
    """Create a short, human-friendly 1-sentence summary when AI is not enabled."""
    if not indicators:
        return "No suspicious links, fake senders, scam language, or risky attachments were found."
    top_titles = [ind.title.lower() for ind in indicators[:2]]
    if simple_verdict == "PHISHING":
        return f"Flagged as phishing due to {', '.join(top_titles)}."
    if simple_verdict == "SUSPICIOUS":
        return f"Proceed with caution — detected {', '.join(top_titles)}."
    return f"Low risk overall, though a minor signal was noted ({top_titles[0]})."


def analyze_parsed_email(
    parsed: ParsedEmail,
    *,
    gemini_api_key: str | None = None,
    gemini_model: str | None = None,
) -> ScanResult:
    """Run deterministic rules + optional Gemini AI contextual analysis and compute ScanResult."""
    start = time.perf_counter()

    indicators: list[Indicator] = []
    indicators.extend(check_spoofed_sender(parsed))
    indicators.extend(check_suspicious_links(parsed))
    indicators.extend(check_suspicious_wording(parsed))
    indicators.extend(check_attachments(parsed))

    # Sort indicators highest impact first for clean reporting
    indicators.sort(key=lambda ind: ind.weight, reverse=True)

    rule_score = min(sum(ind.weight for ind in indicators), 100)

    # Layer 2: Optional Gemini AI contextual analysis (gracefully skipped if no API key)
    ai = analyze_with_gemini(
        parsed,
        indicators,
        rule_score,
        api_key=gemini_api_key,
        model=gemini_model,
    )

    # Hybrid score combination:
    # - Hard critical technical indicators (score >= 75) stay high-risk even if AI is uncertain
    # - Otherwise, blend deterministic rules (40%) + Gemini contextual score (60%)
    if ai.used and ai.risk_score is not None:
        if rule_score >= 75:
            final_score = max(rule_score, ai.risk_score)
        else:
            final_score = int(round(0.4 * rule_score + 0.6 * ai.risk_score))
    else:
        final_score = rule_score

    risk_level, simple_verdict, is_phishing, verdict = _score_to_risk_level(final_score)

    # If AI strongly identified subtle phishing (e.g. BEC with no links), elevate simple_verdict
    if ai.used and ai.verdict == "PHISHING" and final_score >= 45:
        simple_verdict = "PHISHING"
        is_phishing = True
        if risk_level in {"LOW", "MEDIUM"}:
            risk_level = "HIGH"

    plain_summary = ai.summary if (ai.used and ai.summary) else _build_plain_summary(simple_verdict, indicators)
    duration_ms = (time.perf_counter() - start) * 1000.0
    urls = extract_urls(parsed)

    return ScanResult(
        content_hash=parsed.content_hash,
        risk_score=final_score,
        risk_level=risk_level,
        simple_verdict=simple_verdict,
        is_phishing=is_phishing,
        verdict=verdict,
        summary=plain_summary,
        indicators=indicators,
        ai_analysis=ai.to_dict(),
        metadata={
            "sender": parsed.sender,
            "sender_display_name": parsed.sender_display_name,
            "reply_to": parsed.reply_to,
            "subject": parsed.subject,
            "url_count": len(urls),
            "attachment_count": len(parsed.attachments),
            "attachments": [a.filename for a in parsed.attachments],
            "rule_score": rule_score,
        },
        scan_duration_ms=duration_ms,
    )


def analyze_email_text(
    raw_text: str,
    *,
    gemini_api_key: str | None = None,
    gemini_model: str | None = None,
) -> ScanResult:
    """Parse and analyze raw email text (.txt or .eml string)."""
    parsed = parse_email_text(raw_text)
    return analyze_parsed_email(parsed, gemini_api_key=gemini_api_key, gemini_model=gemini_model)


def analyze_email_bytes(
    raw_bytes: bytes,
    *,
    gemini_api_key: str | None = None,
    gemini_model: str | None = None,
) -> ScanResult:
    """Parse and analyze raw email bytes (.txt or .eml file)."""
    parsed = parse_email_bytes(raw_bytes)
    return analyze_parsed_email(parsed, gemini_api_key=gemini_api_key, gemini_model=gemini_model)


def analyze_structured_email(
    *,
    sender: str = "",
    reply_to: str = "",
    subject: str = "",
    body: str = "",
    html_body: str = "",
    headers: dict[str, str] | None = None,
    attachments: Iterable[str | dict[str, str | int]] | None = None,
    gemini_api_key: str | None = None,
    gemini_model: str | None = None,
) -> ScanResult:
    """Analyze a structured email payload (used by JSON API and Gmail add-on)."""
    parsed = build_parsed_email(
        sender=sender,
        reply_to=reply_to,
        subject=subject,
        body=body,
        html_body=html_body,
        headers=headers,
        attachments=attachments,
    )
    return analyze_parsed_email(parsed, gemini_api_key=gemini_api_key, gemini_model=gemini_model)
