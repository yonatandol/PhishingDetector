"""Public interface for the Email Phishing Detector engine."""

from .engine import (
    analyze_email_bytes,
    analyze_email_text,
    analyze_parsed_email,
    analyze_structured_email,
)
from .models import AttachmentInfo, Indicator, ParsedEmail, ScanResult
from .parser import build_parsed_email, compute_content_hash, parse_email_bytes, parse_email_text

__all__ = [
    "AttachmentInfo",
    "Indicator",
    "ParsedEmail",
    "ScanResult",
    "analyze_email_bytes",
    "analyze_email_text",
    "analyze_parsed_email",
    "analyze_structured_email",
    "build_parsed_email",
    "compute_content_hash",
    "parse_email_bytes",
    "parse_email_text",
]
