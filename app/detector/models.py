"""Data models for the Email Phishing Detector engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class AttachmentInfo:
    """Metadata for an email attachment (from MIME part or text reference)."""

    filename: str
    content_type: str = ""
    size_bytes: int = 0


@dataclass
class ParsedEmail:
    """Normalized representation of an email from .eml, .txt, or API JSON."""

    sender: str = ""
    sender_display_name: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    html_body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    raw_text: str = ""
    content_hash: str = ""


@dataclass(frozen=True)
class Indicator:
    """A single detected phishing signal with severity, score weight, and evidence."""

    category: str
    severity: str  # low | medium | high | critical
    weight: int
    title: str
    detail: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Final phishing analysis output returned by the detector engine."""

    content_hash: str
    risk_score: int  # 0 to 100
    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    is_phishing: bool
    verdict: str
    simple_verdict: str = "SAFE"  # SAFE | SUSPICIOUS | PHISHING
    summary: str = ""
    indicators: list[Indicator] = field(default_factory=list)
    ai_analysis: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    scan_duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "content_hash": self.content_hash,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "simple_verdict": self.simple_verdict,
            "is_phishing": self.is_phishing,
            "verdict": self.verdict,
            "summary": self.summary,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "ai_analysis": self.ai_analysis,
            "metadata": self.metadata,
            "scan_duration_ms": round(self.scan_duration_ms, 2),
        }
