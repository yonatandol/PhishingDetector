"""Unit and API integration tests for the Email Phishing Detector."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.backend.config import Settings
from app.backend.main import create_app
from app.detector import analyze_email_bytes, analyze_email_text, analyze_structured_email

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


# ---------------------------------------------------------------------------
# Detector Engine Tests
# ---------------------------------------------------------------------------

def test_detects_phishing_eml_sample():
    raw = (SAMPLES_DIR / "phishing_paypal.eml").read_bytes()
    result = analyze_email_bytes(raw)

    assert result.is_phishing is True
    assert result.risk_score >= 75
    assert result.risk_level == "CRITICAL"

    categories = {ind.category for ind in result.indicators}
    assert "spoofed_sender" in categories
    assert "suspicious_link" in categories
    assert "suspicious_wording" in categories
    assert "dangerous_attachment" in categories
    assert "header_anomaly" in categories


def test_detects_phishing_plain_txt_sample():
    raw = (SAMPLES_DIR / "phishing_plain.txt").read_text(encoding="utf-8")
    result = analyze_email_text(raw)

    assert result.is_phishing is True
    assert result.risk_score >= 75
    assert any("micros0ft-security.top" in ind.evidence for ind in result.indicators)


def test_legitimate_email_scores_low():
    raw = (SAMPLES_DIR / "legitimate_team.txt").read_text(encoding="utf-8")
    result = analyze_email_text(raw)

    assert result.is_phishing is False
    assert result.risk_score == 0
    assert result.risk_level == "LOW"
    assert result.indicators == []


def test_structured_email_for_gmail_addon():
    result = analyze_structured_email(
        sender="PayPal Alerts <alerts@paypa1.com>",
        reply_to="collector@evil.xyz",
        subject="Urgent: Account suspended",
        body="Dear Customer, click here to verify your password: http://10.0.0.5/login",
        attachments=[{"filename": "statement.pdf.exe", "content_type": "application/x-msdownload"}],
    )
    assert result.is_phishing is True
    assert result.simple_verdict == "PHISHING"
    assert result.risk_score >= 80


def test_official_google_cdn_links_not_false_positive():
    result = analyze_structured_email(
        sender="Google <no-reply@accounts.google.com>",
        subject="Security alert",
        body="Check your account activity.",
        html_body='<img src="https://lh3.googleusercontent.com/a/avatar"><link href="https://fonts.googleapis.com/css">',
    )
    assert result.is_phishing is False
    assert result.simple_verdict == "SAFE"
    assert result.risk_score == 0


def test_hybrid_gemini_ai_catches_subtle_bec(monkeypatch):
    from app.detector import engine as engine_mod
    from app.detector.ai_analyzer import AIAnalysis

    monkeypatch.setattr(
        engine_mod,
        "analyze_with_gemini",
        lambda *args, **kwargs: AIAnalysis(
            enabled=True,
            used=True,
            model="gemini-2.5-flash",
            verdict="PHISHING",
            risk_score=85,
            summary="Subtle CEO gift-card scam attempting to pressure you into buying codes.",
            reasons=["Requests urgent gift card purchase", "Asks to bypass normal approval"],
        ),
    )

    result = analyze_structured_email(
        sender="Boss <boss.personal@gmail.com>",
        subject="Quick favor",
        body="Hey, I am in a meeting. Can you pick up 3 gift cards for a client and email me the codes?",
    )
    assert result.is_phishing is True
    assert result.simple_verdict == "PHISHING"
    assert result.ai_analysis["used"] is True
    assert "gift-card" in result.summary.lower()


# ---------------------------------------------------------------------------
# FastAPI Backend & History Persistence Tests
# ---------------------------------------------------------------------------

@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_phishing.db"
    test_settings = Settings(
        app_env="test",
        log_level="WARNING",
        instance_id="test-node-1",
        database_url=f"sqlite:///{db_file.as_posix()}",
        redis_url="",
        cache_ttl_seconds=60,
        max_upload_bytes=1024 * 1024,
    )
    app = create_app(test_settings)
    with TestClient(app) as test_client:
        yield test_client


def test_health_endpoint(client: TestClient):
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"
    assert body["instance_id"] == "test-node-1"
    assert res.headers["X-Served-By"] == "test-node-1"


def test_scan_file_and_history_flow(client: TestClient):
    sample_path = SAMPLES_DIR / "phishing_paypal.eml"
    with sample_path.open("rb") as fh:
        res = client.post(
            "/api/scan/file",
            files={"file": ("phishing_paypal.eml", fh, "message/rfc822")},
        )

    assert res.status_code == 200
    scan = res.json()
    assert scan["is_phishing"] is True
    assert scan["served_by"] == "test-node-1"
    assert scan["scan_id"] >= 1

    # Verify history lists the scan and stats match
    hist_res = client.get("/api/history")
    assert hist_res.status_code == 200
    hist = hist_res.json()
    assert hist["stats"]["total_scans"] == 1
    assert hist["stats"]["phishing_detected"] == 1
    assert hist["items"][0]["filename"] == "phishing_paypal.eml"

    # Verify detail endpoint returns full indicators
    detail_res = client.get(f"/api/history/{scan['scan_id']}")
    assert detail_res.status_code == 200
    assert len(detail_res.json()["indicators"]) >= 5


def test_scan_json_and_cache_hit(client: TestClient):
    # Inject a simple in-memory fake cache to verify cache HIT behavior cleanly
    store: dict[str, dict] = {}
    client.app.state.cache.get_scan = lambda h: store.get(h)
    client.app.state.cache.set_scan = lambda h, payload: store.__setitem__(h, payload)

    payload = {
        "raw_text": (SAMPLES_DIR / "phishing_plain.txt").read_text(encoding="utf-8"),
        "source": "web_paste",
    }

    first = client.post("/api/scan", json=payload)
    assert first.status_code == 200
    assert first.json()["cache_hit"] is False

    second = client.post("/api/scan", json=payload)
    assert second.status_code == 200
    assert second.json()["cache_hit"] is True
    assert second.json()["risk_score"] == first.json()["risk_score"]
