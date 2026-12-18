"""FastAPI web application for the Email Phishing Detector.

Serves both the REST API (/api/*, /health) and the single-page Web UI (/).
"""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.detector import (
    analyze_email_bytes,
    analyze_email_text,
    analyze_parsed_email,
    build_parsed_email,
    compute_content_hash,
)

from .cache import CacheService
from .config import Settings, get_settings
from .database import DatabaseManager
from .logging_config import configure_logging

APP_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = APP_DIR / "frontend"
SAMPLES_DIR = APP_DIR / "samples"

ALLOWED_SAMPLES = {
    "phishing_paypal": "phishing_paypal.eml",
    "phishing_plain": "phishing_plain.txt",
    "legitimate_team": "legitimate_team.txt",
}


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    """Flexible scan payload supporting both pasted raw email text and structured JSON (Gmail Add-on)."""

    raw_text: str | None = Field(default=None, description="Raw email text (.txt or .eml content)")
    sender: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    html_body: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    attachments: list[str | dict[str, Any]] = Field(default_factory=list)
    source: str = Field(default="web_paste", max_length=32)
    filename: str | None = Field(default=None, max_length=255)


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------

def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    logger = configure_logging(level=cfg.log_level, instance_id=cfg.instance_id)

    db = DatabaseManager(cfg.database_url)
    cache = CacheService(redis_url=cfg.redis_url, ttl_seconds=cfg.cache_ttl_seconds)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info(
            "Starting Email Phishing Detector backend",
            extra={
                "fields": {
                    "app_env": cfg.app_env,
                    "db_dialect": db.engine.dialect.name,
                    "cache_enabled": cache.enabled,
                }
            },
        )
        db.init_db()
        yield
        logger.info("Shutting down Email Phishing Detector backend")

    app = FastAPI(
        title="Email Phishing Detector",
        version="1.0.0",
        description="Cloud-ready email phishing detection service with RDS history and ElastiCache support.",
        lifespan=lifespan,
    )

    # Expose services on app.state for tests & extensibility
    app.state.settings = cfg
    app.state.db = db
    app.state.cache = cache

    # Allow Gmail Add-on & cross-origin API testing
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Structured request logging + instance headers for ALB visibility
    @app.middleware("http")
    async def request_observability_middleware(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = (time.perf_counter() - start) * 1000.0
            logger.exception(
                "Unhandled request error",
                extra={
                    "fields": {
                        "request_id": request_id,
                        "method": request.method,
                        "path": request.url.path,
                        "latency_ms": round(duration_ms, 2),
                    }
                },
            )
            raise

        duration_ms = (time.perf_counter() - start) * 1000.0
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Served-By"] = cfg.instance_id

        # Avoid spamming access logs on static assets, but always log API & health checks
        if not request.url.path.startswith("/static"):
            logger.info(
                "HTTP request completed",
                extra={
                    "fields": {
                        "request_id": request_id,
                        "method": request.method,
                        "path": request.url.path,
                        "status_code": response.status_code,
                        "latency_ms": round(duration_ms, 2),
                        "client_ip": request.client.host if request.client else "unknown",
                    }
                },
            )
        return response

    # Mount static frontend assets
    if FRONTEND_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    # -----------------------------------------------------------------------
    # Helper: Cache-Aside Scan Execution + DB History Persistence
    # -----------------------------------------------------------------------
    def _execute_scan(
        *,
        content_hash: str,
        analyze_fn,
        source: str,
        filename: str | None,
    ) -> dict[str, Any]:
        start = time.perf_counter()
        cache_hit = False

        cached = cache.get_scan(content_hash)
        if cached is not None:
            result_dict = cached
            cache_hit = True
        else:
            result = analyze_fn()
            result_dict = result.to_dict()
            cache.set_scan(result_dict["content_hash"], result_dict)

        total_latency_ms = (time.perf_counter() - start) * 1000.0

        record = db.save_scan(
            result_dict=result_dict,
            source=source,
            filename=filename,
            served_by=cfg.instance_id,
            cache_hit=cache_hit,
            latency_ms=total_latency_ms,
        )

        logger.info(
            "Email scan completed",
            extra={
                "fields": {
                    "scan_id": record.id,
                    "source": source,
                    "risk_score": result_dict["risk_score"],
                    "risk_level": result_dict["risk_level"],
                    "is_phishing": result_dict["is_phishing"],
                    "indicator_count": len(result_dict.get("indicators", [])),
                    "cache_hit": cache_hit,
                    "latency_ms": round(total_latency_ms, 2),
                }
            },
        )

        return {
            "scan_id": record.id,
            "created_at": record.created_at.isoformat() if record.created_at else None,
            "source": source,
            "filename": filename,
            "served_by": cfg.instance_id,
            "cache_hit": cache_hit,
            "latency_ms": round(total_latency_ms, 2),
            **result_dict,
        }

    # -----------------------------------------------------------------------
    # Routes
    # -----------------------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def serve_frontend():
        index_path = FRONTEND_DIR / "index.html"
        if not index_path.is_file():
            return JSONResponse({"message": "Phishing Detector API is running. UI not found."})
        return FileResponse(str(index_path))

    @app.get("/health")
    def health_check():
        db_ok = db.check_health()
        cache_status = cache.health_status()
        payload = {
            "status": "healthy" if db_ok else "unhealthy",
            "instance_id": cfg.instance_id,
            "environment": cfg.app_env,
            "database": "connected" if db_ok else "unreachable",
            "database_dialect": db.engine.dialect.name,
            "cache": cache_status,
            "ai": "enabled" if cfg.gemini_api_key else "disabled",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        status_code = 200 if db_ok else 503
        return JSONResponse(content=payload, status_code=status_code)

    @app.post("/api/scan/file")
    async def scan_uploaded_file(file: UploadFile = File(...)):
        raw_bytes = await file.read()
        if not raw_bytes or not raw_bytes.strip():
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw_bytes) > cfg.max_upload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds maximum allowed size ({cfg.max_upload_bytes // (1024 * 1024)} MB).",
            )

        content_hash = compute_content_hash(raw_bytes)
        return _execute_scan(
            content_hash=content_hash,
            analyze_fn=lambda: analyze_email_bytes(
                raw_bytes,
                gemini_api_key=cfg.gemini_api_key,
                gemini_model=cfg.gemini_model,
            ),
            source="web_upload",
            filename=file.filename or "uploaded_email.txt",
        )

    @app.post("/api/scan")
    def scan_json_payload(req: ScanRequest):
        if req.raw_text and req.raw_text.strip():
            raw = req.raw_text
            content_hash = compute_content_hash(raw)
            return _execute_scan(
                content_hash=content_hash,
                analyze_fn=lambda: analyze_email_text(
                    raw,
                    gemini_api_key=cfg.gemini_api_key,
                    gemini_model=cfg.gemini_model,
                ),
                source=req.source or "web_paste",
                filename=req.filename,
            )

        if not any([req.sender, req.subject, req.body, req.html_body, req.attachments]):
            raise HTTPException(
                status_code=400,
                detail="Provide either 'raw_text' or structured email fields (sender, subject, body).",
            )

        parsed = build_parsed_email(
            sender=req.sender,
            reply_to=req.reply_to,
            subject=req.subject,
            body=req.body,
            html_body=req.html_body,
            headers=req.headers,
            attachments=req.attachments,
        )
        return _execute_scan(
            content_hash=parsed.content_hash,
            analyze_fn=lambda: analyze_parsed_email(
                parsed,
                gemini_api_key=cfg.gemini_api_key,
                gemini_model=cfg.gemini_model,
            ),
            source=req.source or "api_json",
            filename=req.filename,
        )

    @app.get("/api/history")
    def get_history(
        limit: int = Query(default=50, ge=1, le=200),
        only_phishing: bool = Query(default=False),
    ):
        items, stats = db.list_history(limit=limit, only_phishing=only_phishing)
        return {
            "served_by": cfg.instance_id,
            "stats": stats,
            "items": items,
        }

    @app.get("/api/history/{scan_id}")
    def get_history_detail(scan_id: int):
        item = db.get_scan_by_id(scan_id)
        if not item:
            raise HTTPException(status_code=404, detail="Scan record not found.")
        return item

    @app.get("/api/samples/{sample_name}")
    def get_sample_email(sample_name: str):
        filename = ALLOWED_SAMPLES.get(sample_name)
        if not filename:
            raise HTTPException(status_code=404, detail="Unknown sample name.")
        path = SAMPLES_DIR / filename
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Sample file missing.")
        return {
            "name": sample_name,
            "filename": filename,
            "content": path.read_text(encoding="utf-8"),
        }

    return app


app = create_app()
