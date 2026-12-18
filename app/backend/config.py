"""Environment-driven configuration for local development and AWS deployment."""

from __future__ import annotations

import os
import socket
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import quote_plus


def _detect_instance_id() -> str:
    """Resolve instance ID: explicit env var -> AWS EC2 IMDSv2 -> local hostname."""
    explicit = os.getenv("INSTANCE_ID", "").strip()
    if explicit:
        return explicit

    if os.getenv("APP_ENV", "local").lower() != "local":
        try:
            token_req = urllib.request.Request(
                "http://169.254.169.254/latest/api/token",
                method="PUT",
                headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
            )
            with urllib.request.urlopen(token_req, timeout=0.3) as resp:
                token = resp.read().decode("utf-8").strip()

            id_req = urllib.request.Request(
                "http://169.254.169.254/latest/meta-data/instance-id",
                headers={"X-aws-ec2-metadata-token": token},
            )
            with urllib.request.urlopen(id_req, timeout=0.3) as resp:
                ec2_id = resp.read().decode("utf-8").strip()
                if ec2_id:
                    return ec2_id
        except Exception:
            pass

    return socket.gethostname()


def _resolve_database_url() -> str:
    """Build DATABASE_URL from explicit URL or individual DB_* variables (for AWS RDS)."""
    explicit = os.getenv("DATABASE_URL", "").strip()
    if explicit:
        return explicit

    db_host = os.getenv("DB_HOST", "").strip()
    if db_host:
        db_user = quote_plus(os.getenv("DB_USER", "postgres"))
        db_password = quote_plus(os.getenv("DB_PASSWORD", ""))
        db_port = os.getenv("DB_PORT", "5432")
        db_name = os.getenv("DB_NAME", "phishing_db")
        return f"postgresql+psycopg://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}"

    return "sqlite:///./phishing_detector.db"


@dataclass(frozen=True)
class Settings:
    app_env: str
    log_level: str
    instance_id: str
    database_url: str
    redis_url: str
    cache_ttl_seconds: int
    max_upload_bytes: int
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        app_env=os.getenv("APP_ENV", "local"),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        instance_id=_detect_instance_id(),
        database_url=_resolve_database_url(),
        redis_url=os.getenv("REDIS_URL", "").strip(),
        cache_ttl_seconds=int(os.getenv("CACHE_TTL_SECONDS", "300")),
        max_upload_bytes=int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
    )
