"""Database layer using SQLAlchemy (PostgreSQL on RDS/Docker, SQLite fallback locally)."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

logger = logging.getLogger("phishing_detector.db")


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    """Persisted history of every phishing scan performed through the web app or API."""

    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    source: Mapped[str] = mapped_column(String(32), default="web_paste", nullable=False)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sender: Mapped[str] = mapped_column(String(320), default="", nullable=False)
    subject: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    is_phishing: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(500), nullable=False)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    served_by: Mapped[str] = mapped_column(String(128), default="local", nullable=False)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "source": self.source,
            "filename": self.filename,
            "content_hash": self.content_hash,
            "sender": self.sender,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "is_phishing": self.is_phishing,
            "verdict": self.verdict,
            "indicator_count": self.indicator_count,
            "served_by": self.served_by,
            "cache_hit": self.cache_hit,
            "latency_ms": round(self.latency_ms, 2),
        }

    def to_detail_dict(self) -> dict[str, Any]:
        data = self.to_summary_dict()
        try:
            data["indicators"] = json.loads(self.indicators_json)
        except json.JSONDecodeError:
            data["indicators"] = []
        return data


class DatabaseManager:
    """Manages SQLAlchemy engine, session lifecycle, health checks, and CRUD operations."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        is_sqlite = database_url.startswith("sqlite")

        engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if is_sqlite:
            engine_kwargs["connect_args"] = {"check_same_thread": False}
        else:
            engine_kwargs["pool_size"] = 5
            engine_kwargs["max_overflow"] = 10
            engine_kwargs["pool_recycle"] = 1800

        self.engine = create_engine(database_url, **engine_kwargs)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False)

    def init_db(self, retries: int = 5, delay_seconds: float = 2.0) -> None:
        """Create tables if they do not exist, retrying briefly for RDS startup readiness."""
        last_err: Exception | None = None
        for attempt in range(1, retries + 1):
            try:
                Base.metadata.create_all(bind=self.engine)
                logger.info(
                    "Database initialized successfully",
                    extra={"fields": {"attempt": attempt, "dialect": self.engine.dialect.name}},
                )
                return
            except Exception as exc:
                last_err = exc
                logger.warning(
                    "Database init attempt failed; retrying",
                    extra={"fields": {"attempt": attempt, "error": str(exc)}},
                )
                time.sleep(delay_seconds)
        if last_err:
            raise last_err

    def check_health(self) -> bool:
        """Verify database reachability with a lightweight query."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            logger.error("Database health check failed", extra={"fields": {"error": str(exc)}})
            return False

    def save_scan(
        self,
        *,
        result_dict: dict[str, Any],
        source: str,
        filename: str | None,
        served_by: str,
        cache_hit: bool,
        latency_ms: float,
    ) -> ScanRecord:
        metadata = result_dict.get("metadata", {})
        indicators = result_dict.get("indicators", [])
        record = ScanRecord(
            source=source,
            filename=filename,
            content_hash=result_dict["content_hash"],
            sender=str(metadata.get("sender", ""))[:320],
            subject=str(metadata.get("subject", ""))[:500],
            risk_score=int(result_dict["risk_score"]),
            risk_level=str(result_dict["risk_level"]),
            is_phishing=bool(result_dict["is_phishing"]),
            verdict=str(result_dict["verdict"])[:500],
            indicator_count=len(indicators),
            indicators_json=json.dumps(indicators),
            served_by=served_by[:128],
            cache_hit=cache_hit,
            latency_ms=round(latency_ms, 2),
        )
        with self.SessionLocal() as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            return record

    def list_history(
        self,
        *,
        limit: int = 50,
        only_phishing: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        with self.SessionLocal() as session:
            stmt = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(min(limit, 200))
            if only_phishing:
                stmt = stmt.where(ScanRecord.is_phishing.is_(True))
            rows = session.scalars(stmt).all()

            total_scans = session.scalar(select(func.count(ScanRecord.id))) or 0
            phishing_count = (
                session.scalar(
                    select(func.count(ScanRecord.id)).where(ScanRecord.is_phishing.is_(True))
                )
                or 0
            )
            cache_hits = (
                session.scalar(
                    select(func.count(ScanRecord.id)).where(ScanRecord.cache_hit.is_(True))
                )
                or 0
            )

            stats = {
                "total_scans": int(total_scans),
                "phishing_detected": int(phishing_count),
                "safe_or_review": int(total_scans - phishing_count),
                "cache_hits": int(cache_hits),
            }
            return [r.to_summary_dict() for r in rows], stats

    def get_scan_by_id(self, scan_id: int) -> dict[str, Any] | None:
        with self.SessionLocal() as session:
            record = session.get(ScanRecord, scan_id)
            return record.to_detail_dict() if record else None
