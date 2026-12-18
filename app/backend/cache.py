"""Optional Redis / AWS ElastiCache caching layer with graceful fallback."""

from __future__ import annotations

import json
import logging
from typing import Any

try:
    import redis
except ImportError:  # pragma: no cover
    redis = None  # type: ignore[assignment]

logger = logging.getLogger("phishing_detector.cache")


class CacheService:
    """Caches phishing scan results by SHA-256 content hash.

    If REDIS_URL is empty or Redis/ElastiCache is temporarily unreachable,
    every method degrades gracefully without failing requests.
    """

    KEY_PREFIX = "phish:scan:v2:"

    def __init__(self, redis_url: str, ttl_seconds: int = 300) -> None:
        self.redis_url = redis_url.strip()
        self.ttl_seconds = ttl_seconds
        self._client = None

        if self.redis_url and redis is not None:
            try:
                self._client = redis.Redis.from_url(
                    self.redis_url,
                    decode_responses=True,
                    socket_connect_timeout=0.5,
                    socket_timeout=0.5,
                )
            except Exception as exc:
                logger.warning(
                    "Failed to initialize Redis client; continuing without cache",
                    extra={"fields": {"error": str(exc)}},
                )
                self._client = None

    @property
    def enabled(self) -> bool:
        return self._client is not None

    def get_scan(self, content_hash: str) -> dict[str, Any] | None:
        if not self._client:
            return None
        try:
            raw = self._client.get(f"{self.KEY_PREFIX}{content_hash}")
            if raw:
                return json.loads(raw)
        except Exception as exc:
            logger.warning(
                "Redis GET failed; falling back to direct scan",
                extra={"fields": {"error": str(exc)}},
            )
        return None

    def set_scan(self, content_hash: str, payload: dict[str, Any]) -> None:
        if not self._client:
            return
        try:
            self._client.setex(
                f"{self.KEY_PREFIX}{content_hash}",
                self.ttl_seconds,
                json.dumps(payload),
            )
        except Exception as exc:
            logger.warning(
                "Redis SETEX failed; continuing without cache",
                extra={"fields": {"error": str(exc)}},
            )

    def health_status(self) -> str:
        """Return 'disabled', 'connected', or 'degraded'."""
        if not self._client:
            return "disabled"
        try:
            return "connected" if self._client.ping() else "degraded"
        except Exception:
            return "degraded"
