"""Structured JSON logging for CloudWatch Logs & Logs Insights."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any


class JsonFormatter(logging.Formatter):
    """Formats every log record as a single-line JSON object."""

    def __init__(self, instance_id: str) -> None:
        super().__init__()
        self.instance_id = instance_id

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "instance_id": self.instance_id,
            "message": record.getMessage(),
        }

        # Include structured fields attached via `extra={"fields": {...}}`
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


def configure_logging(level: str, instance_id: str) -> logging.Logger:
    """Configure root and application loggers to emit structured JSON to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(instance_id=instance_id))

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.addHandler(handler)

    # Reduce noisy third-party logs while preserving warnings/errors
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    return logging.getLogger("phishing_detector")
