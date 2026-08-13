from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

_STANDARD_RECORD_FIELDS = frozenset(logging.makeLogRecord({}).__dict__)


class JsonFormatter(logging.Formatter):
    """Format logs as one deterministic JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_FIELDS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure process-wide structured logging with an explicit level."""
    normalized_level = level.upper()
    if normalized_level not in logging.getLevelNamesMapping():
        raise ValueError(f"Unknown log level: {level}")
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(
        level=normalized_level,
        handlers=[handler],
        force=True,
    )
    # httpx logs full redirect URLs, which can expose temporary signed query parameters.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def log_event(
    logger: logging.Logger,
    level: int,
    event: str,
    **fields: str | int | float | bool | None,
) -> None:
    """Emit a structured event without allowing fields to replace standard keys."""
    reserved = {"timestamp", "level", "logger", "event", "exception"}
    overlap = reserved.intersection(fields)
    if overlap:
        raise ValueError(f"Reserved structured-log fields: {sorted(overlap)}")
    logger.log(level, event, extra=fields)
