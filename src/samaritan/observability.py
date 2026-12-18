"""Structured logging with rotation and mandatory secret redaction."""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Any

from .security.redaction import redact_text, redact_value

_CONFIGURED = False


class RedactingFormatter(logging.Formatter):
    """Redacts the final formatted message and every extra attribute."""

    def format(self, record: logging.LogRecord) -> str:
        message = super().format(record)
        return redact_text(message)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in getattr(record, "extra_fields", {}).items():
            payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return redact_text(json.dumps(redact_value(payload), default=str))


def setup_logging(log_dir: Path, level: str = "INFO", console: bool = True) -> logging.Logger:
    """Configure root logging once; logs never contain unredacted secrets."""
    global _CONFIGURED
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger("samaritan")
    if _CONFIGURED:
        root.setLevel(level.upper())
        return root
    root.setLevel(level.upper())
    root.propagate = False
    text_fmt = RedactingFormatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "samaritan.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(text_fmt)
    root.addHandler(file_handler)
    json_handler = logging.handlers.RotatingFileHandler(
        log_dir / "samaritan.jsonl", maxBytes=5_000_000, backupCount=3, encoding="utf-8"
    )
    json_handler.setFormatter(JsonFormatter())
    root.addHandler(json_handler)
    if console:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(text_fmt)
        root.addHandler(stream)
    _CONFIGURED = True
    return root


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"samaritan.{name}")


def log_event(logger: logging.Logger, level: int, message: str, **fields: Any) -> None:
    """Log with structured fields (redacted by the formatter)."""
    logger.log(level, message, extra={"extra_fields": redact_value(fields)})
