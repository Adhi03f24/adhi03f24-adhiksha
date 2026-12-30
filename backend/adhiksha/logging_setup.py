"""Structured JSON logging with mandatory secret-redaction filter."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from adhiksha.security.secret_redactor import redact_dict, redact_secrets


class SecretRedactionFilter(logging.Filter):
    """Scrubs tokens, API keys, and sensitive credential patterns from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            cleaned, _ = redact_secrets(record.msg)
            record.msg = cleaned
        if record.args:
            if isinstance(record.args, dict):
                record.args = redact_dict(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_dict(arg) for arg in record.args)
        extra_payload = getattr(record, "extra_data", None)
        if extra_payload is not None:
            record.extra_data = redact_dict(extra_payload)
        return True


class JsonLogFormatter(logging.Formatter):
    """Outputs single-line deterministic JSON logs."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_data = getattr(record, "extra_data", None)
        if isinstance(extra_data, dict):
            payload["data"] = redact_dict(extra_data)
        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            cleaned_exc, _ = redact_secrets(exc_text)
            payload["exception"] = cleaned_exc
        return json.dumps(payload, sort_keys=True, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger once with JSON formatting and secret redaction."""
    root = logging.getLogger()
    root.setLevel(level.upper())
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    handler.addFilter(SecretRedactionFilter())
    root.handlers.clear()
    root.addHandler(handler)
