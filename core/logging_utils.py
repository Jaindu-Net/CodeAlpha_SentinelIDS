"""Structured operational logging with credential redaction."""

from __future__ import annotations

import logging
from pathlib import Path
import re

_REDACT_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api_key|authorization)\s*([:=])\s*([^\s,&\"']+)"
)


def redact_sensitive_text(message: str) -> str:
    """Redact common credential key-value substrings from operational log lines."""
    return _REDACT_PATTERN.sub(r"\1\2[REDACTED]", message)


class RedactingFormatter(logging.Formatter):
    """Formatter that ensures accidental secrets are masked in diagnostic logs."""

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_sensitive_text(rendered)


def get_logger(
    name: str,
    level: int = logging.INFO,
    log_file: Path | None = None,
) -> logging.Logger:
    """Create or fetch a configured logger without duplicate handlers."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if logger.handlers:
        return logger

    formatter = RedactingFormatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    logger.propagate = False
    return logger
