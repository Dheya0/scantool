from __future__ import annotations

import logging
import logging.handlers
import os
import re
from typing import Optional

from .utils import redact_sensitive_text

__all__ = [
    "redact_log_text",
    "install_log_redaction",
    "redaction_enabled",
    "build_rotating_file_handler",
    "log_retention_settings",
]

# Personal data (GDPR-relevant) is masked in addition to credentials.
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])")

# Raw bearer/JWT material that may appear without a header name.
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}")

# X-API-Key / Api-Key style header values (long enough to be secrets).
_API_KEY_HEADER_RE = re.compile(r"(?i)\b((?:x-)?api(?:-|_)?key\s*[:=]\s*)[A-Za-z0-9._~+/=-]{12,}")

# Session/cookie identifier values in loose "name=value" form.
_SESSION_VALUE_RE = re.compile(
    r"(?i)\b(session(?:_id|id)?|csrf(?:[-_]?token)?|xsrf(?:[-_]?token)?)=([A-Za-z0-9._~+/=-]{12,})"
)

_EMAIL_PLACEHOLDER = "[REDACTED-EMAIL]"
_JWT_PLACEHOLDER = "[REDACTED-JWT]"
_API_KEY_PLACEHOLDER = "[REDACTED-API-KEY]"
_SESSION_PLACEHOLDER = "[REDACTED-SESSION]"


def redact_log_text(message: object, max_length: int = 4000) -> str:
    """Redact secrets, tokens, and personal data from arbitrary log text.

    Extends ``utils.redact_sensitive_text`` (headers, key=value secrets,
    credential URLs, cookies) with JWTs, raw API-key header values, session
    identifiers, and email addresses (personal data).
    """
    text = redact_sensitive_text(message, max_length=max_length)
    text = _JWT_RE.sub(_JWT_PLACEHOLDER, text)
    text = _API_KEY_HEADER_RE.sub(lambda m: f"{m.group(1)}{_API_KEY_PLACEHOLDER}", text)
    text = _SESSION_VALUE_RE.sub(lambda m: f"{m.group(1)}={_SESSION_PLACEHOLDER}", text)
    text = _EMAIL_RE.sub(_EMAIL_PLACEHOLDER, text)
    return text


def redaction_enabled() -> bool:
    """Production-safe default: redaction ON unless explicitly disabled."""
    raw = (os.getenv("SCANNER_LOG_REDACTION") or "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes", "on"}:
        return True
    return (os.getenv("FLASK_ENV") or "").strip().lower() == "production"


_original_factory: Optional[type] = None
_installed_factory: Optional[type] = None


def install_log_redaction(force: Optional[bool] = None) -> bool:
    """Install a global redacting LogRecord factory (idempotent).

    Returns True when redaction is active after the call. Passing
    ``force=False`` restores the previous factory (for tests/debugging).
    """
    global _original_factory, _installed_factory

    current_factory = logging.getLogRecordFactory()

    if _installed_factory is not None and current_factory is _installed_factory:
        # Already installed; only honor an explicit disable.
        if force is False:
            logging.setLogRecordFactory(_original_factory)
            _installed_factory = None
            return False
        return True

    if force is False:
        return False

    if force is None and not redaction_enabled():
        return False

    _original_factory = current_factory

    base_factory = _original_factory

    class RedactingLogRecordFactory:  # pragma: no cover - exercised via logging calls
        """Factory wrapper that scrubs the fully formatted message."""

        def __new__(cls, *args, **kwargs):
            record = base_factory(*args, **kwargs)
            try:
                if record.args:
                    record.msg = redact_log_text(record.getMessage())
                    record.args = None
                elif isinstance(record.msg, str):
                    record.msg = redact_log_text(record.msg)
            except Exception:
                # Redaction must never break logging.
                pass
            return record

    logging.setLogRecordFactory(RedactingLogRecordFactory)
    _installed_factory = RedactingLogRecordFactory
    return True


def log_retention_settings() -> dict:
    """Bounded on-disk retention settings resolved from the environment."""
    def _positive_int(name: str, default: int) -> int:
        try:
            return max(0, int(os.getenv(name, str(default))))
        except (TypeError, ValueError):
            return default

    return {
        "max_bytes": max(64 * 1024, _positive_int("SCANNER_LOG_MAX_BYTES", 5 * 1024 * 1024)),
        "backup_count": min(60, _positive_int("SCANNER_LOG_BACKUP_COUNT", 5)),
    }


def build_rotating_file_handler(path: str, level: int = logging.INFO) -> Optional[logging.Handler]:
    """Build a size-rotating file handler; never raise on read-only filesystems."""
    settings = log_retention_settings()
    try:
        handler = logging.handlers.RotatingFileHandler(
            filename=path,
            maxBytes=settings["max_bytes"],
            backupCount=settings["backup_count"],
            encoding="utf-8",
        )
        handler.setLevel(level)
        return handler
    except OSError:
        return None
