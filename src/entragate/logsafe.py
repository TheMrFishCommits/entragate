"""Keep the private URL secret (and raw request lines) out of log output.

Two layers:

* ``SecretRedactingFilter`` goes on every log *handler*. It replaces any registered
  secret value in the final message and traceback text with ``<url-secret>``, whichever
  logger the record came from.
* ``MalformedRequestFilter`` goes on aiohttp's server logger. aiohttp rejects a malformed
  request line before EntraGate's own code runs and would log the raw line (URL secret,
  and possibly an API key in the query string) with a traceback; this reduces such a
  record to one line that names only the error type.
"""

from __future__ import annotations

import logging
import threading

REDACTED = "<url-secret>"
_MIN_SECRET_LENGTH = 16

_lock = threading.Lock()
_secrets: set[str] = set()


def register_secret(value: str) -> None:
    """Remember a value that must never appear in log output (old secrets stay registered)."""
    if len(value) >= _MIN_SECRET_LENGTH:
        with _lock:
            _secrets.add(value)


def redact(text: str) -> str:
    with _lock:
        known = tuple(_secrets)
    for value in known:
        if value in text:
            text = text.replace(value, REDACTED)
    return text


class SecretRedactingFilter(logging.Filter):
    """Handler-level filter: formats the record early and redacts registered secrets."""

    _formatter = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        if record.exc_info:
            # Render the traceback now so it can be redacted; handlers then reuse exc_text.
            record.exc_text = redact(self._formatter.formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


class MalformedRequestFilter(logging.Filter):
    """Logger-level filter for ``aiohttp.server``: never log a rejected raw request line."""

    def filter(self, record: logging.LogRecord) -> bool:
        exc = record.exc_info[1] if record.exc_info else None
        if exc is None:
            return True
        from aiohttp.http_exceptions import HttpProcessingError

        if isinstance(exc, HttpProcessingError):
            record.msg = "Rejected a malformed HTTP request (%s); details withheld from the log."
            record.args = (type(exc).__name__,)
            record.exc_info = None
            record.exc_text = None
            if record.levelno > logging.WARNING:
                record.levelno = logging.WARNING
                record.levelname = logging.getLevelName(logging.WARNING)
        return True


_malformed_filter = MalformedRequestFilter()


def install_log_protection(handlers: list[logging.Handler] | None = None) -> None:
    """Attach both filters. Idempotent; ``handlers`` defaults to the root logger's handlers."""
    targets = handlers if handlers is not None else logging.getLogger().handlers
    for handler in targets:
        if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
            handler.addFilter(SecretRedactingFilter())
    server_logger = logging.getLogger("aiohttp.server")
    if _malformed_filter not in server_logger.filters:
        server_logger.addFilter(_malformed_filter)
