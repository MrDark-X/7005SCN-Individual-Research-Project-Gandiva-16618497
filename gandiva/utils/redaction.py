"""Recursive redaction for sensitive traffic-derived structures."""

from collections.abc import Mapping, Sequence
from typing import Any, Final

REDACTED: Final[str] = "[REDACTED]"
_SENSITIVE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "token",
        "bearer",
        "jwt",
        "api-key",
        "apikey",
        "secret",
        "private-key",
        "credential",
        "smtp-auth",
        "ftp-pass",
    }
)


def redact_sensitive(value: Any) -> Any:
    """Recursively redact values whose complete key is sensitive."""
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.strip().lower() in _SENSITIVE_KEYS:
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_sensitive(item)
        return redacted
    if isinstance(value, tuple):
        return tuple(redact_sensitive(item) for item in value)
    if isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        return [redact_sensitive(item) for item in value]
    return value
