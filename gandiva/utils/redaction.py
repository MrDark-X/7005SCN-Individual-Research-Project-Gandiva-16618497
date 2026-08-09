"""Recursive redaction for sensitive traffic-derived structures."""

from collections.abc import Mapping, Sequence
import re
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
        "database-credential",
        "session-id",
        "session-identifier",
    }
)
_SENSITIVE_SUFFIXES: Final[tuple[str, ...]] = (
    "-password",
    "-passwd",
    "-authorization",
    "-cookie",
    "-token",
    "-secret",
    "-credential",
    "-api-key",
    "-private-key",
)
_LABELLED_SECRET = re.compile(
    r"(?i)\b(password|passwd|pass|authorization|proxy[-_ ]authorization|"
    r"cookie|set[-_ ]cookie|token|bearer|jwt|api[-_ ]?key|secret|"
    r"private[-_ ]key|credential|smtp[-_ ]auth|ftp[-_ ]pass|"
    r"session[-_ ](?:id|identifier))\b(\s*[:=]\s*)([^\s,;]+)"
)
_HEADER_SECRET = re.compile(
    r"(?i)\b(authorization|proxy[-_ ]authorization|cookie|set[-_ ]cookie)"
    r"(\s*:\s*)[^\r\n;]+"
)
_AUTH_SCHEME = re.compile(
    r"(?i)\b(Basic|Bearer|Digest|Negotiate)\s+"
    r"(?=[A-Za-z0-9._~+/=-]{8,}\b)(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])"
    r"[A-Za-z0-9._~+/=-]+"
)
_PROTOCOL_SECRET = re.compile(
    r"(?i)\b((?:FTP\s+)?PASS|AUTH\s+(?:LOGIN|PLAIN|CRAM-MD5))\s+\S+"
)
_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
    r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    re.DOTALL,
)


def redact_sensitive(value: Any) -> Any:
    """Recursively redact values whose complete key is sensitive."""
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _sensitive_key(key):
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
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(value: str) -> str:
    """Redact labelled credentials in diagnostics and free-text evidence."""
    value = _PEM_PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", value)
    value = _HEADER_SECRET.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}", value
    )
    value = _LABELLED_SECRET.sub(lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}", value)
    value = _AUTH_SCHEME.sub(lambda match: f"{match.group(1)} {REDACTED}", value)
    return _PROTOCOL_SECRET.sub(lambda match: f"{match.group(1)} {REDACTED}", value)


def _sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[-_\s]+", "-", key.strip().lower())
    return normalized in _SENSITIVE_KEYS or normalized.endswith(_SENSITIVE_SUFFIXES)
