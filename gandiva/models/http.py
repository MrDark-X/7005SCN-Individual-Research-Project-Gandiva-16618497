"""Structured evidence collected from an HTTP endpoint."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class CookieEvidence:
    """Cookie attributes retained without its sensitive value."""

    name: str
    secure: bool
    httponly: bool
    deletion: bool
    likely_session: bool


@dataclass(frozen=True, slots=True)
class WebEndpoint:
    """An HTTP endpoint inferred from an open Nmap service."""

    target: str
    port: int
    scheme: str


@dataclass(frozen=True, slots=True)
class HttpResponseEvidence:
    """HTTP response metadata and non-fatal collection errors."""

    target: str
    url: str
    port: int
    scheme: str
    status_code: int | None
    response_headers: dict[str, str]
    final_url: str
    response_length: int
    server_header: str
    content_type: str
    error: str | None = None
    certificate_error: bool = False
    tls_verification_bypassed: bool = False
    tls_verification_error: str | None = None
    trace_status_code: int | None = None
    trace_request_reflected: bool = False
    cors_test_origin: str = ""
    cors_allow_origin: str = ""
    cors_allow_credentials: bool = False
    cookies: tuple[CookieEvidence, ...] = ()
    response_body: str = field(default="", repr=False, compare=False)

    @property
    def available(self) -> bool:
        """Return whether an HTTP response was received."""
        return self.status_code is not None

    def to_dict(self) -> dict[str, Any]:
        """Return serialisable evidence without duplicating response content."""
        result = asdict(self)
        result.pop("response_body")
        result["cookies"] = [asdict(cookie) for cookie in self.cookies]
        return result
