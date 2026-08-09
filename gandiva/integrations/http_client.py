"""Bounded HTTP communication for Nmap-discovered web services."""

from dataclasses import dataclass, replace
import http.client
import logging
import re
import socket
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

from gandiva.models.http import CookieEvidence, HttpResponseEvidence

LOGGER = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "Project-Gandiva/0.3"
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
CORS_TEST_ORIGIN = "https://gandiva.invalid"
_SENSITIVE_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization"}


@dataclass(frozen=True, slots=True)
class HttpClientConfig:
    """Runtime controls for HTTP evidence collection."""

    connection_timeout: float = 5.0
    read_timeout: float = 10.0
    follow_redirects: bool = True
    user_agent: str = DEFAULT_USER_AGENT
    allow_untrusted_tls: bool = False

    def validate(self) -> None:
        """Validate configuration before network activity."""
        if self.connection_timeout <= 0:
            raise ValueError("HTTP connection timeout must be greater than zero.")
        if self.read_timeout <= 0:
            raise ValueError("HTTP read timeout must be greater than zero.")
        if not self.user_agent.strip():
            raise ValueError("HTTP user agent must not be empty.")


class HttpClient:
    """Collect response evidence without weakening TLS verification."""

    def __init__(self, config: HttpClientConfig | None = None) -> None:
        self.config = config or HttpClientConfig()
        self.config.validate()

    def assess(
        self, target: str, port: int, scheme: str
    ) -> HttpResponseEvidence:
        """Request an endpoint and return evidence even when collection fails."""
        scheme = scheme.lower()
        url = f"{scheme}://{target}:{port}/"
        try:
            return self._request(target, port, scheme, url)
        except ssl.SSLCertVerificationError as exc:
            verification_error = f"TLS certificate verification failed: {exc}"
            LOGGER.warning("%s: %s", url, verification_error)
            if self.config.allow_untrusted_tls and scheme == "https":
                LOGGER.warning(
                    "Retrying %s without certificate verification by explicit request",
                    url,
                )
                try:
                    evidence = self._request(
                        target, port, scheme, url, verify_tls=False
                    )
                    return replace(
                        evidence,
                        error=verification_error,
                        certificate_error=True,
                        tls_verification_bypassed=True,
                        tls_verification_error=verification_error,
                    )
                except (socket.timeout, TimeoutError, OSError, ssl.SSLError, http.client.HTTPException) as retry_exc:
                    return self._error_evidence(
                        target,
                        port,
                        scheme,
                        url,
                        f"Unverified HTTP retry failed: {retry_exc}",
                        certificate_error=True,
                        tls_verification_bypassed=True,
                        tls_verification_error=verification_error,
                    )
            return self._error_evidence(
                target, port, scheme, url, verification_error,
                certificate_error=True,
                tls_verification_error=verification_error,
            )
        except (socket.timeout, TimeoutError) as exc:
            LOGGER.warning("HTTP request timed out for %s: %s", url, exc)
            return self._error_evidence(
                target, port, scheme, url, f"HTTP request timed out: {exc}"
            )
        except (OSError, http.client.HTTPException) as exc:
            LOGGER.warning("HTTP request failed for %s: %s", url, exc)
            return self._error_evidence(
                target, port, scheme, url, f"HTTP request failed: {exc}"
            )

    def _request(
        self,
        target: str,
        port: int,
        scheme: str,
        initial_url: str,
        *,
        verify_tls: bool = True,
    ) -> HttpResponseEvidence:
        """Perform a GET request, following only same-endpoint redirects."""
        current_url = initial_url
        for redirect_count in range(MAX_REDIRECTS + 1):
            parsed = urlsplit(current_url)
            connection = self._connection(target, port, scheme, verify_tls=verify_tls)
            try:
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                connection.request(
                    "GET",
                    path,
                    headers={
                        "User-Agent": self.config.user_agent,
                        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                        "Connection": "close",
                    },
                )
                if connection.sock is not None:
                    connection.sock.settimeout(self.config.read_timeout)
                response = connection.getresponse()
                header_items = response.getheaders()
                headers = {name.lower(): value for name, value in header_items}
                cookies = tuple(_cookie_metadata(value) for name, value in header_items if name.lower() == "set-cookie")
                cookies = tuple(cookie for cookie in cookies if cookie is not None)
                body_bytes = response.read(MAX_RESPONSE_BYTES + 1)
                if len(body_bytes) > MAX_RESPONSE_BYTES:
                    body_bytes = body_bytes[:MAX_RESPONSE_BYTES]

                location = headers.get("location")
                if (
                    self.config.follow_redirects
                    and location
                    and response.status in {301, 302, 303, 307, 308}
                    and redirect_count < MAX_REDIRECTS
                ):
                    candidate = urljoin(current_url, location)
                    if self._same_endpoint(candidate, target, port, scheme):
                        current_url = candidate
                        continue

                content_type = headers.get("content-type", "")
                body = _decode_body(body_bytes, content_type)
                length = _response_length(headers, body_bytes)
                trace_status, trace_reflected, cors_origin, cors_credentials, allowed_methods = self._security_probes(
                    target, port, scheme, parsed.path or "/", verify_tls=verify_tls
                )
                safe_headers = {
                    name: ("[REDACTED]" if name in _SENSITIVE_HEADERS else
                           _evidence_url(value) if name == "location" else value)
                    for name, value in headers.items()
                }
                return HttpResponseEvidence(
                    target=target,
                    url=initial_url,
                    port=port,
                    scheme=scheme,
                    status_code=response.status,
                    response_headers=safe_headers,
                    final_url=_evidence_url(current_url),
                    response_length=length,
                    server_header=headers.get("server", ""),
                    content_type=content_type,
                    trace_status_code=trace_status,
                    trace_request_reflected=trace_reflected,
                    cors_test_origin=CORS_TEST_ORIGIN,
                    cors_allow_origin=cors_origin,
                    cors_allow_credentials=cors_credentials,
                    cookies=cookies,
                    referrer_policy=headers.get("referrer-policy", "")[:256],
                    permissions_policy=headers.get("permissions-policy", "")[:512],
                    cross_origin_opener_policy=headers.get("cross-origin-opener-policy", "")[:128],
                    cross_origin_embedder_policy=headers.get("cross-origin-embedder-policy", "")[:128],
                    cross_origin_resource_policy=headers.get("cross-origin-resource-policy", "")[:128],
                    csp_directives=_parse_csp(headers.get("content-security-policy", "")),
                    allowed_methods=allowed_methods,
                    cross_origin_isolation_relevant=_cross_origin_relevant(body, headers),
                    response_body=body,
                )
            finally:
                connection.close()

        raise http.client.HTTPException("Maximum redirect count exceeded.")

    def _security_probes(
        self, target: str, port: int, scheme: str, path: str, *, verify_tls: bool
    ) -> tuple[int | None, bool, str, bool, tuple[str, ...]]:
        """Perform bounded TRACE, CORS, and OPTIONS probes; failures are non-fatal."""
        trace_status: int | None = None
        reflected = False
        cors_origin = ""
        cors_credentials = False
        allowed_methods: tuple[str, ...] = ()
        marker = "Gandiva-Trace-Probe"
        try:
            trace = self._connection(target, port, scheme, verify_tls=verify_tls)
            try:
                trace.request("TRACE", path, headers={"User-Agent": self.config.user_agent, "X-Gandiva-Trace": marker, "Connection": "close"})
                response = trace.getresponse()
                trace_status = response.status
                reflected = marker in response.read(8192).decode("utf-8", errors="ignore")
            finally:
                trace.close()
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError):
            LOGGER.debug("TRACE probe unavailable for %s:%s", target, port)
        try:
            cors = self._connection(target, port, scheme, verify_tls=verify_tls)
            try:
                cors.request("GET", path, headers={"User-Agent": self.config.user_agent, "Origin": CORS_TEST_ORIGIN, "Connection": "close"})
                response = cors.getresponse()
                probe_headers = {name.lower(): value for name, value in response.getheaders()}
                response.read(8192)
                cors_origin = probe_headers.get("access-control-allow-origin", "").strip()
                cors_credentials = probe_headers.get("access-control-allow-credentials", "").strip().lower() == "true"
            finally:
                cors.close()
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError):
            LOGGER.debug("CORS probe unavailable for %s:%s", target, port)
        try:
            options = self._connection(target, port, scheme, verify_tls=verify_tls)
            try:
                options.request("OPTIONS", path, headers={"User-Agent": self.config.user_agent, "Connection": "close"})
                response = options.getresponse()
                probe_headers = {name.lower(): value for name, value in response.getheaders()}
                response.read(8192)
                allowed_methods = _parse_allowed_methods(probe_headers.get("allow", ""))
            finally:
                options.close()
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError):
            LOGGER.debug("OPTIONS probe unavailable for %s:%s", target, port)
        return trace_status, reflected, cors_origin, cors_credentials, allowed_methods

    def _connection(
        self, target: str, port: int, scheme: str, *, verify_tls: bool = True
    ) -> http.client.HTTPConnection:
        """Create a verified HTTPS or plain HTTP connection."""
        if scheme == "https":
            context = ssl.create_default_context()
            if not verify_tls:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(
                target,
                port,
                timeout=self.config.connection_timeout,
                context=context,
            )
        if scheme == "http":
            return http.client.HTTPConnection(
                target, port, timeout=self.config.connection_timeout
            )
        raise ValueError(f"Unsupported HTTP scheme: {scheme!r}.")

    @staticmethod
    def _same_endpoint(url: str, target: str, port: int, scheme: str) -> bool:
        """Prevent redirects from leaving the discovered endpoint."""
        parsed = urlsplit(url)
        try:
            candidate_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        return (
            parsed.scheme.lower() == scheme
            and (parsed.hostname or "").lower() == target.lower()
            and candidate_port == port
        )

    @staticmethod
    def _error_evidence(
        target: str,
        port: int,
        scheme: str,
        url: str,
        error: str,
        *,
        certificate_error: bool = False,
        tls_verification_bypassed: bool = False,
        tls_verification_error: str | None = None,
    ) -> HttpResponseEvidence:
        """Create serialisable evidence for a failed request."""
        return HttpResponseEvidence(
            target=target,
            url=url,
            port=port,
            scheme=scheme,
            status_code=None,
            response_headers={},
            final_url=url,
            response_length=0,
            server_header="",
            content_type="",
            error=error,
            certificate_error=certificate_error,
            tls_verification_bypassed=tls_verification_bypassed,
            tls_verification_error=tls_verification_error,
        )


def _response_length(headers: dict[str, str], body: bytes) -> int:
    """Prefer a valid Content-Length and otherwise use received bytes."""
    try:
        return int(headers.get("content-length", ""))
    except ValueError:
        return len(body)


def _evidence_url(value: str) -> str:
    """Discard URL credentials, query parameters, and fragments from evidence."""
    parsed = urlsplit(value)
    hostname = parsed.hostname or ""
    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        port = ""
    return urlunsplit((parsed.scheme, f"{hostname}{port}", parsed.path or "/", "", ""))


def _decode_body(body: bytes, content_type: str) -> str:
    """Decode response bytes for conservative content inspection."""
    charset = "utf-8"
    for parameter in content_type.split(";")[1:]:
        name, separator, value = parameter.strip().partition("=")
        if separator and name.lower() == "charset" and value:
            charset = value.strip('"')
            break
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _cookie_metadata(header: str) -> CookieEvidence | None:
    """Parse cookie attributes while immediately discarding its value."""
    first, *attributes = header.split(";")
    name, separator, value = first.strip().partition("=")
    if not separator or not name.strip():
        return None
    flags = {item.strip().split("=", 1)[0].lower() for item in attributes}
    attribute_values = {
        key.strip().lower(): value.strip().lower()
        for item in attributes
        for key, separator, value in (item.partition("="),)
        if separator
    }
    lowered = name.strip().lower()
    normalised_attributes = [item.strip().lower().replace(" ", "") for item in attributes]
    deletion = not value or value.lower() in {"deleted", "delete", "null"} or any(
        item.startswith(("max-age=0", "max-age=-", "expires=thu,01jan1970", "expires=wed,31dec1969"))
        for item in normalised_attributes
    )
    session_markers = ("session", "sess", "auth", "token", "jwt")
    likely_session = lowered in {"sid", "jsessionid", "phpsessid"} or any(marker in lowered for marker in session_markers)
    raw_samesite = attribute_values.get("samesite")
    samesite = raw_samesite if raw_samesite in {"strict", "lax", "none"} else None
    return CookieEvidence(name=name.strip()[:128], secure="secure" in flags, httponly="httponly" in flags,
                          deletion=deletion, likely_session=likely_session, samesite=samesite)


def _parse_csp(value: str) -> dict[str, tuple[str, ...]]:
    """Parse a bounded CSP subset into directive/token metadata."""
    if not isinstance(value, str) or not value.strip():
        return {}
    directives: dict[str, tuple[str, ...]] = {}
    for raw in value[:8192].split(";"):
        parts = raw.strip().split()
        if not parts or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*", parts[0]):
            continue
        name = parts[0].lower()
        tokens = tuple(token.lower()[:256] for token in parts[1:] if len(token) <= 256)
        directives.setdefault(name, tokens)
    return directives


def _parse_allowed_methods(value: str) -> tuple[str, ...]:
    """Return normalized method names only when the entire Allow value is valid."""
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        return ()
    methods = []
    for raw in value.split(","):
        method = raw.strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9!#$%&'*+.^_`|~-]*", method):
            return ()
        if method not in methods:
            methods.append(method)
    return tuple(methods)


def _cross_origin_relevant(body: str, headers: dict[str, str]) -> bool:
    """Conservatively identify an observed cross-origin-isolation context."""
    if any(name in headers for name in (
        "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy"
    )):
        return True
    sample = body[:MAX_RESPONSE_BYTES].lower()
    return "sharedarraybuffer" in sample or "crossoriginisolated" in sample
