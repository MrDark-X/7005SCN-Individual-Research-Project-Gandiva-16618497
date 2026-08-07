"""Bounded HTTP communication for Nmap-discovered web services."""

from dataclasses import dataclass, replace
import http.client
import logging
import socket
import ssl
from urllib.parse import urljoin, urlsplit

from gandiva.models.http import HttpResponseEvidence

LOGGER = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "Project-Gandiva/0.3"
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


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
                headers = {name.lower(): value for name, value in response.getheaders()}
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
                return HttpResponseEvidence(
                    target=target,
                    url=initial_url,
                    port=port,
                    scheme=scheme,
                    status_code=response.status,
                    response_headers=headers,
                    final_url=current_url,
                    response_length=length,
                    server_header=headers.get("server", ""),
                    content_type=content_type,
                    response_body=body,
                )
            finally:
                connection.close()

        raise http.client.HTTPException("Maximum redirect count exceeded.")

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
