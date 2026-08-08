"""Read-only metadata checks for HTTP management APIs."""

import http.client
import json
import ssl
from typing import Any

from gandiva.models.network_checks import NetworkCheckEvidence

MAX_API_RESPONSE = 64 * 1024


class HttpMetadataCheck:
    """Base checker restricted to bounded GET requests."""

    check_type = ""
    protocol_name = "http"

    def request(self, target: str, port: int, path: str, timeout: float, tls: bool) -> tuple[int, dict[str, str], bytes]:
        connection_class = http.client.HTTPSConnection if tls else http.client.HTTPConnection
        kwargs: dict[str, Any] = {"timeout": timeout}
        if tls:
            kwargs["context"] = ssl.create_default_context()
        connection = connection_class(target, port, **kwargs)
        try:
            connection.request("GET", path, headers={"User-Agent": "Project-Gandiva/2.0-dev", "Accept": "application/json", "Connection": "close"})
            response = connection.getresponse()
            headers = {name.lower(): value for name, value in response.getheaders()}
            return response.status, headers, response.read(MAX_API_RESPONSE + 1)[:MAX_API_RESPONSE]
        finally:
            connection.close()

    @staticmethod
    def decoded(body: bytes) -> dict[str, Any]:
        try:
            value = json.loads(body.decode("utf-8", errors="replace"))
            return value if isinstance(value, dict) else {}
        except (ValueError, UnicodeError):
            return {}


class ElasticsearchCheck(HttpMetadataCheck):
    check_type = "elasticsearch_unrestricted"

    def run(self, target: str, port: int, timeout: float, tls: bool = False) -> NetworkCheckEvidence:
        status, headers, body = self.request(target, port, "/", timeout, tls)
        data = self.decoded(body)
        version = data.get("version", {})
        valid = status == 200 and isinstance(version, dict) and bool(version.get("number")) and data.get("tagline") == "You Know, for Search"
        return _http_evidence(target, port, self.check_type, valid,
            "Unauthenticated Elasticsearch root metadata returned a product/version signature." if valid else "No conclusive unrestricted Elasticsearch metadata response.",
            {"product": headers.get("x-elastic-product", ""), "version_present": bool(version.get("number"))})


class DockerCheck(HttpMetadataCheck):
    check_type = "docker_remote_api"

    def run(self, target: str, port: int, timeout: float, tls: bool = False) -> NetworkCheckEvidence:
        ping_status, _headers, ping_body = self.request(target, port, "/_ping", timeout, tls)
        version_status, _headers, version_body = self.request(target, port, "/version", timeout, tls)
        data = self.decoded(version_body)
        valid = ping_status == 200 and ping_body.strip() == b"OK" and version_status == 200 and bool(data.get("ApiVersion"))
        return _http_evidence(target, port, self.check_type, valid,
            "Unauthenticated Docker _ping and version metadata endpoints responded." if valid else "Docker management API access was not conclusively confirmed.",
            {"api_version_present": bool(data.get("ApiVersion"))})


class KubernetesCheck(HttpMetadataCheck):
    check_type = "kubernetes_api"

    def run(self, target: str, port: int, timeout: float, tls: bool = True) -> NetworkCheckEvidence:
        status, _headers, body = self.request(target, port, "/version", timeout, tls)
        data = self.decoded(body)
        valid = status == 200 and bool(data.get("gitVersion")) and "major" in data and "minor" in data
        return _http_evidence(target, port, self.check_type, valid,
            "Kubernetes version metadata was anonymously accessible; administrative capability was not tested." if valid else "Kubernetes API exposure was not conclusively confirmed.",
            {"version_present": bool(data.get("gitVersion"))})


def _http_evidence(target: str, port: int, check_type: str, valid: bool, summary: str, metadata: dict[str, Any]) -> NetworkCheckEvidence:
    return NetworkCheckEvidence(target, port, "tcp", check_type, True,
        authenticated=False if valid else None, anonymous_access=valid,
        capability_confirmed=valid, response_summary=summary,
        confidence="confirmed" if valid else "unknown", metadata=metadata)
