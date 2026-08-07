"""Unit tests for HTTP service selection and web detections."""

import unittest

from gandiva.detections.web import (
    detect_web_findings,
    discover_web_endpoints,
)
from gandiva.models.http import HttpResponseEvidence


SECURITY_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
}


def response(
    *,
    scheme: str = "https",
    port: int = 443,
    headers: dict[str, str] | None = None,
    body: str = "<html><title>Home</title></html>",
    target: str = "example.test",
) -> HttpResponseEvidence:
    """Build successful response evidence for a rule test."""
    supplied_headers = dict(SECURITY_HEADERS if headers is None else headers)
    server = supplied_headers.get("server", "")
    return HttpResponseEvidence(
        target=target,
        url=f"{scheme}://{target}:{port}/",
        port=port,
        scheme=scheme,
        status_code=200,
        response_headers=supplied_headers,
        final_url=f"{scheme}://{target}:{port}/",
        response_length=len(body.encode()),
        server_header=server,
        content_type="text/html",
        response_body=body,
    )


def ids(assessments: list[HttpResponseEvidence]) -> list[str]:
    """Return finding identifiers for supplied evidence."""
    return [
        str(finding["finding_id"])
        for finding in detect_web_findings(assessments)
    ]


def parsed_service(port: int, name: str) -> dict[str, object]:
    """Build a parsed Nmap result with one open service."""
    service = {
        "protocol": "tcp",
        "port_number": port,
        "port_state": "open",
        "service_name": name,
    }
    return {
        "scan_target": "example.test",
        "hosts": [
            {
                "target_address": "192.0.2.10",
                "hostname": "",
                "host_status": "up",
                "services": [service],
            }
        ],
    }


class WebDetectionTests(unittest.TestCase):
    """Verify web endpoint selection and conservative HTTP rules."""

    def test_http_service_detection(self) -> None:
        endpoint = discover_web_endpoints(parsed_service(8080, "unknown"))[0]
        self.assertEqual((endpoint.port, endpoint.scheme), (8080, "http"))

    def test_https_service_detection(self) -> None:
        endpoint = discover_web_endpoints(parsed_service(9443, "https-alt"))[0]
        self.assertEqual((endpoint.port, endpoint.scheme), (9443, "https"))

    def test_missing_hsts(self) -> None:
        headers = dict(SECURITY_HEADERS)
        headers.pop("strict-transport-security")
        self.assertIn("GDV-WEB-002", ids([response(headers=headers)]))

    def test_hsts_present(self) -> None:
        self.assertNotIn("GDV-WEB-002", ids([response()]))

    def test_missing_csp(self) -> None:
        headers = dict(SECURITY_HEADERS)
        headers.pop("content-security-policy")
        self.assertIn("GDV-WEB-003", ids([response(headers=headers)]))

    def test_missing_x_frame_options(self) -> None:
        headers = dict(SECURITY_HEADERS)
        headers.pop("x-frame-options")
        self.assertIn("GDV-WEB-004", ids([response(headers=headers)]))

    def test_missing_x_content_type_options(self) -> None:
        headers = dict(SECURITY_HEADERS)
        headers.pop("x-content-type-options")
        findings = detect_web_findings([response(headers=headers)])
        match = next(item for item in findings if item["finding_id"] == "GDV-WEB-005")
        self.assertEqual(match["severity"], "low")

    def test_exposed_server_version(self) -> None:
        headers = {**SECURITY_HEADERS, "server": "Apache/2.4.58 (Ubuntu)"}
        self.assertIn("GDV-WEB-006", ids([response(headers=headers)]))

    def test_generic_server_header_not_flagged(self) -> None:
        headers = {**SECURITY_HEADERS, "server": "cloudflare"}
        self.assertNotIn("GDV-WEB-006", ids([response(headers=headers)]))

    def test_directory_listing_positive(self) -> None:
        body = (
            "<html><title>Index of /downloads/</title>"
            '<a href="../">Parent Directory</a><a href="file.txt">file.txt</a></html>'
        )
        self.assertIn("GDV-WEB-008", ids([response(body=body)]))

    def test_directory_listing_negative(self) -> None:
        body = "<html><title>Index of articles</title><p>Parent Directory guide</p></html>"
        self.assertNotIn("GDV-WEB-008", ids([response(body=body)]))

    def test_http_plus_https_does_not_report_http_without_https(self) -> None:
        assessments = [
            response(scheme="http", port=80),
            response(scheme="https", port=443),
        ]
        self.assertNotIn("GDV-WEB-001", ids(assessments))

    def test_http_without_https_reports_finding(self) -> None:
        findings = detect_web_findings([response(scheme="http", port=80)])
        match = next(item for item in findings if item["finding_id"] == "GDV-WEB-001")
        self.assertEqual(match["severity"], "medium")
        self.assertIn("no HTTPS service", str(match["evidence"]))

    def test_failed_response_produces_no_web_findings(self) -> None:
        failed = HttpResponseEvidence(
            target="example.test",
            url="http://example.test:80/",
            port=80,
            scheme="http",
            status_code=None,
            response_headers={},
            final_url="http://example.test:80/",
            response_length=0,
            server_header="",
            content_type="",
            error="connection refused",
        )
        self.assertEqual(detect_web_findings([failed]), [])


if __name__ == "__main__":
    unittest.main()
