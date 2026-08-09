"""Unit tests for HTTP communication without external network access."""

import ssl
import unittest
from unittest.mock import MagicMock, patch

from gandiva.integrations.http_client import HttpClient, HttpClientConfig, _evidence_url
from gandiva.main import build_parser
from gandiva.models.http import HttpResponseEvidence


class HttpClientTests(unittest.TestCase):
    """Verify response collection and clean communication failures."""

    @patch("gandiva.integrations.http_client.http.client.HTTPConnection")
    def test_collects_structured_http_response(self, connection_class: MagicMock) -> None:
        response = MagicMock()
        response.status = 200
        response.getheaders.return_value = [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Length", "13"),
            ("Server", "nginx/1.24.0"),
            ("Set-Cookie", "sessionid=planted-cookie-secret; SameSite=None; HttpOnly"),
            ("Authorization", "Bearer planted-authorization-secret"),
            ("Proxy-Authorization", "Basic planted-proxy-secret"),
            ("Location", "/next?token=planted-location-secret"),
        ]
        response.read.return_value = b"<h1>Hello</h1>"
        connection = connection_class.return_value
        connection.getresponse.return_value = response
        connection.sock = MagicMock()

        client = HttpClient(
            HttpClientConfig(
                connection_timeout=2,
                read_timeout=4,
                follow_redirects=False,
                user_agent="Gandiva-Test/1.0",
            )
        )
        evidence = client.assess("example.test", 80, "http")

        self.assertEqual(connection_class.call_count, 4)
        connection_class.assert_any_call("example.test", 80, timeout=2)
        connection.sock.settimeout.assert_called_once_with(4)
        request_headers = connection.request.call_args_list[0].kwargs["headers"]
        self.assertEqual(request_headers["User-Agent"], "Gandiva-Test/1.0")
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(evidence.server_header, "nginx/1.24.0")
        self.assertEqual(evidence.response_length, 13)
        self.assertNotIn("response_body", evidence.to_dict())
        serialized = str(evidence.to_dict())
        for secret in ("planted-cookie-secret", "planted-authorization-secret", "planted-proxy-secret"):
            self.assertNotIn(secret, serialized)
        self.assertNotIn("planted-location-secret", serialized)
        self.assertEqual(evidence.response_headers["location"], "/next")
        self.assertEqual(evidence.cookies[0].name, "sessionid")
        self.assertEqual(evidence.cookies[0].samesite, "none")
        methods = [call.args[0] for call in connection.request.call_args_list]
        self.assertEqual(methods, ["GET", "TRACE", "GET", "OPTIONS"])
        self.assertEqual(
            connection.request.call_args_list[2].kwargs["headers"]["Origin"],
            "https://gandiva.invalid",
        )
        self.assertNotIn("PUT", methods)
        self.assertNotIn("DELETE", methods)

    def test_redirect_evidence_discards_query_credentials(self) -> None:
        value = _evidence_url("https://user:secret@example.test:443/login?token=planted#fragment")
        self.assertEqual(value, "https://example.test:443/login")

    @patch(
        "gandiva.integrations.http_client.http.client.HTTPConnection",
        side_effect=ConnectionRefusedError("refused"),
    )
    def test_connection_failure_is_recorded(self, _connection: MagicMock) -> None:
        evidence = HttpClient().assess("example.test", 80, "http")
        self.assertIsNone(evidence.status_code)
        self.assertIn("refused", evidence.error or "")
        self.assertFalse(evidence.certificate_error)

    @patch(
        "gandiva.integrations.http_client.http.client.HTTPSConnection",
        side_effect=ssl.SSLCertVerificationError("certificate verify failed"),
    )
    def test_certificate_failure_is_recorded(self, _connection: MagicMock) -> None:
        evidence = HttpClient().assess("example.test", 443, "https")
        self.assertIsNone(evidence.status_code)
        self.assertTrue(evidence.certificate_error)
        self.assertIn("certificate verification failed", evidence.error or "")
        self.assertFalse(evidence.tls_verification_bypassed)

    def test_allow_untrusted_tls_defaults_false(self) -> None:
        self.assertFalse(HttpClientConfig().allow_untrusted_tls)
        args = build_parser().parse_args(["example.test"])
        self.assertFalse(args.allow_untrusted_tls)

    def test_untrusted_https_normally_stops_http_inspection(self) -> None:
        client = HttpClient()
        failure = ssl.SSLCertVerificationError("untrusted")
        with patch.object(client, "_request", side_effect=failure) as request:
            evidence = client.assess("example.test", 443, "https")
        self.assertEqual(request.call_count, 1)
        self.assertIsNone(evidence.status_code)
        self.assertFalse(evidence.tls_verification_bypassed)

    def test_explicit_untrusted_tls_bypass_collects_http_and_keeps_error(self) -> None:
        client = HttpClient(HttpClientConfig(allow_untrusted_tls=True))
        failure = ssl.SSLCertVerificationError("untrusted")
        successful = HttpResponseEvidence(
            target="example.test",
            url="https://example.test:443/",
            port=443,
            scheme="https",
            status_code=200,
            response_headers={},
            final_url="https://example.test:443/",
            response_length=0,
            server_header="",
            content_type="text/html",
        )
        with patch.object(
            client, "_request", side_effect=[failure, successful]
        ) as request:
            evidence = client.assess("example.test", 443, "https")
        self.assertEqual(request.call_count, 2)
        self.assertEqual(evidence.status_code, 200)
        self.assertTrue(evidence.tls_verification_bypassed)
        self.assertTrue(evidence.certificate_error)
        self.assertIn("untrusted", evidence.tls_verification_error or "")
        self.assertIn("untrusted", evidence.error or "")
        self.assertTrue(request.call_args.kwargs["verify_tls"] is False)


if __name__ == "__main__":
    unittest.main()
