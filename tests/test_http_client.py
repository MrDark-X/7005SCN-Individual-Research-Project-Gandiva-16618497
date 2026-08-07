"""Unit tests for HTTP communication without external network access."""

import ssl
import unittest
from unittest.mock import MagicMock, patch

from gandiva.integrations.http_client import HttpClient, HttpClientConfig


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

        connection_class.assert_called_once_with("example.test", 80, timeout=2)
        connection.sock.settimeout.assert_called_once_with(4)
        request_headers = connection.request.call_args.kwargs["headers"]
        self.assertEqual(request_headers["User-Agent"], "Gandiva-Test/1.0")
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(evidence.server_header, "nginx/1.24.0")
        self.assertEqual(evidence.response_length, 13)
        self.assertNotIn("response_body", evidence.to_dict())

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


if __name__ == "__main__":
    unittest.main()
