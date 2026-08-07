"""Mocked tests for TLS evidence collection failures and metadata."""

import ssl
import unittest
from unittest.mock import patch

from gandiva.integrations.tls_client import TlsClient, _Handshake
from gandiva.models.tls import TlsEndpoint


ENDPOINT = TlsEndpoint("192.0.2.10", "example.test", 443)
VALID_CERTIFICATE = {
    "subject": ((("commonName", "example.test"),),),
    "issuer": ((("commonName", "Example CA"),),),
    "serialNumber": "01AB",
    "notBefore": "Jan  1 00:00:00 2025 GMT",
    "notAfter": "Dec 31 23:59:59 2099 GMT",
    "subjectAltName": (("DNS", "example.test"),),
}


class TlsClientTests(unittest.TestCase):
    """Verify TLS integration returns evidence instead of raising."""

    def test_valid_certificate_evidence(self) -> None:
        client = TlsClient()
        handshake = _Handshake(
            VALID_CERTIFICATE, b"certificate", "TLSv1.3", "TLS_AES_256_GCM_SHA384"
        )
        with (
            patch.object(client, "_verified_handshake", return_value=handshake),
            patch.object(
                client,
                "_probe_version",
                side_effect=lambda _endpoint, version: version
                in {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3},
            ),
            patch.object(client, "_probe_cipher", return_value=""),
        ):
            result = client.assess(ENDPOINT)
        self.assertTrue(result.certificate_trusted)
        self.assertTrue(result.hostname_matches)
        self.assertEqual(result.certificate_serial_number, "01AB")
        self.assertEqual(result.negotiated_tls_version, "TLSv1.3")

    def test_connection_failure_is_handled(self) -> None:
        client = TlsClient()
        with patch.object(
            client, "_verified_handshake", side_effect=ConnectionRefusedError("refused")
        ):
            result = client.assess(ENDPOINT)
        self.assertIn("refused", result.error or "")
        self.assertIsNone(result.certificate_trusted)

    def test_malformed_certificate_is_handled(self) -> None:
        client = TlsClient()
        malformed = _Handshake(
            {"notAfter": "not a certificate date"}, b"", "TLSv1.2", "AES256-SHA"
        )
        with patch.object(client, "_verified_handshake", return_value=malformed):
            result = client.assess(ENDPOINT)
        self.assertIn("Malformed TLS certificate", result.error or "")
        self.assertEqual(result.negotiated_tls_version, "TLSv1.2")


if __name__ == "__main__":
    unittest.main()
