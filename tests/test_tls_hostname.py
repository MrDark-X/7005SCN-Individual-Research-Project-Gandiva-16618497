"""Python 3.12-compatible TLS hostname assessment regressions."""

import inspect
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from gandiva.core.scanner import discover_target
from gandiva.integrations import tls_client
from gandiva.integrations.tls_client import (
    TlsClient,
    _Handshake,
    _certificate_identity_matches,
)
from gandiva.models.http import HttpResponseEvidence
from gandiva.models.tls import TlsEndpoint


ENDPOINT = TlsEndpoint("192.0.2.10", "example.test", 443)
BASE_CERTIFICATE = {
    "subject": ((("commonName", "example.test"),),),
    "issuer": ((("commonName", "Example CA"),),),
    "serialNumber": "01",
    "notBefore": "Jan  1 00:00:00 2025 GMT",
    "notAfter": "Dec 31 23:59:59 2099 GMT",
}


def verification_error(
    code: int, message: str, text: str | None = None
) -> ssl.SSLCertVerificationError:
    """Build an OpenSSL-style verification exception for a mock handshake."""
    error = ssl.SSLCertVerificationError(1, text or message)
    error.verify_code = code
    error.verify_message = message
    return error


class TlsHostnameCompatibilityTests(unittest.TestCase):
    """Verify SAN-first matching without removed ssl APIs."""

    def test_source_does_not_reference_removed_ssl_api(self) -> None:
        removed_api = "ssl." + "match_" + "hostname"
        self.assertNotIn(removed_api, inspect.getsource(tls_client))

    def test_verified_handshake_enables_context_hostname_validation(self) -> None:
        client = TlsClient()
        context = MagicMock()
        expected = _Handshake(BASE_CERTIFICATE, b"x", "TLSv1.3", "cipher")
        with (
            patch(
                "gandiva.integrations.tls_client.ssl.create_default_context",
                return_value=context,
            ),
            patch.object(client, "_handshake", return_value=expected),
        ):
            result = client._verified_handshake(ENDPOINT)
        self.assertIs(result, expected)
        self.assertIs(context.check_hostname, True)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_dns_san_exact_match(self) -> None:
        certificate = {"subjectAltName": (("DNS", "example.test"),)}
        self.assertTrue(_certificate_identity_matches(certificate, "example.test"))

    def test_dns_san_mismatch(self) -> None:
        certificate = {"subjectAltName": (("DNS", "other.test"),)}
        self.assertFalse(_certificate_identity_matches(certificate, "example.test"))

    def test_valid_leftmost_wildcard(self) -> None:
        certificate = {"subjectAltName": (("DNS", "*.example.com"),)}
        self.assertTrue(
            _certificate_identity_matches(certificate, "host.example.com")
        )

    def test_wildcard_does_not_span_multiple_labels(self) -> None:
        certificate = {"subjectAltName": (("DNS", "*.example.com"),)}
        self.assertFalse(
            _certificate_identity_matches(certificate, "a.b.example.com")
        )

    def test_ip_san_exact_match(self) -> None:
        certificate = {"subjectAltName": (("IP Address", "192.0.2.10"),)}
        self.assertTrue(_certificate_identity_matches(certificate, "192.0.2.10"))

    def test_ip_san_mismatch(self) -> None:
        certificate = {"subjectAltName": (("IP Address", "192.0.2.11"),)}
        self.assertFalse(_certificate_identity_matches(certificate, "192.0.2.10"))

    def test_ip_address_never_uses_dns_wildcard(self) -> None:
        certificate = {
            "subjectAltName": (("DNS", "*.0.2.10"),),
            "subject": ((("commonName", "192.0.2.10"),),),
        }
        self.assertFalse(
            _certificate_identity_matches(certificate, "192.0.2.10")
        )

    def test_dns_san_takes_precedence_over_common_name(self) -> None:
        certificate = {
            "subjectAltName": (("DNS", "other.test"),),
            "subject": ((("commonName", "example.test"),),),
        }
        self.assertFalse(_certificate_identity_matches(certificate, "example.test"))

    def test_common_name_fallback_without_dns_san(self) -> None:
        certificate = {
            "subjectAltName": (("IP Address", "192.0.2.10"),),
            "subject": ((("commonName", "example.test"),),),
        }
        self.assertTrue(_certificate_identity_matches(certificate, "example.test"))

    def test_unparseable_identity_is_unknown(self) -> None:
        certificate = {"subjectAltName": "not-a-parsed-san"}
        self.assertIsNone(_certificate_identity_matches(certificate, "example.test"))

    def test_chain_failure_does_not_imply_hostname_mismatch(self) -> None:
        client = TlsClient()
        chain_error = verification_error(
            20, "unable to get local issuer certificate", "unknown issuer"
        )
        certificate_without_identity = {**BASE_CERTIFICATE, "subject": ()}
        handshake = _Handshake(
            certificate_without_identity, b"x", "TLSv1.2", "cipher"
        )
        with (
            patch.object(client, "_verified_handshake", side_effect=chain_error),
            patch.object(client, "_unverified_handshake", return_value=handshake),
            patch.object(client, "_probe_version", return_value=False),
            patch.object(client, "_probe_cipher", return_value=""),
        ):
            result = client.assess(ENDPOINT)
        self.assertIsNone(result.hostname_matches)
        self.assertFalse(result.certificate_trusted)
        self.assertIsNone(result.certificate_self_signed)
        self.assertEqual(result.certificate_verify_code, 20)
        self.assertEqual(
            result.certificate_verify_message,
            "unable to get local issuer certificate",
        )
        self.assertEqual(result.certificate_verification_error, "unknown issuer")

    def test_explicit_hostname_verification_error_is_mismatch(self) -> None:
        client = TlsClient()
        mismatch = verification_error(
            62,
            "hostname mismatch",
            "certificate is not valid for 'example.test'",
        )
        handshake = _Handshake(BASE_CERTIFICATE, b"x", "TLSv1.2", "cipher")
        with (
            patch.object(client, "_verified_handshake", side_effect=mismatch),
            patch.object(client, "_unverified_handshake", return_value=handshake),
            patch.object(client, "_probe_version", return_value=False),
            patch.object(client, "_probe_cipher", return_value=""),
        ):
            result = client.assess(ENDPOINT)
        self.assertFalse(result.hostname_matches)
        self.assertEqual(result.certificate_verify_code, 62)

    def test_hostname_assessment_exception_is_non_fatal(self) -> None:
        client = TlsClient()
        chain_error = verification_error(20, "unable to get local issuer")
        handshake = _Handshake(
            {**BASE_CERTIFICATE, "subjectAltName": (("DNS", "example.test"),)},
            b"x",
            "TLSv1.2",
            "cipher",
        )
        with (
            patch.object(client, "_verified_handshake", side_effect=chain_error),
            patch.object(client, "_unverified_handshake", return_value=handshake),
            patch.object(client, "_probe_version", return_value=False),
            patch.object(client, "_probe_cipher", return_value=""),
            patch(
                "gandiva.integrations.tls_client._certificate_identity_matches",
                side_effect=RuntimeError("identity parser failed"),
            ),
        ):
            result = client.assess(ENDPOINT)
        self.assertIsNone(result.hostname_matches)
        self.assertIn("identity parser failed", result.error or "")
        self.assertEqual(result.negotiated_tls_version, "TLSv1.2")

    def test_scanner_survives_hostname_assessment_failure(self) -> None:
        nmap_xml = """<nmaprun><host><status state="up"/>
        <address addr="192.0.2.10" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="443"><state state="open"/>
        <service name="https"/></port></ports></host></nmaprun>"""
        chain_error = verification_error(20, "unable to get local issuer")
        handshake = _Handshake(
            {**BASE_CERTIFICATE, "subjectAltName": (("DNS", "example.test"),)},
            b"x",
            "TLSv1.2",
            "cipher",
        )
        http_failure = HttpResponseEvidence(
            target="example.test",
            url="https://example.test:443/",
            port=443,
            scheme="https",
            status_code=None,
            response_headers={},
            final_url="https://example.test:443/",
            response_length=0,
            server_header="",
            content_type="",
            error="certificate verification failed",
            certificate_error=True,
        )
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "gandiva.core.scanner.NmapRunner.run", return_value=nmap_xml
            ),
            patch(
                "gandiva.core.scanner.HttpClient.assess",
                return_value=http_failure,
            ),
            patch.object(
                TlsClient, "_verified_handshake", side_effect=chain_error
            ),
            patch.object(
                TlsClient, "_unverified_handshake", return_value=handshake
            ),
            patch.object(TlsClient, "_probe_version", return_value=False),
            patch.object(TlsClient, "_probe_cipher", return_value=""),
            patch(
                "gandiva.integrations.tls_client._certificate_identity_matches",
                side_effect=RuntimeError("comparison failed"),
            ),
        ):
            result = discover_target(
                "example.test", output_dir=Path(directory), timeout=1
            )
            json.dumps(result)
        self.assertIn("tls_assessments", result)
        self.assertIn(
            "comparison failed", result["tls_assessments"][0]["error"]
        )


if __name__ == "__main__":
    unittest.main()
