"""Unit tests for TLS service selection and security findings."""

import unittest

from gandiva.detections.tls import (
    detect_tls_findings,
    discover_tls_endpoints,
)
from gandiva.models.tls import TlsEvidence


def evidence(**overrides: object) -> TlsEvidence:
    """Build representative strong, trusted TLS evidence."""
    values: dict[str, object] = {
        "target": "192.0.2.10",
        "hostname": "example.test",
        "port": 443,
        "certificate_subject": "commonName=example.test",
        "certificate_issuer": "commonName=Example CA",
        "certificate_serial_number": "01",
        "certificate_not_before": "2026-01-01T00:00:00+00:00",
        "certificate_not_after": "2027-01-01T00:00:00+00:00",
        "certificate_days_remaining": 120,
        "certificate_self_signed": False,
        "certificate_trusted": True,
        "hostname_matches": True,
        "negotiated_tls_version": "TLSv1.3",
        "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
        "supported_tls_versions": ("TLSv1.2", "TLSv1.3"),
        "supported_ciphers": ("TLS_AES_256_GCM_SHA384",),
        "error": None,
    }
    values.update(overrides)
    return TlsEvidence(**values)  # type: ignore[arg-type]


def finding(assessment: TlsEvidence, finding_id: str) -> dict[str, object] | None:
    """Return one matching finding if present."""
    return next(
        (
            item
            for item in detect_tls_findings([assessment])
            if item["finding_id"] == finding_id
        ),
        None,
    )


class TlsDetectionTests(unittest.TestCase):
    """Verify precise TLS rule behavior."""

    def test_valid_certificate_and_strong_tls_have_no_findings(self) -> None:
        self.assertEqual(detect_tls_findings([evidence()]), [])

    def test_expired_certificate(self) -> None:
        match = finding(
            evidence(certificate_days_remaining=-2), "GDV-TLS-001"
        )
        self.assertEqual(match["severity"], "high")  # type: ignore[index]

    def test_untrusted_certificate_not_called_self_signed(self) -> None:
        match = finding(
            evidence(
                certificate_trusted=False,
                certificate_self_signed=None,
                error="unable to get local issuer certificate",
            ),
            "GDV-TLS-002",
        )
        self.assertEqual(match["title"], "TLS certificate is not trusted")  # type: ignore[index]
        self.assertNotIn("Self-signed", str(match["title"]))  # type: ignore[index]

    def test_determinable_self_signed_certificate(self) -> None:
        match = finding(
            evidence(
                certificate_trusted=False,
                certificate_self_signed=True,
                error="self-signed certificate",
            ),
            "GDV-TLS-002",
        )
        self.assertEqual(match["title"], "Self-signed TLS certificate")  # type: ignore[index]

    def test_hostname_mismatch(self) -> None:
        match = finding(evidence(hostname_matches=False), "GDV-TLS-003")
        self.assertEqual(match["severity"], "high")  # type: ignore[index]

    def test_tls_10_support(self) -> None:
        match = finding(
            evidence(supported_tls_versions=("TLSv1.0", "TLSv1.2")),
            "GDV-TLS-004",
        )
        self.assertEqual(match["severity"], "high")  # type: ignore[index]

    def test_tls_11_support(self) -> None:
        match = finding(
            evidence(supported_tls_versions=("TLSv1.1", "TLSv1.2")),
            "GDV-TLS-005",
        )
        self.assertEqual(match["severity"], "medium")  # type: ignore[index]

    def test_weak_cipher_detection(self) -> None:
        match = finding(
            evidence(supported_ciphers=("DES-CBC3-SHA", "AES256-GCM-SHA384")),
            "GDV-TLS-006",
        )
        self.assertIn("DES-CBC3-SHA", str(match["evidence"]))  # type: ignore[index]

    def test_strong_cipher_not_flagged(self) -> None:
        self.assertIsNone(finding(evidence(), "GDV-TLS-006"))

    def test_certificate_expires_within_threshold(self) -> None:
        match = finding(
            evidence(certificate_days_remaining=14), "GDV-TLS-007"
        )
        self.assertEqual(match["severity"], "medium")  # type: ignore[index]

    def test_long_valid_certificate_not_flagged(self) -> None:
        self.assertIsNone(
            finding(evidence(certificate_days_remaining=31), "GDV-TLS-007")
        )

    def test_expiry_threshold_is_configurable(self) -> None:
        findings = detect_tls_findings(
            [evidence(certificate_days_remaining=45)], expiry_warning_days=60
        )
        self.assertIn("GDV-TLS-007", {item["finding_id"] for item in findings})

    def test_tls_service_selection(self) -> None:
        scan = {
            "scan_target": "example.test",
            "hosts": [
                {
                    "target_address": "192.0.2.10",
                    "services": [
                        {
                            "protocol": "tcp",
                            "port_number": 9443,
                            "port_state": "open",
                            "service_name": "ssl/http",
                        }
                    ],
                }
            ],
        }
        endpoint = discover_tls_endpoints(scan)[0]
        self.assertEqual(
            (endpoint.target, endpoint.hostname, endpoint.port),
            ("192.0.2.10", "example.test", 9443),
        )


if __name__ == "__main__":
    unittest.main()
