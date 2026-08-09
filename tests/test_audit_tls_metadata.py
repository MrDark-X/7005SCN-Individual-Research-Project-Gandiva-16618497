"""Regression tests for real DER certificate metadata extraction."""

from datetime import datetime, timedelta, timezone
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from gandiva.integrations.tls_client import _certificate_fields


class TlsCertificateMetadataAuditTests(unittest.TestCase):
    def test_der_extracts_real_rsa_key_size_and_signature_algorithm(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "audit.test")])
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        der = certificate.public_bytes(serialization.Encoding.DER)
        fields = _certificate_fields({}, der)
        self.assertEqual(fields["public_key_algorithm"], "RSA")
        self.assertEqual(fields["public_key_bits"], 1024)
        self.assertIn("sha256", fields["signature_algorithm"].lower())

    def test_unparseable_der_leaves_properties_unknown(self) -> None:
        fields = _certificate_fields({}, b"not-a-certificate")
        self.assertEqual(fields["public_key_algorithm"], "")
        self.assertIsNone(fields["public_key_bits"])
        self.assertEqual(fields["signature_algorithm"], "")


if __name__ == "__main__":
    unittest.main()
