"""V2-C TLS evidence and detection tests."""

import unittest

from gandiva.detections.tls import detect_tls_findings
from gandiva.integrations.tls_client import _chain_incomplete, _forward_secrecy
from gandiva.models.tls import TlsEvidence


def evidence(**values):
    base = dict(target="192.0.2.1", hostname="host.test", port=443)
    base.update(values)
    return TlsEvidence(**base)


def ids(items):
    return {item["finding_id"] for item in detect_tls_findings(items)}


class TlsV2Tests(unittest.TestCase):
    def test_rsa_key_threshold_and_ec_unknown(self):
        self.assertIn("GDV-TLS-008", ids([evidence(public_key_algorithm="RSA", public_key_bits=1024)]))
        self.assertNotIn("GDV-TLS-008", ids([evidence(public_key_algorithm="RSA", public_key_bits=2048)]))
        self.assertNotIn("GDV-TLS-008", ids([evidence(public_key_algorithm="EC", public_key_bits=256)]))

    def test_signature_algorithms_are_distinct(self):
        self.assertIn("GDV-TLS-009", ids([evidence(signature_algorithm="sha1WithRSAEncryption")]))
        self.assertIn("GDV-TLS-010", ids([evidence(signature_algorithm="md5WithRSAEncryption")]))
        self.assertIn("GDV-TLS-011", ids([evidence(signature_algorithm="md2WithRSAEncryption")]))
        self.assertFalse({"GDV-TLS-009", "GDV-TLS-010", "GDV-TLS-011"} & ids([evidence(signature_algorithm="sha256WithRSAEncryption")]))

    def test_incomplete_chain_requires_specific_evidence(self):
        self.assertIn("GDV-TLS-012", ids([evidence(chain_complete=False, chain_length=1)]))
        self.assertNotIn("GDV-TLS-012", ids([evidence(certificate_trusted=False, chain_complete=None)]))
        self.assertFalse(_chain_incomplete("self signed certificate", 1))
        self.assertIs(_chain_incomplete("unable to get local issuer certificate", 1), False)

    def test_compression_forward_secrecy_and_ocsp_unknown_controls(self):
        detected = ids([evidence(tls_compression=True, forward_secrecy=False,
                                 negotiated_cipher="AES256-SHA", ocsp_stapled=False,
                                 certificate_trusted=True)])
        self.assertTrue({"GDV-TLS-013", "GDV-TLS-014", "GDV-TLS-015"}.issubset(detected))
        self.assertFalse({"GDV-TLS-013", "GDV-TLS-014", "GDV-TLS-015"} & ids([evidence()]))
        compression = next(
            item for item in detect_tls_findings([evidence(tls_compression=True)])
            if item["finding_id"] == "GDV-TLS-013"
        )
        self.assertEqual(compression["severity"], "medium")
        self.assertTrue(_forward_secrecy("TLSv1.3", "TLS_AES_256_GCM_SHA384"))
        self.assertTrue(_forward_secrecy("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384"))
        self.assertFalse(_forward_secrecy("TLSv1.2", "AES256-SHA"))

    def test_identity_inconsistency_same_host_only(self):
        pair = [evidence(port=443, certificate_subject="CN=a"), evidence(port=8443, certificate_subject="CN=b")]
        findings = [item for item in detect_tls_findings(pair) if item["finding_id"] == "GDV-TLS-016"]
        self.assertEqual(len(findings), 1)
        self.assertNotIn("GDV-TLS-016", ids([evidence(certificate_subject="CN=a")]))
        other = evidence(target="192.0.2.2", hostname="other.test", port=8443, certificate_subject="CN=b")
        self.assertNotIn("GDV-TLS-016", ids([pair[0], other]))

    def test_identity_inconsistency_detects_different_sans_with_same_subject(self):
        pair = [
            evidence(port=443, certificate_subject="CN=shared",
                     certificate_identities=("a.example.test",)),
            evidence(port=8443, certificate_subject="CN=shared",
                     certificate_identities=("b.example.test",)),
        ]
        self.assertIn("GDV-TLS-016", ids(pair))


if __name__ == "__main__":
    unittest.main()
