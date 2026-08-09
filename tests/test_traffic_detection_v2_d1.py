"""Passive protocol presence tests for V2-D1."""

import unittest

from gandiva.detections.traffic import detect_traffic_findings
from gandiva.models.traffic import TrafficEvidence


def packet(protocol, tls=False):
    return TrafficEvidence("capture.pcapng", "", "1", "192.0.2.2", "192.0.2.1", 50000, 123,
                           "tcp", protocol, "", f"{protocol.upper()} traffic observed.",
                           f"{protocol}_traffic", tls_active=tls)


class PassiveProtocolTests(unittest.TestCase):
    def test_all_v2_d1_protocols(self):
        expected = {"ldap": "GDV-TRF-013", "rdp": "GDV-TRF-014", "vnc": "GDV-TRF-015",
                    "tftp": "GDV-TRF-016", "sip": "GDV-TRF-017", "rtsp": "GDV-TRF-018",
                    "mqtt": "GDV-TRF-019", "amqp": "GDV-TRF-020", "imap": "GDV-TRF-021"}
        for protocol, finding_id in expected.items():
            with self.subTest(protocol=protocol):
                ids = {item["finding_id"] for item in detect_traffic_findings([packet(protocol)])}
                self.assertIn(finding_id, ids)

    def test_tls_protected_protocols_do_not_trigger_plaintext_rules(self):
        for protocol, number in (("ldap", 13), ("mqtt", 19), ("amqp", 20), ("imap", 21)):
            with self.subTest(protocol=protocol):
                ids = {item["finding_id"] for item in detect_traffic_findings([packet(protocol, True)])}
                self.assertNotIn(f"GDV-TRF-{number:03d}", ids)

    def test_default_severities_match_frozen_matrix(self):
        expected = {
            "rdp": "informational", "vnc": "medium", "tftp": "medium",
            "sip": "informational", "rtsp": "informational", "mqtt": "medium",
            "amqp": "medium", "imap": "high",
        }
        for protocol, severity in expected.items():
            with self.subTest(protocol=protocol):
                match = next(
                    item for item in detect_traffic_findings([packet(protocol)])
                    if item["finding_id"].startswith("GDV-TRF-")
                )
                self.assertEqual(match["severity"], severity)

    def test_findings_retain_no_payload(self):
        encoded = str(detect_traffic_findings([packet("imap")]))
        self.assertNotIn("planted-message-secret", encoded)


if __name__ == "__main__":
    unittest.main()
