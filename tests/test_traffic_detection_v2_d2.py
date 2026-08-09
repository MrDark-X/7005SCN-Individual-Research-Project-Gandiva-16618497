"""Presence-only sensitive traffic tests for V2-D2."""

import json
import unittest

from gandiva.detections.traffic import detect_traffic_findings
from gandiva.integrations.tshark_runner import _contains_luhn_card
from gandiva.models.traffic import TrafficEvidence


def packet(**flags):
    values = dict(source_file="x.pcap", capture_interface="", timestamp="1", src_ip="192.0.2.2",
                  dst_ip="192.0.2.1", src_port=50000, dst_port=80, transport_protocol="tcp",
                  application_protocol="http", protocol_version="", info="HTTP metadata observed.", evidence_type="http_traffic")
    values.update(flags)
    return TrafficEvidence(**values)


class SensitivePresenceTests(unittest.TestCase):
    def test_all_five_rules_and_no_values(self):
        item = packet(ntlm_auth_present=True, digest_auth_present=True, bearer_token_present=True,
                      jwt_present=True, api_key_present=True, private_key_material_present=True,
                      payment_card_like_material_present=True)
        findings = detect_traffic_findings([item])
        ids = {entry["finding_id"] for entry in findings}
        self.assertTrue({f"GDV-TRF-{number:03d}" for number in range(22, 27)}.issubset(ids))
        encoded = json.dumps({"traffic_assessments": [item.to_dict()], "findings": findings})
        for secret in ("planted-ntlm", "planted-bearer", "planted.jwt.token", "planted-api-key",
                       "planted-private-key", "4111111111111111"):
            self.assertNotIn(secret, encoded)
        card = next(item for item in findings if item["finding_id"] == "GDV-TRF-026")
        self.assertEqual(card["severity"], "critical")

    def test_token_transport_severity(self):
        plain = [f for f in detect_traffic_findings([packet(bearer_token_present=True)]) if f["finding_id"] == "GDV-TRF-024"][0]
        protected = [f for f in detect_traffic_findings([packet(bearer_token_present=True, tls_active=True)]) if f["finding_id"] == "GDV-TRF-024"][0]
        self.assertEqual((plain["severity"], protected["severity"]), ("high", "informational"))

    def test_luhn_validation_is_conservative(self):
        self.assertTrue(_contains_luhn_card("payment card 4111 1111 1111 1111 observed"))
        self.assertFalse(_contains_luhn_card("payment card 4111 1111 1111 1112 observed"))
        self.assertFalse(_contains_luhn_card("identifier 4111 1111 1111 1111 observed"))
        self.assertFalse(_contains_luhn_card("short 123456789"))


if __name__ == "__main__":
    unittest.main()
