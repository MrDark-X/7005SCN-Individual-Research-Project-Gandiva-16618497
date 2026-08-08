"""Detection Matrix v1.5 SMTP AUTH and reporting integration tests."""

import json
from pathlib import Path
import tempfile
import unittest

from gandiva.detections.traffic import detect_traffic_findings
from gandiva.models.traffic import TrafficEvidence
from gandiva.reporting.report_builder import ReportBuilder
from tests.report_fixture import sample_result


def smtp(**overrides):
    values = dict(source_file="mail.pcap", capture_interface="", timestamp="1.0",
                  src_ip="192.0.2.20", dst_ip="192.0.2.10", src_port=50000, dst_port=25,
                  transport_protocol="tcp", application_protocol="smtp", protocol_version="",
                  info="SMTP traffic observed.", evidence_type="smtp_traffic")
    values.update(overrides)
    return TrafficEvidence(**values)


class DetectionMatrixTrafficTests(unittest.TestCase):
    def test_smtp_auth_plaintext_positive(self):
        item = smtp(evidence_type="smtp_auth_plaintext", smtp_auth_present=True,
                    info="SMTP AUTH exchange observed without TLS; authentication material redacted.")
        finding = [f for f in detect_traffic_findings([item]) if f["finding_id"] == "GDV-TRF-008"][0]
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "confirmed"))
        self.assertIn("redacted", finding["evidence"].lower())

    def test_smtp_tls_and_non_auth_negative(self):
        protected = smtp(evidence_type="smtp_auth_plaintext", smtp_auth_present=True, tls_active=True)
        ordinary = smtp()
        for item in (protected, ordinary):
            self.assertNotIn("GDV-TRF-008", {f["finding_id"] for f in detect_traffic_findings([item])})

    def test_auth_material_never_serialised_or_reported(self):
        finding = detect_traffic_findings([smtp(evidence_type="smtp_auth_plaintext", smtp_auth_present=True,
                                                  info="SMTP AUTH exchange observed without TLS; authentication material redacted.")])[0]
        result = sample_result()
        result["findings"].append(finding)
        result["traffic_assessments"].append({"application_protocol": "smtp", "evidence_type": "smtp_auth_plaintext",
                                               "authorization": "AUTH LOGIN dXNlciBzZWNyZXQ=", "password": "secret"})
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(result).generate(["all"], Path(directory))
            content = "".join(Path(path).read_text(encoding="utf-8") for path in generated.paths.values())
        for secret in ("dXNlciBzZWNyZXQ=", "secret", "AUTH LOGIN"):
            self.assertNotIn(secret, content)
        self.assertIn("GDV-TRF-008", content)
        self.assertNotIn("dXNlciBzZWNyZXQ=", json.dumps(finding))


if __name__ == "__main__":
    unittest.main()
