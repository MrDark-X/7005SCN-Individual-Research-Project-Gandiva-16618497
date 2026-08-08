"""Correlation model and orchestration contract tests."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gandiva.correlation.engine import correlate_assessment
from gandiva.core.scanner import discover_target
from gandiva.core.traffic import TrafficAssessmentResult
from gandiva.models.correlation import CorrelatedFinding, CorrelationEvidence

FTP_XML = """<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port>
</ports></host></nmaprun>"""


class CorrelationEngineTests(unittest.TestCase):
    def test_model_json_serialisation(self):
        model = CorrelatedFinding(
            "GDV-COR-X", "Title", "Description", "192.0.2.1", 443, "tls",
            "high", "confirmed", ("tls", "tshark"),
            (CorrelationEvidence("tls", "GDV-TLS-X", "Safe evidence"),),
            ("GDV-TLS-X",), "Recommendation", "Reason", evidence_count=2,
        )
        self.assertIn('"confidence": "confirmed"', json.dumps(model.to_dict()))

    def test_no_traffic_still_allows_http_and_tls_correlations(self):
        data = {
            "scan_target": "host.test",
            "hosts": [{"target_address": "192.0.2.3", "hostname": "host.test",
                       "services": [{"port_number": 443, "port_state": "open",
                                     "service_name": "https"}]}],
            "traffic_assessments": [],
            "findings": [
                {"finding_id": "GDV-WEB-002", "title": "Missing HSTS", "target": "host.test", "port": 443},
                {"finding_id": "GDV-WEB-003", "title": "Missing CSP", "target": "host.test", "port": 443},
            ],
            "tls_assessments": [{"target": "host.test", "port": 443,
                                 "certificate_trusted": False, "hostname_matches": False}],
        }
        ids = {item["correlation_id"] for item in correlate_assessment(data)}
        self.assertEqual(ids, {"GDV-COR-005", "GDV-COR-006"})

    def test_empty_report_is_safe(self):
        self.assertEqual(correlate_assessment({}), [])

    @patch(
        "gandiva.core.scanner.assess_traffic",
        return_value=TrafficAssessmentResult(
            assessments=[{"dst_ip": "192.0.2.10", "dst_port": 21,
                          "evidence_type": "ftp_credentials"}],
            findings=[
                {"finding_id": "GDV-TRF-003", "title": "FTP traffic", "target": "192.0.2.10",
                 "port": 21, "protocol": "tcp", "severity": "medium", "confidence": "high",
                 "source": "tshark", "evidence": "FTP observed", "recommendation": "Use SFTP"},
                {"finding_id": "GDV-TRF-004", "title": "FTP credentials", "target": "192.0.2.10",
                 "port": 21, "protocol": "tcp", "severity": "critical", "confidence": "high",
                 "source": "tshark", "evidence": "Credentials redacted", "recommendation": "Use SFTP"},
            ],
            source={"mode": "offline", "source_file": "fixture.pcap"},
        ),
    )
    @patch("gandiva.core.scanner.NmapRunner.run", return_value=FTP_XML)
    def test_unified_scanner_contains_correlation_and_summary(self, _nmap, _traffic):
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target("192.0.2.10", output_dir=Path(directory), timeout=1)
        self.assertEqual(result["correlations"][0]["correlation_id"], "GDV-COR-002")
        self.assertEqual(result["summary"]["total_correlations"], 1)
        self.assertEqual(result["summary"]["correlations_by_severity"]["critical"], 1)


if __name__ == "__main__":
    unittest.main()
