"""Rule-level regression tests for cross-engine correlation."""

import json
import unittest

from gandiva.correlation.engine import correlate_assessment


def finding(finding_id: str, target: str = "192.0.2.10", port: int = 80, **extra):
    value = {"finding_id": finding_id, "title": finding_id, "target": target,
             "port": port, "severity": "medium", "source": "test"}
    value.update(extra)
    return value


def report(service: str = "http", port: int = 80):
    return {
        "scan_target": "example.test",
        "hosts": [{"target_address": "192.0.2.10", "hostname": "example.test",
                   "services": [{"port_number": port, "port_state": "open",
                                 "protocol": "tcp", "service_name": service}]}],
        "findings": [], "traffic_assessments": [], "http_assessments": [],
        "tls_assessments": [],
    }


class CorrelationRuleTests(unittest.TestCase):
    def test_http_basic_positive(self):
        data = report()
        data["findings"] = [finding("GDV-TRF-001"), finding("GDV-TRF-002")]
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-001")

    def test_http_basic_requires_authentication(self):
        data = report()
        data["findings"] = [finding("GDV-TRF-001")]
        self.assertEqual(correlate_assessment(data), [])

    def test_ftp_credentials_positive_and_service_alone_negative(self):
        data = report("ftp", 21)
        self.assertEqual(correlate_assessment(data), [])
        data["findings"] = [finding("GDV-TRF-003", port=21), finding("GDV-TRF-004", port=21)]
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-002")

    def test_telnet_active_usage(self):
        data = report("telnet", 23)
        data["findings"] = [finding("GDV-TRF-005", port=23), finding("GDV-TRF-006", port=23)]
        result = correlate_assessment(data)[0]
        self.assertEqual((result["correlation_id"], result["severity"], result["confidence"]),
                         ("GDV-COR-003", "critical", "confirmed"))

    def test_deprecated_tls_requires_passive_use(self):
        data = report("https", 443)
        data["tls_assessments"] = [{"target": "example.test", "port": 443,
                                    "supported_tls_versions": ["TLSv1"]}]
        self.assertEqual(correlate_assessment(data), [])
        data["traffic_assessments"] = [{"dst_ip": "192.0.2.10", "dst_port": 443,
                                        "tls_version": "TLS 1.0", "evidence_type": "tls"}]
        result = correlate_assessment(data)[0]
        self.assertEqual((result["correlation_id"], result["confidence"]), ("GDV-COR-004", "confirmed"))

    def test_web_hardening_requires_two_weaknesses(self):
        data = report()
        data["findings"] = [finding("GDV-WEB-003")]
        self.assertEqual(correlate_assessment(data), [])
        data["findings"].append(finding("GDV-WEB-004"))
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-005")

    def test_tls_trust_and_explicit_mismatch(self):
        data = report("https", 443)
        data["tls_assessments"] = [{"target": "example.test", "port": 443,
                                    "certificate_trusted": False, "hostname_matches": None}]
        self.assertEqual(correlate_assessment(data), [])
        data["tls_assessments"][0]["hostname_matches"] = False
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-006")

    def test_smbv1_positive(self):
        data = report("microsoft-ds", 445)
        data["findings"] = [finding("GDV-TRF-009", port=445)]
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-007")

    def test_reset_positive_and_below_threshold_negative(self):
        data = report("smtp", 25)
        self.assertEqual(correlate_assessment(data), [])
        data["findings"] = [finding("GDV-TRF-011", port=25)]
        self.assertEqual(correlate_assessment(data)[0]["correlation_id"], "GDV-COR-008")

    def test_different_hosts_never_correlate(self):
        data = report("ftp", 21)
        data["findings"] = [finding("GDV-TRF-003", target="192.0.2.20", port=21),
                            finding("GDV-TRF-004", target="192.0.2.20", port=21)]
        self.assertEqual(correlate_assessment(data), [])

    def test_different_ports_never_correlate(self):
        data = report("ftp", 21)
        data["findings"] = [finding("GDV-TRF-003", port=21), finding("GDV-TRF-004", port=2121)]
        self.assertEqual(correlate_assessment(data), [])

    def test_duplicate_evidence_is_one_correlation_with_count(self):
        data = report("ftp", 21)
        data["findings"] = [finding("GDV-TRF-003", port=21), finding("GDV-TRF-004", port=21),
                            finding("GDV-TRF-004", port=21)]
        data["traffic_assessments"] = [
            {"dst_ip": "192.0.2.10", "dst_port": 21, "evidence_type": "ftp_credentials"},
            {"dst_ip": "192.0.2.10", "dst_port": 21, "evidence_type": "ftp_credentials"},
        ]
        result = correlate_assessment(data)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["evidence_count"], 3)

    def test_sensitive_values_are_redacted(self):
        data = report("ftp", 21)
        data["findings"] = [finding("GDV-TRF-003", port=21),
                            finding("GDV-TRF-004", port=21, password="actual-secret")]
        serialised = json.dumps(correlate_assessment(data))
        self.assertNotIn("actual-secret", serialised)

    def test_malformed_finding_is_skipped(self):
        data = report()
        data["findings"] = [None, "bad", {"finding_id": []}]
        self.assertEqual(correlate_assessment(data), [])


if __name__ == "__main__":
    unittest.main()
