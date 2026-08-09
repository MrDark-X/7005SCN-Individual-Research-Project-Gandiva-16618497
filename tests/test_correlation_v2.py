"""Offline tests for Detection Matrix v2 correlation rules."""

import json
import unittest

from gandiva.correlation.engine import correlate_assessment


TARGET = "192.0.2.10"


def finding(rule_id: str, port: int, **extra):
    value = {"finding_id": rule_id, "title": rule_id, "target": TARGET, "port": port,
             "protocol": "tcp", "severity": "high", "source": "test"}
    value.update(extra)
    return value


def report(service: str, port: int):
    return {"scan_target": TARGET, "hosts": [{"target_address": TARGET, "hostname": "",
            "services": [{"port_number": port, "port_state": "open", "protocol": "tcp",
                          "service_name": service}]}], "findings": [], "network_checks": [],
            "http_assessments": [], "tls_assessments": [], "traffic_assessments": [],
            "technology_fingerprints": [], "intelligence_matches": []}


def ids(value):
    return {item["correlation_id"] for item in correlate_assessment(value)}


class V2CorrelationTests(unittest.TestCase):
    def test_cor009_admin_service_and_specific_page(self):
        data = report("http", 9090)
        data["findings"] = [finding("GDV-NET-008", 9090), finding("GDV-WEB-036", 9090)]
        self.assertIn("GDV-COR-009", ids(data))
        data["findings"][1] = finding("GDV-WEB-037", 9090)
        self.assertNotIn("GDV-COR-009", ids(data))

    def test_cor010_auth_endpoint_and_weak_transport(self):
        data = report("http", 80)
        data["http_assessments"] = [{"target": TARGET, "port": 80, "url": "http://host/login",
                                     "scheme": "http"}]
        data["findings"] = [finding("GDV-WEB-001", 80)]
        self.assertIn("GDV-COR-010", ids(data))
        data["http_assessments"][0]["url"] = "http://host/public.css"
        self.assertNotIn("GDV-COR-010", ids(data))

    def test_cor011_smtp_relay(self):
        data = report("smtp", 25)
        data["findings"] = [finding("GDV-NET-007", 25), finding("GDV-NET-020", 25)]
        self.assertIn("GDV-COR-011", ids(data))

    def test_cor012_smbv1_and_signing(self):
        data = report("microsoft-ds", 445)
        data["findings"] = [finding("GDV-NET-010", 445), finding("GDV-NET-011", 445)]
        self.assertIn("GDV-COR-012", ids(data))

    def test_cor013_and_cor014_unauthenticated_databases(self):
        for service, port, rule_id, correlation in (
            ("redis", 6379, "GDV-NET-014", "GDV-COR-013"),
            ("mongodb", 27017, "GDV-NET-015", "GDV-COR-014"),
        ):
            with self.subTest(service=service):
                data = report(service, port)
                data["findings"] = [finding("GDV-NET-007", port), finding(rule_id, port)]
                self.assertIn(correlation, ids(data))

    def test_cor015_to_017_require_explicit_capability_metadata(self):
        specs = (("docker_api", 2375, "GDV-NET-017", "management_capability_confirmed", "GDV-COR-015"),
                 ("kubernetes_api", 6443, "GDV-NET-018", "anonymous_capability_confirmed", "GDV-COR-016"),
                 ("elasticsearch_api", 9200, "GDV-NET-016", "unrestricted_api_confirmed", "GDV-COR-017"))
        for check_type, port, rule_id, marker, correlation in specs:
            with self.subTest(check_type=check_type):
                data = report(check_type, port)
                data["findings"] = [finding(rule_id, port)]
                data["network_checks"] = [{"target": TARGET, "port": port, "check_type": check_type,
                                            "capability_confirmed": True, "metadata": {}}]
                self.assertNotIn(correlation, ids(data))
                data["network_checks"][0]["metadata"][marker] = True
                self.assertIn(correlation, ids(data))

    def test_cor018_auth_cookie_weakness(self):
        data = report("https", 443)
        data["http_assessments"] = [{"target": TARGET, "port": 443, "url": "https://host/login",
                                     "scheme": "https"}]
        data["findings"] = [finding("GDV-WEB-019", 443)]
        result = [item for item in correlate_assessment(data) if item["correlation_id"] == "GDV-COR-018"]
        self.assertEqual(result[0]["severity"], "high")

    def test_cor018_aggregates_duplicate_cookie_findings(self):
        data = report("https", 443)
        data["http_assessments"] = [{
            "target": TARGET, "port": 443, "url": "https://host/login",
            "scheme": "https",
        }]
        data["findings"] = [
            finding("GDV-WEB-010", 443),
            finding("GDV-WEB-010", 443),
        ]
        correlation = next(
            item for item in correlate_assessment(data)
            if item["correlation_id"] == "GDV-COR-018"
        )
        supporting = [
            item for item in correlation["evidence"]
            if item["finding_id"] == "GDV-WEB-010"
        ]
        self.assertEqual(len(supporting), 1)
        self.assertEqual(correlation["evidence_count"], 3)

    def test_cor019_requires_exact_high_offline_match(self):
        data = report("http", 80)
        fingerprint = {"product": "nginx", "version": "1.2.3", "target": TARGET, "port": 80}
        data["intelligence_matches"] = [{"status": "probable_match", "confidence": "medium",
            "fingerprint": fingerprint, "reference_id": "OFF-1", "severity": "high"}]
        self.assertNotIn("GDV-COR-019", ids(data))
        data["intelligence_matches"][0].update(status="exact_match", confidence="high")
        self.assertIn("GDV-COR-019", ids(data))

    def test_cor020_passive_credentials_align_to_active_endpoint(self):
        data = report("imap", 143)
        data["findings"] = [finding("GDV-TRF-021", 143, authorization="Bearer planted-secret")]
        encoded = json.dumps(correlate_assessment(data))
        self.assertIn("GDV-COR-020", encoded)
        self.assertNotIn("planted-secret", encoded)
        correlation = next(
            item for item in correlate_assessment(data)
            if item["correlation_id"] == "GDV-COR-020"
        )
        self.assertEqual(correlation["severity"], "critical")
        data["findings"][0]["port"] = 993
        self.assertNotIn("GDV-COR-020", ids(data))

    def test_cor020_rejects_contradictory_service_identity(self):
        data = report("ssh", 143)
        data["findings"] = [finding("GDV-TRF-021", 143)]
        self.assertNotIn("GDV-COR-020", ids(data))

    def test_correlations_are_endpoint_deduplicated(self):
        data = report("smtp", 25)
        data["findings"] = [finding("GDV-NET-007", 25), finding("GDV-NET-020", 25),
                            finding("GDV-NET-020", 25)]
        matches = [item for item in correlate_assessment(data) if item["correlation_id"] == "GDV-COR-011"]
        self.assertEqual(len(matches), 1)

    def test_different_targets_and_ports_do_not_correlate(self):
        data = report("smtp", 25)
        data["findings"] = [finding("GDV-NET-007", 25),
                            finding("GDV-NET-020", 587, target="192.0.2.20")]
        self.assertNotIn("GDV-COR-011", ids(data))


if __name__ == "__main__":
    unittest.main()
