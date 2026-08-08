"""Detection tests for the Phase V2-A safe network checks."""

import json
import unittest

from gandiva.detections.network import detect_network_findings, summarise_findings
from gandiva.models.network_checks import NetworkCheckEvidence
from gandiva.reporting.csv_report import render_csv
from gandiva.reporting.html_report import render_html
from gandiva.reporting.markdown_report import render_markdown


RULES = {
    "anonymous_ftp": ("GDV-NET-009", "high", {}),
    "smb_signing": ("GDV-NET-010", "high", {"signing_required": False}),
    "smb1_enabled": ("GDV-NET-011", "high", {"smb1_enabled": True}),
    "snmp_public": ("GDV-NET-012", "high", {}),
    "ntp_legacy_control": ("GDV-NET-013", "medium", {}),
    "redis_no_auth": ("GDV-NET-014", "critical", {}),
    "mongodb_no_auth": ("GDV-NET-015", "critical", {}),
    "elasticsearch_unrestricted": ("GDV-NET-016", "high", {}),
    "docker_remote_api": ("GDV-NET-017", "critical", {}),
    "kubernetes_api": ("GDV-NET-018", "high", {}),
    "dns_axfr": ("GDV-NET-019", "high", {}),
    "smtp_open_relay": ("GDV-NET-020", "critical", {"data_sent": False}),
    "smb_guest": ("GDV-NET-021", "high", {"guest_session": True}),
}


class NetworkSafeDetectionTests(unittest.TestCase):
    def evidence(self, kind, *, confirmed=True, metadata=None, error=""):
        anonymous = confirmed if kind in {"anonymous_ftp", "smb_guest"} else None
        return NetworkCheckEvidence(
            "192.0.2.10", 445 if kind.startswith("smb") else 1234, "tcp", kind,
            reachable=True, anonymous_access=anonymous,
            capability_confirmed=confirmed, response_summary=f"{kind} safely confirmed.",
            error=error, confidence="confirmed" if confirmed else "unknown",
            metadata=metadata or {},
        ).to_dict()

    def test_all_thirteen_confirmed_rules(self):
        checks = [self.evidence(kind, metadata=details) for kind, (_id, _sev, details) in RULES.items()]
        findings = detect_network_findings({"hosts": [], "network_checks": checks})
        by_id = {item["finding_id"]: item for item in findings}
        self.assertEqual(set(by_id), {rule[0] for rule in RULES.values()})
        for rule_id, severity, _ in RULES.values():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(by_id[rule_id]["severity"], severity)
                self.assertEqual(by_id[rule_id]["source"], "network-safe-check")

    def test_negative_timeout_and_error_evidence_never_find(self):
        for kind, (_rule_id, _severity, details) in RULES.items():
            with self.subTest(kind=kind):
                checks = [self.evidence(kind, confirmed=False, metadata=details),
                          self.evidence(kind, confirmed=False, metadata=details, error="TimeoutError")]
                self.assertEqual(detect_network_findings({"hosts": [], "network_checks": checks}), [])

    def test_protocol_metadata_false_positive_controls(self):
        checks = [
            self.evidence("smb_signing", metadata={"signing_required": True}),
            self.evidence("smb1_enabled", metadata={"smb1_enabled": False}),
            NetworkCheckEvidence("192.0.2.10", 445, "tcp", "smb_guest", True,
                                 anonymous_access=False, capability_confirmed=True,
                                 metadata={"guest_session": False}).to_dict(),
        ]
        self.assertEqual(detect_network_findings({"hosts": [], "network_checks": checks}), [])

    def test_serialization_and_unified_summary(self):
        checks = [self.evidence(kind, metadata=details) for kind, (_id, _sev, details) in RULES.items()]
        findings = detect_network_findings({"hosts": [], "network_checks": checks})
        encoded = json.dumps({"network_checks": checks, "findings": findings})
        self.assertIn("GDV-NET-021", encoded)
        counts = summarise_findings(findings)
        self.assertEqual(sum(counts.values()), 13)
        self.assertEqual(counts["critical"], 4)

    def test_malformed_check_evidence_is_non_fatal(self):
        self.assertEqual(detect_network_findings({"hosts": [], "network_checks": [None, "bad", {}]}), [])

    def test_findings_flow_through_all_existing_reports(self):
        check = self.evidence("redis_no_auth")
        findings = detect_network_findings({"hosts": [], "network_checks": [check]})
        report = {
            "scan_target": "192.0.2.10", "hosts": [], "services": [],
            "http_assessments": [], "tls_assessments": [], "traffic_assessments": [],
            "findings": findings, "correlations": [],
            "summary": {"total_findings": 1, "total_correlations": 0,
                        "by_severity": {"critical": 1, "high": 0, "medium": 0,
                                        "low": 0, "informational": 0}},
        }
        for rendered in (render_html(report), render_markdown(report), render_csv(report)):
            with self.subTest():
                self.assertIn("GDV-NET-014", rendered)


if __name__ == "__main__":
    unittest.main()
