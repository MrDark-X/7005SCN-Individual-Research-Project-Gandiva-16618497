"""Matrix-wide v2.1 classification and scope regression tests."""

import unittest
from pathlib import Path
import re

from gandiva.core.scope import classify_target_scope, internet_exposure_for_scope
from gandiva.detections.policy import RULE_POLICIES, enrich_finding


class MatrixV21SemanticsTests(unittest.TestCase):
    def test_exactly_120_static_rules_have_complete_semantics(self):
        expected = ({f"GDV-NET-{n:03d}" for n in range(1, 22)} |
                    {f"GDV-WEB-{n:03d}" for n in range(1, 38)} |
                    {f"GDV-TLS-{n:03d}" for n in range(1, 17)} |
                    {f"GDV-TRF-{n:03d}" for n in range(1, 27)} |
                    {f"GDV-COR-{n:03d}" for n in range(1, 21)})
        self.assertEqual(set(RULE_POLICIES), expected)
        for rule_id, policy in RULE_POLICIES.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(policy.finding_class, {"observation", "exposure", "hardening", "misconfiguration", "vulnerability", "passive_evidence", "correlation"})
                self.assertIn(policy.base_severity, {"critical", "high", "medium", "low", "informational"})
                self.assertIn(policy.validation_state, {"observed", "indicated", "confirmed", "unknown"})
                self.assertTrue(policy.false_positive_control)
                rendered = enrich_finding({"finding_id": rule_id, "severity": policy.base_severity}, "private")
                self.assertEqual(rendered["finding_class"], policy.finding_class)
                self.assertEqual(rendered["validation_state"], policy.validation_state)
                self.assertIn(rendered["priority"], {"routine", "moderate", "high", "urgent"})
                self.assertNotEqual(rendered["internet_exposure"], "confirmed")

    def test_v21_document_contains_exactly_the_frozen_120_ids(self):
        text = Path("docs/detection-matrix-v2.1.md").read_text(encoding="utf-8")
        identifiers = re.findall(r"^\| (GDV-(?:NET|WEB|TLS|TRF|COR)-\d{3}) \|", text, re.MULTILINE)
        self.assertEqual(len(identifiers), 120)
        self.assertEqual(set(identifiers), set(RULE_POLICIES))

    def test_ip_scope_is_conservative(self):
        cases = {"10.15.20.23": "private", "172.16.1.2": "private", "192.168.1.2": "private",
                 "127.0.0.1": "loopback", "169.254.1.2": "link_local", "8.8.8.8": "public",
                 "host.test": "unknown", "192.0.2.10": "unknown"}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(classify_target_scope(value), expected)
        self.assertEqual(internet_exposure_for_scope("private"), "not_confirmed")
        self.assertEqual(internet_exposure_for_scope("public"), "unknown")

    def test_private_ssh_is_low_exposure_not_vulnerability(self):
        item = enrich_finding({"finding_id": "GDV-NET-008", "severity": "medium"}, "private")
        self.assertEqual(item["severity"], "low")
        self.assertEqual(item["finding_class"], "exposure")
        self.assertEqual(item["validation_state"], "observed")
        self.assertEqual(item["internet_exposure"], "not_confirmed")
        self.assertEqual(item["exploitability_status"], "not_applicable")

    def test_private_smtp_presence_is_not_medium(self):
        item = enrich_finding({"finding_id": "GDV-NET-007", "severity": "medium"}, "private")
        self.assertEqual((item["severity"], item["finding_class"]), ("low", "exposure"))

    def test_confirmed_configurations_retain_serious_classification(self):
        for rule_id in ("GDV-NET-020", "GDV-NET-014"):
            item = enrich_finding({"finding_id": rule_id, "severity": "critical"}, "private")
            self.assertEqual(item["severity"], "critical")
            self.assertEqual(item["finding_class"], "misconfiguration")
            self.assertEqual(item["validation_state"], "confirmed")
        smbv1 = enrich_finding({"finding_id": "GDV-NET-011", "severity": "high"}, "private")
        self.assertEqual((smbv1["severity"], smbv1["finding_class"]), ("high", "vulnerability"))


if __name__ == "__main__":
    unittest.main()
