"""HTML content, escaping, and redaction tests."""

from pathlib import Path
import tempfile
import unittest

from gandiva.reporting.report_builder import ReportBuilder
from tests.report_fixture import sample_result


class HtmlReportTests(unittest.TestCase):
    def render(self, result=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        generated = ReportBuilder(result or sample_result()).generate(["html"], Path(temporary.name))
        self.assertFalse(generated.errors)
        return Path(generated.paths["html"]).read_text(encoding="utf-8")

    def test_html_report_sections_and_counts(self):
        output = self.render()
        for value in ("Integrated Vulnerability Assessment Report", "2 detection findings, 0 known-vulnerability matches, and 1 correlated security issues", "nginx", "GDV-TLS-001", "GDV-COR-005", "TLSv1.3", "capture.pcapng"):
            self.assertIn(value, output)

    def test_empty_findings_correlations_and_traffic(self):
        result = sample_result()
        result.update(findings=[], correlations=[], traffic_assessments=[])
        result["summary"].update(total_findings=0, total_correlations=0)
        output = self.render(result)
        self.assertIn("No detection findings were recorded", output)
        self.assertIn("No correlations were produced", output)
        self.assertIn("No passive security findings identified", output)
        self.assertNotIn("No data was recorded", output)

    def test_severity_ordering(self):
        output = self.render()
        self.assertLess(output.index("Expired certificate"), output.index("Missing CSP"))

    def test_recommendations_are_deduplicated(self):
        output = self.render()
        section = output[output.index("Recommendations Summary"):output.index("Methodology and Limitations")]
        self.assertEqual(section.count("Enable secure transport controls."), 1)

    def test_sensitive_values_never_rendered(self):
        output = self.render()
        for secret in ("cookie-secret", "set-cookie-secret", "authorization-secret", "password-secret"):
            self.assertNotIn(secret, output)

    def test_scan_derived_values_are_html_escaped(self):
        result = sample_result()
        payload = '<script>alert("x")</script>'
        result["scan_target"] = payload
        result["services"][0]["product"] = payload
        result["tls_assessments"][0]["certificate_subject"] = payload
        result["findings"][0]["evidence"] = payload
        output = self.render(result)
        self.assertNotIn(payload, output)
        self.assertIn("&lt;script&gt;", output)

    def test_report_contains_canonical_author_attribution(self):
        from gandiva import AUTHOR
        output = self.render()
        self.assertIn(f"Developed by {AUTHOR}", output)

    def test_traffic_capture_summary_and_related_evidence(self):
        result = sample_result()
        result["findings"].append({"finding_id": "GDV-TRF-001", "title": "HTTP observed",
                                   "severity": "informational", "source": "tshark"})
        result["correlations"].append({"correlation_id": "GDV-COR-001", "title": "Traffic aligned",
                                       "severity": "high", "sources": ["nmap", "tshark"]})
        output = self.render(result)
        for expected in ("12.5", "Packets Captured", "http", "GDV-TRF-001", "GDV-COR-001"):
            self.assertIn(expected, output)


if __name__ == "__main__":
    unittest.main()
