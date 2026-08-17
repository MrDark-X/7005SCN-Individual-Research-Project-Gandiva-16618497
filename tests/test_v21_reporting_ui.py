"""End-to-end presentation tests for separated vulnerability records."""

from pathlib import Path
import csv
from datetime import datetime, timezone
from io import StringIO
import tempfile
import unittest

from gandiva.reporting.csv_report import render_csv
from gandiva.reporting.html_report import render_html
from gandiva.reporting.markdown_report import render_markdown
from gandiva.reporting.report_builder import ReportBuilder
from gandiva.web.app import create_app
from gandiva.web.scan_manager import ScanManager
from tests.report_fixture import sample_result


def vulnerable_result():
    result = sample_result()
    result["target_scope"] = "private"
    result["internet_exposure"] = "not_confirmed"
    result["findings"][0].update(finding_class="hardening", validation_state="observed",
                                  target_scope="private", internet_exposure="not_confirmed")
    result["vulnerabilities"] = [{
        "cve_id": "CVE-2026-0001", "title": "Fixture vulnerability",
        "description": "A bounded fixture <script>alert(1)</script> Authorization: Bearer planted-token-12345", "target": "192.0.2.10",
        "port": 443, "protocol": "tcp", "vendor": "vendor", "product": "nginx",
        "detected_version": "1.24", "match_status": "probable_match", "match_confidence": "medium",
        "cvss_version": "3.1", "cvss_score": 9.8, "cvss_severity": "critical",
        "cvss_vector": "CVSS:3.1/AV:N", "cwe_ids": ["CWE-79"], "references": ["https://example.invalid"],
        "public_exploit_available": False, "exploitdb_ids": [], "cisa_kev": False,
        "exploitability_status": "no_public_exploit_found", "priority": "urgent",
        "remediation": "Apply the supported update.",
    }]
    result["intelligence_status"] = {"nvd": {"provider": "nvd", "status": "available", "detail": ""},
                                     "searchsploit": {"status": "not_installed"},
                                     "cisa_kev": {"status": "available"}, "epss": {"status": "disabled"}}
    result["summary"].update(total_vulnerabilities=1,
        vulnerabilities_by_severity={"critical": 1, "high": 0, "medium": 0, "low": 0, "informational": 0})
    return result


class V21PresentationTests(unittest.TestCase):
    def test_all_report_formats_render_vulnerability_separately_and_escape(self):
        result = vulnerable_result()
        html, markdown, output = render_html(result), render_markdown(result), render_csv(result)
        for rendered in (html, markdown, output):
            self.assertIn("CVE-2026-0001", rendered)
            self.assertIn("urgent", rendered)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<script>alert(1)</script>", markdown)
        for rendered in (html, markdown, output):
            self.assertNotIn("planted-token-12345", rendered)
        rows = list(csv.DictReader(StringIO(output)))
        vulnerability = next(row for row in rows if row["record_type"] == "vulnerability")
        self.assertEqual((vulnerability["severity"], vulnerability["priority"]), ("critical", "urgent"))

    def test_report_builder_generates_all_with_vulnerability(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(vulnerable_result()).generate(["all"], Path(directory))
            self.assertEqual(set(generated.paths), {"html", "markdown", "csv"})
            self.assertFalse(generated.errors)

    def test_web_ui_has_vulnerability_tab_scope_and_provider_status(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = ScanManager(report_dir=Path(directory))
            now = datetime.now(timezone.utc)
            stored = manager.store.create("00000000-0000-0000-0000-000000000001",
                                          vulnerable_result(), started_at=now, completed_at=now)
            app = create_app({"TESTING": True, "GANDIVA_SCAN_MANAGER": manager})
            page = app.test_client().get(f"/scans/{stored.scan_id}")
        self.assertEqual(page.status_code, 200)
        for value in (b"Vulnerabilities", b"CVE-2026-0001", b"PRIVATE", b"Not Confirmed",
                      b"Vulnerability Intelligence", b"NVD", b"probable_match"):
            self.assertIn(value, page.data)
        self.assertNotIn(b"<script>alert(1)</script>", page.data)
        self.assertNotIn(b"planted-token-12345", page.data)

    def test_malformed_vulnerability_and_provider_status_do_not_break_ui_or_reports(self):
        result = vulnerable_result()
        result["vulnerabilities"].extend(["bad", None])
        result["intelligence_status"] = ["bad"]
        renderings = (render_html(result), render_markdown(result), render_csv(result))
        self.assertTrue(all("CVE-2026-0001" in output for output in renderings))
        with tempfile.TemporaryDirectory() as directory:
            manager = ScanManager(report_dir=Path(directory))
            now = datetime.now(timezone.utc)
            stored = manager.store.create("00000000-0000-0000-0000-000000000002",
                                          result, started_at=now, completed_at=now)
            app = create_app({"TESTING": True, "GANDIVA_SCAN_MANAGER": manager})
            page = app.test_client().get(f"/scans/{stored.scan_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"CVE-2026-0001", page.data)


if __name__ == "__main__":
    unittest.main()
