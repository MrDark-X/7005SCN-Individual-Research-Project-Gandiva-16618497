"""Offline Web UI v1 tests using Flask's test client and mocked scans."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from gandiva.web.app import DEFAULT_HOST, DEFAULT_PORT, create_app, main
from gandiva.web.scan_manager import ScanManager
from tests.report_fixture import sample_result


def ui_result():
    result = sample_result()
    result["detection_matrix_version"] = "2.1"
    result["target_scope"] = "private"
    result["internet_exposure"] = "not_confirmed"
    result["vulnerabilities"] = []
    result["intelligence_status"] = {"nvd": {"status": "available"}}
    result["summary"]["total_vulnerabilities"] = 0
    result["services"] = result["hosts"][0]["services"]
    result["technology_fingerprints"] = [{"product": "nginx", "version": "1.24",
                                           "confidence": "high", "evidence_sources": ["server_header"]}]
    result["findings"][0]["evidence"] = '<script>alert("injected")</script>'
    result["tls_assessments"][0]["signature_algorithm"] = "sha256WithRSAEncryption"
    result["tls_assessments"][0]["public_key_algorithm"] = "RSA"
    result["tls_assessments"][0]["public_key_bits"] = 2048
    return result


class WebUiTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.manager = ScanManager(max_scans=10, report_dir=Path(self.temporary.name))
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only",
                               "GANDIVA_SCAN_MANAGER": self.manager})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temporary.cleanup()

    def run_scan(self):
        with patch("gandiva.web.scan_manager.discover_target", return_value=ui_result()) as scanner:
            response = self.client.post("/scans/new", data={"target": "https://host.test/path",
                                        "allow_untrusted_tls": "on"})
        self.assertEqual(response.status_code, 302)
        scanner.assert_called_once_with(
            "https://host.test/path", allow_untrusted_tls=True,
            enable_vulnerability_intelligence=False, enable_nvd=False,
            enable_searchsploit=False, enable_kev=False, enable_epss=False,
        )
        return response.headers["Location"], self.manager.completed()[0]

    def test_dashboard_and_new_scan_pages_load(self):
        dashboard = self.client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"No assessments completed", dashboard.data)
        self.assertIn(b"Detection Matrix v2.1", dashboard.data)
        self.assertEqual(self.client.get("/scans/new").status_code, 200)

    def test_default_listener_is_all_ipv4_interfaces_on_8834(self):
        self.assertEqual((DEFAULT_HOST, DEFAULT_PORT), ("0.0.0.0", 8834))
        app = create_app({"TESTING": True})
        self.assertEqual((app.config["GANDIVA_BIND_HOST"], app.config["GANDIVA_BIND_PORT"]),
                         ("0.0.0.0", 8834))
        with patch("gandiva.web.app.create_app", return_value=app), \
                patch.object(app, "run") as run, patch("builtins.print") as output:
            main()
        run.assert_called_once_with(
            host="0.0.0.0", port=8834, debug=False, threaded=False
        )
        message = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Gandiva Web UI listening on:\n\n0.0.0.0:8834", message)
        self.assertIn("http://<SERVER-IP>:8834", message)
        self.assertIn("does not currently enforce authentication", message)

    def test_invalid_target_is_rejected_without_scanner(self):
        with patch("gandiva.web.scan_manager.discover_target") as scanner:
            response = self.client.post("/scans/new", data={"target": "bad target; --script evil"})
        self.assertEqual(response.status_code, 400)
        scanner.assert_not_called()

    def test_valid_target_uses_core_scanner_and_reports(self):
        location, stored = self.run_scan()
        self.assertEqual(set(stored.reports), {"html", "markdown", "csv"})
        page = self.client.get(location)
        self.assertEqual(page.status_code, 200)
        for text in (b"host.test", b"nginx", b"GDV-WEB-003", b"GDV-COR-005",
                     b"AES_256_GCM", b"http_basic_auth"):
            self.assertIn(text, page.data)
        self.assertIn(b"Download HTML", page.data)

    def test_empty_traffic_is_handled(self):
        result = ui_result()
        result["traffic_assessments"] = []
        result["traffic_source"] = None
        with patch("gandiva.web.scan_manager.discover_target", return_value=result):
            response = self.client.post("/scans/new", data={"target": "host.test"})
        page = self.client.get(response.headers["Location"])
        self.assertIn(b"No passive traffic assessment data was supplied", page.data)

    def test_dashboard_uses_latest_summary(self):
        self.run_scan()
        page = self.client.get("/")
        self.assertIn(b"Detection findings", page.data)
        self.assertIn(b"Known vulnerabilities", page.data)
        self.assertIn(b"Correlations", page.data)
        self.assertIn(b'data-high="1"', page.data)

    def test_secrets_are_not_rendered_and_html_is_escaped(self):
        location, _ = self.run_scan()
        page = self.client.get(location)
        for secret in (b"cookie-secret", b"set-cookie-secret", b"authorization-secret", b"password-secret"):
            self.assertNotIn(secret, page.data)
        self.assertNotIn(b'<script>alert("injected")</script>', page.data)
        self.assertIn(b"&lt;script&gt;alert", page.data)

    def test_report_download_and_path_traversal_rejection(self):
        _, stored = self.run_scan()
        download = self.client.get(f"/scans/{stored.scan_id}/reports/html")
        self.assertEqual(download.status_code, 200)
        stored.reports["html"] = str(Path(self.temporary.name).parent / "outside.html")
        Path(stored.reports["html"]).write_text("outside", encoding="utf-8")
        try:
            self.assertEqual(self.client.get(f"/scans/{stored.scan_id}/reports/html").status_code, 404)
        finally:
            Path(stored.reports["html"]).unlink(missing_ok=True)
        self.assertEqual(self.client.get(f"/scans/{stored.scan_id}/reports/../../etc/passwd").status_code, 404)

    def test_history_is_bounded(self):
        manager = ScanManager(max_scans=2, report_dir=Path(self.temporary.name))
        with patch("gandiva.web.scan_manager.discover_target", side_effect=[ui_result(), ui_result(), ui_result()]):
            ids = [manager.run("host.test").scan_id for _ in range(3)]
        self.assertEqual(len(manager.completed()), 2)
        self.assertIsNone(manager.get(ids[0]))
        self.assertEqual(manager.dashboard()["scans_completed"], 3)

    def test_unknown_uuid_returns_404(self):
        self.assertEqual(self.client.get(f"/scans/{uuid4()}").status_code, 404)


if __name__ == "__main__":
    unittest.main()
