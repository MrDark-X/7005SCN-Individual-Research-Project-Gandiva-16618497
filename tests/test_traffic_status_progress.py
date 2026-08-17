"""Regression tests for canonical traffic presentation and real job progress."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gandiva.models.traffic_status import TrafficState, build_traffic_status
from gandiva.reporting.report_builder import ReportBuilder
from gandiva.web.app import create_app
from gandiva.web.scan_manager import ScanManager
from tests.report_fixture import sample_result


class TrafficStatusTests(unittest.TestCase):
    def status(self, source=None, findings=(), correlations=()):
        return build_traffic_status(source, [], findings, correlations)

    def test_all_requested_state_boundaries(self):
        self.assertEqual(self.status().state, TrafficState.NOT_REQUESTED.value)
        self.assertEqual(self.status({"mode": "live", "capture_status": "unavailable"}).state,
                         TrafficState.CAPTURE_UNAVAILABLE.value)
        self.assertEqual(self.status({"mode": "live", "capture_status": "failed"}).state,
                         TrafficState.CAPTURE_FAILED.value)
        self.assertEqual(self.status({"mode": "live", "capture_status": "completed",
                                      "analysis_status": "failed"}).state,
                         TrafficState.ANALYSIS_FAILED.value)
        self.assertEqual(self.status({"mode": "live", "capture_status": "completed",
                                      "analysis_status": "completed", "packets_captured": 0,
                                      "packets_analyzed": 0}).state,
                         TrafficState.CAPTURED_NO_PACKETS.value)

    def test_findings_and_protocols_are_aggregated_without_blanks(self):
        status = self.status(
            {"mode": "live", "capture_status": "completed", "analysis_status": "completed",
             "packets_captured": 5, "packets_analyzed": 4,
             "observed_protocols": ["tls", "DNS", "tls"]},
            [{"finding_id": "GDV-TRF-013"}],
            [{"sources": ["nmap", "tshark"]}],
        )
        self.assertEqual(status.state, TrafficState.ANALYZED_WITH_FINDINGS.value)
        self.assertEqual(status.observed_protocols, ("DNS", "TLS"))
        self.assertEqual((status.traffic_finding_count, status.traffic_correlation_count), (1, 1))

    def test_reports_have_one_explicit_empty_result_and_provider_metadata(self):
        result = sample_result()
        result.update(traffic_source=None, traffic_assessments=[], findings=[], correlations=[],
                      assessment_uuid="00000000-0000-4000-8000-000000000001",
                      intelligence_status={"nvd": {"status": "not_assessed"},
                                           "cisa_kev": {"status": "unavailable"},
                                           "searchsploit": {"status": "available"},
                                           "epss": {"status": "disabled"}})
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(result).generate(["html", "markdown"], Path(directory))
            html = Path(generated.paths["html"]).read_text()
            markdown = Path(generated.paths["markdown"]).read_text()
        for output in (html, markdown):
            self.assertIn("Traffic analysis was not requested", output)
            self.assertNotIn("No data was recorded", output)
            self.assertIn("00000000-0000-4000-8000-000000000001", output)
            self.assertIn("NVD", output)


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.manager = ScanManager(temporary_dir=root / "temporary", saved_dir=root / "saved")
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test",
                               "GANDIVA_SCAN_MANAGER": self.manager})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temporary.cleanup()

    def test_job_progress_is_real_monotonic_and_completes(self):
        percents = []

        def scan(_target, **kwargs):
            for stage in ("validating_target", "resolving_target", "nmap_discovery",
                          "network_checks", "http_assessment", "web_fingerprinting",
                          "tls_assessment", "correlation"):
                kwargs["progress_callback"](stage, stage)
                percents.append(self.manager.job(kwargs["assessment_uuid"]).progress_percent)
            result = sample_result()
            result["traffic_source"] = None
            result["traffic_assessments"] = []
            return result

        with patch("gandiva.web.scan_manager.discover_target", side_effect=scan):
            response = self.client.post("/scans/new", data={"target": "host.test"})
            scan_id = response.headers["Location"].split("/")[-2]
            job = self.manager.wait(scan_id)
        self.assertEqual((job.status, job.progress_percent), ("complete", 100))
        self.assertEqual(percents, sorted(percents))
        page = self.client.get(response.headers["Location"])
        self.assertEqual(page.status_code, 302)

    def test_progress_page_green_bar_and_status_validation(self):
        with patch("gandiva.web.scan_manager.discover_target", return_value=sample_result()):
            response = self.client.post("/scans/new", data={"target": "host.test"})
            scan_id = response.headers["Location"].split("/")[-2]
            page = self.client.get(response.headers["Location"])
            self.assertIn(b"progress-bar bg-success", page.data)
            self.assertIn(b"Current stage", page.data)
            self.manager.wait(scan_id)
        self.assertEqual(self.client.get("/scans/not-a-uuid/status").status_code, 404)

    def test_failure_is_sanitized_and_not_persisted(self):
        with patch("gandiva.web.scan_manager.discover_target",
                   side_effect=RuntimeError("failure <script>stack-secret</script>")):
            response = self.client.post("/scans/new", data={"target": "host.test"})
            scan_id = response.headers["Location"].split("/")[-2]
            job = self.manager.wait(scan_id)
        self.assertEqual(job.status, "failed")
        self.assertFalse(job.result_available)
        self.assertIsNone(self.manager.get(scan_id))
        payload = self.client.get(f"/scans/{scan_id}/status").get_json()
        self.assertNotIn("Traceback", str(payload))


if __name__ == "__main__":
    unittest.main()
