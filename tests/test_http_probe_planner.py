"""Offline tests for bounded V2-B2 HTTP endpoint probes."""

import json
import unittest
from unittest.mock import MagicMock, patch

from gandiva.detections.network import summarise_findings
from gandiva.detections.web import detect_web_findings
from gandiva.integrations.http_probe_planner import (
    DEFAULT_MAX_PROBES, MAX_PROBE_BYTES, MAX_ROBOTS_PATHS, HttpProbePlanner,
    ProbePlannerConfig, _Response, _classify, _is_soft_404,
)
from gandiva.models.http import WebEndpoint
from gandiva.models.http_probe import EndpointProbeEvidence
from gandiva.reporting.csv_report import render_csv
from gandiva.reporting.html_report import render_html
from gandiva.reporting.markdown_report import render_markdown


def raw(body, content_type="text/plain", *, status=200, truncated=False, length=None, disposition=""):
    encoded = body if isinstance(body, bytes) else body.encode()
    return _Response(status, content_type, len(encoded) if length is None else length,
                     disposition, encoded, truncated)


def probe(category, signature, severity="medium", metadata=None, path="/test", truncated=False):
    return EndpointProbeEvidence("host.test", f"https://host.test:443{path}", path, 443, "https",
                                 200, "text/plain", 100, "bounded_get", signature,
                                 category, True, truncated, severity_hint=severity,
                                 metadata=metadata or {})


class SignatureTests(unittest.TestCase):
    def test_diagnostic_positive_and_false_positive_controls(self):
        self.assertTrue(_classify("diagnostic", "/server-status", raw("Apache Server Status for host Server Version: x Server Uptime: 1")))
        self.assertIsNone(_classify("diagnostic", "/status", raw("System status page")))
        self.assertIsNone(_classify("diagnostic", "/debug", raw("<title>Login</title>", status=302)))

    def test_api_documentation_signatures(self):
        self.assertEqual(_classify("api_docs", "/swagger-ui.html", raw("<div id=swagger-ui>Swagger OpenAPI</div>"))[0], "Swagger UI")
        schema = _classify("api_docs", "/openapi.json", raw('{"openapi":"3.1.0","paths":{"/pets":{}}}', "application/json"))
        self.assertEqual(schema[0], "OpenAPI schema")
        self.assertIsNone(_classify("api_docs", "/api-docs", raw('{"message":"generic"}', "application/json")))
        self.assertEqual(schema[1], "low")

    def test_actuator_severity_and_generic_health(self):
        root = _classify("actuator", "/actuator", raw('{"_links":{"self":{"href":"/actuator"}}}', "application/json"))
        basic = _classify("actuator", "/actuator/health", raw('{"status":"UP"}', "application/json"))
        sensitive = _classify("actuator", "/actuator/env", raw('{"propertySources":[{"name":"redacted"}]}', "application/json"))
        self.assertEqual((root[1], basic[1], sensitive[1]), ("medium", "low", "high"))
        self.assertIsNone(_classify("actuator", "/health", raw('{"health":"ok"}', "application/json")))

    def test_metrics_signature_generic_text_and_truncation(self):
        metrics = _classify("metrics", "/metrics", raw("# HELP process_cpu CPU\n# TYPE process_cpu gauge\nprocess_cpu 1", truncated=True))
        self.assertEqual(metrics[0], "Prometheus/OpenMetrics exposition")
        self.assertEqual(metrics[1], "medium")
        self.assertIsNone(_classify("metrics", "/metrics", raw("requests 12\nusers 2")))

    def test_sensitive_health_requires_detailed_indicators(self):
        detailed = _classify("health", "/health", raw('{"components":{"database":{"status":"UP"}},"version":"1"}', "application/json"))
        self.assertIsNotNone(detailed)
        self.assertIsNone(_classify("health", "/health", raw("OK")))
        self.assertIsNone(_classify("health", "/status", raw('{"status":"green"}', "application/json")))

    def test_source_control_signatures(self):
        cases = (("/.git/HEAD", "ref: refs/heads/main\n"),
                 ("/.git/config", "[core]\nrepositoryformatversion = 0\nremote = planted-secret"),
                 ("/.svn/entries", "12\n"), ("/.hg/requires", "revlogv1\nstore\n"))
        for path, body in cases:
            with self.subTest(path=path):
                result = _classify("source_control", path, raw(body))
                self.assertIsNotNone(result)
                self.assertNotIn("planted-secret", json.dumps(result))

    def test_environment_requires_multiple_markers_and_discards_values(self):
        body = "APP_ENV=production\nDB_HOST=internal\nSECRET_KEY=planted-env-secret\n"
        result = _classify("environment", "/.env", raw(body, truncated=True))
        self.assertEqual(result[0], "Environment-style configuration markers; values redacted")
        self.assertNotIn("planted-env-secret", json.dumps(result))
        self.assertIsNone(_classify("environment", "/.env", raw("colour=blue")))

    def test_artifact_signatures_without_content_retention(self):
        archive = _classify("artifact", "/backup.zip", raw(b"PK\x03\x04planted-archive-secret"))
        sql = _classify("artifact", "/database.sql", raw("-- MySQL dump\nINSERT INTO users VALUES ('planted-sql-secret')"))
        config = _classify("artifact", "/config.php.bak", raw("<?php $password='planted-config-secret';"))
        self.assertEqual((archive[3]["artifact_category"], sql[3]["artifact_category"], config[3]["artifact_category"]),
                         ("archive", "database_dump", "configuration_backup"))
        self.assertNotIn("planted", json.dumps((archive, sql, config)))

    def test_robots_and_sitemap_are_bounded_and_not_generic(self):
        robots_body = "\n".join(f"Disallow: /{name}/planted-path-secret" for name in
                                ("admin", "private", "internal", "backup", "debug", "staging"))
        robots = _classify("robots", "/robots.txt", raw(robots_body))
        self.assertEqual(len(robots[3]["disclosed_paths"]), MAX_ROBOTS_PATHS)
        self.assertNotIn("planted-path-secret", json.dumps(robots))
        self.assertIsNone(_classify("robots", "/robots.txt", raw("Disallow: /images\nAllow: /public")))
        sitemap = _classify("sitemap", "/sitemap.xml", raw("<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'><url><loc>https://host.test/a</loc></url></urlset>", "application/xml"))
        self.assertEqual(sitemap[3]["url_count"], 1)
        self.assertIsNone(_classify("sitemap", "/sitemap.xml", raw("<root><item>x</item></root>", "application/xml")))

    def test_soft_404_requires_matching_normalized_body(self):
        baseline = raw("<html>Not found /.__gandiva_absent_x</html>")
        candidate = raw("<html>Not found /.git/HEAD</html>")
        self.assertTrue(_is_soft_404(baseline, candidate, "/.__gandiva_absent_x", "/.git/HEAD"))


class PlannerSafetyTests(unittest.TestCase):
    def test_request_limit_duplicate_suppression_failures_and_no_crawl(self):
        planner = HttpProbePlanner(ProbePlannerConfig(max_probes=5))
        calls = []
        def request(_endpoint, path, _limit):
            calls.append(path)
            if path == "/server-info":
                raise TimeoutError("planted-secret")
            return raw("not a signature", status=404)
        with patch.object(planner, "_request", side_effect=request):
            self.assertEqual(planner.assess(WebEndpoint("host.test", 80, "http")), [])
        self.assertEqual(len(calls), 5)
        self.assertEqual(len(calls), len(set(calls)))
        self.assertTrue(all(path.startswith("/") for path in calls))
        self.assertLessEqual(len(calls), DEFAULT_MAX_PROBES)

    def test_consecutive_transport_failures_stop_probe_plan_early(self):
        planner = HttpProbePlanner(ProbePlannerConfig(max_probes=40, max_consecutive_failures=3))
        with patch.object(planner, "_request", side_effect=TimeoutError("offline")) as request:
            self.assertEqual(planner.assess(WebEndpoint("host.test", 80, "http")), [])
        self.assertEqual(request.call_count, 3)

    @patch("gandiva.integrations.http_probe_planner.http.client.HTTPConnection")
    def test_response_read_is_strictly_bounded(self, connection_class):
        response = MagicMock(status=200)
        response.getheaders.return_value = [("Content-Length", str(MAX_PROBE_BYTES * 10))]
        response.read.return_value = b"x" * 1025
        connection = connection_class.return_value
        connection.getresponse.return_value = response
        result = HttpProbePlanner(ProbePlannerConfig(max_response_bytes=1024))._request(
            WebEndpoint("host.test", 80, "http"), "/.env", 1024)
        response.read.assert_called_once_with(1025)
        self.assertTrue(result.truncated)
        self.assertEqual(len(result.body), 1024)
        self.assertEqual(connection.request.call_args.args[0], "GET")


class DetectionAndReportingTests(unittest.TestCase):
    def test_all_ten_rules_flow_to_summary_and_reports_without_secrets(self):
        categories = (
            ("diagnostic", "diag", "medium", {}), ("api_docs", "swagger", "low", {}),
            ("actuator", "actuator", "high", {"endpoint_type": "environment"}),
            ("metrics", "prometheus", "medium", {}),
            ("health", "health metadata", "medium", {"indicator_names": ["database", "components"]}),
            ("source_control", "Git HEAD", "high", {}),
            ("environment", "environment markers", "critical", {"assignment_count": 3}),
            ("artifact", "database dump", "critical", {"artifact_category": "database_dump"}),
            ("robots", "robots paths", "low", {"disclosed_paths": ["/admin"], "path_count": 1}),
            ("sitemap", "valid sitemap", "informational", {"url_count": 2}),
        )
        probes = [probe(*item) for item in categories]
        detected = detect_web_findings([], probes)
        self.assertTrue({f"GDV-WEB-{number:03d}" for number in range(23, 33)}.issubset(
            {item["finding_id"] for item in detected}))
        counts = summarise_findings(detected)
        report = {"scan_target": "host.test", "hosts": [], "services": [], "http_assessments": [],
                  "http_endpoint_probes": [item.to_dict() for item in probes], "tls_assessments": [],
                  "traffic_assessments": [], "findings": detected, "correlations": [],
                  "summary": {"total_findings": 10, "total_correlations": 0, "by_severity": counts}}
        rendered = json.dumps(report) + render_html(report) + render_markdown(report) + render_csv(report)
        self.assertIn("GDV-WEB-032", rendered)
        for secret in ("planted-env-secret", "planted-sql-secret", "planted-config-secret", "planted-health-secret"):
            self.assertNotIn(secret, rendered)


if __name__ == "__main__":
    unittest.main()
