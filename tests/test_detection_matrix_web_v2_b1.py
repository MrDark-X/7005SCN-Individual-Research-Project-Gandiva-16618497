"""Offline tests for Detection Matrix v2.0 phase V2-B1."""

import json
import unittest

from gandiva.detections.network import summarise_findings
from gandiva.detections.web import detect_web_findings
from gandiva.integrations.http_client import _cookie_metadata, _parse_allowed_methods, _parse_csp
from gandiva.models.http import CookieEvidence, HttpResponseEvidence
from gandiva.reporting.csv_report import render_csv
from gandiva.reporting.html_report import render_html
from gandiva.reporting.markdown_report import render_markdown


def response(**overrides):
    values = dict(
        target="app.test", url="https://app.test:443/", port=443, scheme="https",
        status_code=200, response_headers={}, final_url="https://app.test:443/",
        response_length=100, server_header="", content_type="text/html",
        referrer_policy="strict-origin-when-cross-origin",
        permissions_policy="geolocation=()", response_body="<html>Application</html>",
    )
    values.update(overrides)
    return HttpResponseEvidence(**values)


def findings(item, finding_id):
    return [finding for finding in detect_web_findings([item]) if finding["finding_id"] == finding_id]


class WebV2B1Tests(unittest.TestCase):
    def test_missing_and_present_referrer_policy(self):
        self.assertTrue(findings(response(referrer_policy=""), "GDV-WEB-013"))
        self.assertFalse(findings(response(), "GDV-WEB-013"))

    def test_missing_and_present_permissions_policy(self):
        self.assertTrue(findings(response(permissions_policy=""), "GDV-WEB-014"))
        self.assertFalse(findings(response(), "GDV-WEB-014"))

    def test_cross_origin_isolation_applicability_and_completion(self):
        applicable = response(cross_origin_isolation_relevant=True)
        self.assertTrue(findings(applicable, "GDV-WEB-015"))
        self.assertFalse(findings(response(cross_origin_isolation_relevant=False), "GDV-WEB-015"))
        complete = response(cross_origin_isolation_relevant=True,
                            cross_origin_opener_policy="same-origin",
                            cross_origin_embedder_policy="require-corp",
                            cross_origin_resource_policy="same-origin")
        self.assertFalse(findings(complete, "GDV-WEB-015"))

    def test_csp_unsafe_inline_requires_existing_relevant_directive(self):
        unsafe = response(csp_directives={"script-src": ("'self'", "'unsafe-inline'")})
        self.assertTrue(findings(unsafe, "GDV-WEB-016"))
        self.assertFalse(findings(response(csp_directives={"script-src": ("'self'",)}), "GDV-WEB-016"))
        self.assertFalse(findings(response(csp_directives={}), "GDV-WEB-016"))

    def test_csp_unsafe_eval_and_malformed_policy(self):
        unsafe = response(csp_directives={"default-src": ("'self'", "'unsafe-eval'")})
        self.assertTrue(findings(unsafe, "GDV-WEB-017"))
        self.assertFalse(findings(response(csp_directives={"script-src": ("'self'",)}), "GDV-WEB-017"))
        malformed = _parse_csp(";;; !!! ; script src 'unsafe-eval'; object-src 'none'")
        self.assertNotIn("script-src", malformed)
        self.assertFalse(findings(response(csp_directives=malformed), "GDV-WEB-017"))

    def test_session_cookie_samesite_controls(self):
        missing = CookieEvidence("sessionid", True, True, False, True, None)
        present = CookieEvidence("sessionid", True, True, False, True, "lax")
        deleted = CookieEvidence("sessionid", False, False, True, True, None)
        preference = CookieEvidence("theme", False, False, False, False, None)
        self.assertTrue(findings(response(cookies=(missing,)), "GDV-WEB-018"))
        for cookie in (present, deleted, preference):
            with self.subTest(cookie=cookie.name, samesite=cookie.samesite):
                self.assertFalse(findings(response(cookies=(cookie,)), "GDV-WEB-018"))

    def test_samesite_none_requires_secure_and_never_retains_value(self):
        cookie = _cookie_metadata("sessionid=planted-cookie-secret; SameSite=NoNe; HttpOnly")
        self.assertEqual(cookie.samesite, "none")
        result = findings(response(cookies=(cookie,)), "GDV-WEB-019")
        self.assertEqual(result[0]["severity"], "high")
        self.assertNotIn("planted-cookie-secret", json.dumps(result))
        secure = _cookie_metadata("sessionid=another-secret; SameSite=None; Secure; HttpOnly")
        self.assertFalse(findings(response(cookies=(secure,)), "GDV-WEB-019"))

    def test_options_capability_rules_and_malformed_allow(self):
        ordinary = response(allowed_methods=("GET", "HEAD", "POST", "OPTIONS"))
        self.assertFalse(findings(ordinary, "GDV-WEB-020"))
        risky = response(allowed_methods=("GET", "PATCH", "CONNECT"))
        self.assertTrue(findings(risky, "GDV-WEB-020"))
        self.assertEqual(_parse_allowed_methods("GET, PUT<script>"), ())

    def test_put_delete_indicated_without_active_requests(self):
        both = response(allowed_methods=("GET", "PUT", "DELETE"))
        self.assertTrue(findings(both, "GDV-WEB-021"))
        self.assertTrue(findings(both, "GDV-WEB-022"))
        absent = response(allowed_methods=("GET", "OPTIONS"))
        self.assertFalse(findings(absent, "GDV-WEB-021"))
        self.assertFalse(findings(absent, "GDV-WEB-022"))
        for item in findings(both, "GDV-WEB-021") + findings(both, "GDV-WEB-022"):
            self.assertIn("no ", item["evidence"].lower())

    def test_summary_reports_and_complete_redaction(self):
        cookie = _cookie_metadata("sessionid=planted-cookie-secret; SameSite=None")
        item = response(referrer_policy="", permissions_policy="", cookies=(cookie,),
                        allowed_methods=("PUT", "DELETE"),
                        response_headers={"set-cookie": "[REDACTED]", "authorization": "[REDACTED]"})
        detected = detect_web_findings([item])
        counts = summarise_findings(detected)
        self.assertEqual(sum(counts.values()), len(detected))
        report = {"scan_target": "app.test", "hosts": [], "services": [],
                  "http_assessments": [item.to_dict()], "tls_assessments": [],
                  "traffic_assessments": [], "findings": detected, "correlations": [],
                  "summary": {"total_findings": len(detected), "total_correlations": 0,
                              "by_severity": counts}}
        serialized = json.dumps(report)
        rendered = serialized + render_html(report) + render_markdown(report) + render_csv(report)
        self.assertIn("GDV-WEB-022", rendered)
        for secret in ("planted-cookie-secret", "planted-authorization-secret", "planted-proxy-secret"):
            self.assertNotIn(secret, rendered)


if __name__ == "__main__":
    unittest.main()
