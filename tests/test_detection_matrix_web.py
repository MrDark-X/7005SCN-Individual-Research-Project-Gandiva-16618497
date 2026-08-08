"""Detection Matrix v1.5 web-rule false-positive and secrecy tests."""

import json
import unittest

from gandiva.detections.web import detect_web_findings
from gandiva.integrations.http_client import CORS_TEST_ORIGIN, _cookie_metadata
from gandiva.models.http import CookieEvidence, HttpResponseEvidence


def response(**overrides):
    values = dict(target="host.test", url="https://host.test:443/", port=443, scheme="https",
                  status_code=200, response_headers={}, final_url="https://host.test:443/",
                  response_length=100, server_header="", content_type="text/html",
                  response_body="<html><title>Application</title></html>")
    values.update(overrides)
    return HttpResponseEvidence(**values)


def rule(item, finding_id):
    return [finding for finding in detect_web_findings([item]) if finding["finding_id"] == finding_id]


class DetectionMatrixWebTests(unittest.TestCase):
    def test_trace_200_positive_and_rejections_negative(self):
        self.assertTrue(rule(response(trace_status_code=200), "GDV-WEB-007"))
        for status in (403, 405, 501):
            with self.subTest(status=status):
                self.assertEqual(rule(response(trace_status_code=status), "GDV-WEB-007"), [])
        self.assertEqual(rule(response(response_headers={"allow": "GET, TRACE"}), "GDV-WEB-007"), [])

    def test_conservative_default_page_signatures(self):
        cases = (
            ("<title>Apache2 Ubuntu Default Page</title> It works", "Apache"),
            ("<title>Welcome to nginx!</title> Thank you for using nginx", "nginx"),
            ("<title>phpinfo()</title><h1>PHP Version 8.3</h1>", "phpinfo"),
            ("<title>Grafana</title><script src='/public/build/app.js'>", "Grafana"),
        )
        for body, marker in cases:
            with self.subTest(marker=marker):
                self.assertIn(marker.lower(), rule(response(response_body=body), "GDV-WEB-009")[0]["evidence"].lower())
        for body in ("<title>Login</title>", "Welcome to our website"):
            self.assertEqual(rule(response(response_body=body), "GDV-WEB-009"), [])

    def test_cookie_secure_httponly_and_deletion_controls(self):
        session = CookieEvidence("sessionid", False, False, False, True)
        findings = detect_web_findings([response(cookies=(session,))])
        ids = {item["finding_id"] for item in findings}
        self.assertTrue({"GDV-WEB-010", "GDV-WEB-011"}.issubset(ids))
        serialised = json.dumps(findings)
        self.assertIn("sessionid", serialised)
        self.assertNotIn("actual-cookie-value", serialised)
        secure = CookieEvidence("sessionid", True, True, False, True)
        deleted = CookieEvidence("sessionid", False, False, True, True)
        for cookie in (secure, deleted):
            self.assertEqual(rule(response(cookies=(cookie,)), "GDV-WEB-010"), [])
            self.assertEqual(rule(response(cookies=(cookie,)), "GDV-WEB-011"), [])

    def test_cookie_parser_discards_value(self):
        cookie = _cookie_metadata("sessionid=actual-cookie-value; Path=/; HttpOnly")
        self.assertIsNotNone(cookie)
        self.assertNotIn("actual-cookie-value", json.dumps(cookie.__dict__ if hasattr(cookie, "__dict__") else {"name": cookie.name}))
        cleanup = _cookie_metadata("sessionid=value; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
        self.assertTrue(cleanup.deletion)
        self.assertFalse(_cookie_metadata("outside=value").likely_session)

    def test_cors_reflection_credentials_and_negative_controls(self):
        reflected = response(cors_test_origin=CORS_TEST_ORIGIN, cors_allow_origin=CORS_TEST_ORIGIN)
        self.assertEqual(rule(reflected, "GDV-WEB-012")[0]["severity"], "medium")
        credentialed = response(cors_test_origin=CORS_TEST_ORIGIN, cors_allow_origin=CORS_TEST_ORIGIN, cors_allow_credentials=True)
        self.assertEqual(rule(credentialed, "GDV-WEB-012")[0]["severity"], "high")
        self.assertEqual(rule(response(cors_allow_origin="https://trusted.example"), "GDV-WEB-012"), [])
        self.assertEqual(rule(response(cors_allow_origin="*", content_type="text/css"), "GDV-WEB-012"), [])
        wildcard_json = rule(response(cors_allow_origin="*", content_type="application/json"), "GDV-WEB-012")[0]
        self.assertEqual(wildcard_json["severity"], "medium")


if __name__ == "__main__":
    unittest.main()
