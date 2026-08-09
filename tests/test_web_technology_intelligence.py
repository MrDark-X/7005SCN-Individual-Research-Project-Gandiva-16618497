"""Offline V2-F technology, cache, and intelligence tests."""

import unittest

from gandiva.detections.web import detect_web_findings, fingerprint_web_technologies
from gandiva.intelligence import FixtureIntelligenceProvider, IntelligenceMatcher, IntelligenceRecord
from gandiva.models.http import CookieEvidence, HttpResponseEvidence
from gandiva.models.http_probe import EndpointProbeEvidence


def response(**overrides):
    values = dict(target="host.test", url="https://host.test:443/", port=443, scheme="https", status_code=200,
                  response_headers={}, final_url="https://host.test:443/", response_length=100,
                  server_header="", content_type="text/html", referrer_policy="x", permissions_policy="x",
                  response_body="<html>app</html>")
    values.update(overrides)
    return HttpResponseEvidence(**values)


def ids(item, probes=()):
    return {finding["finding_id"] for finding in detect_web_findings([item], probes)}


class TechnologyTests(unittest.TestCase):
    def test_web_server_normalization_is_informational(self):
        item = response(server_header="nginx/1.24.0", response_headers={"server": "nginx/1.24.0"})
        found = fingerprint_web_technologies([item])
        self.assertEqual((found[0].product, found[0].version, found[0].confidence), ("nginx", "1.24.0", "high"))
        finding = [f for f in detect_web_findings([item]) if f["finding_id"] == "GDV-WEB-033"][0]
        self.assertEqual(finding["severity"], "informational")
        self.assertNotIn("vulnerable", finding["description"].lower())

    def test_framework_requires_distinctive_signal(self):
        self.assertIn("GDV-WEB-034", ids(response(response_headers={"x-powered-by": "Express"})))
        self.assertNotIn("GDV-WEB-034", ids(response(response_headers={"x-powered-by": "unknown"})))
        probe = EndpointProbeEvidence("host.test", "https://host.test/actuator", "/actuator", 443, "https", 200,
                                      "application/json", 10, "bounded_get", "Actuator root", "actuator", False, False)
        self.assertIn("GDV-WEB-034", ids(response(), (probe,)))

    def test_cms_generator_and_generic_page_control(self):
        wordpress = response(response_body='<meta name="generator" content="WordPress 6.6">')
        self.assertIn("GDV-WEB-035", ids(wordpress))
        self.assertNotIn("GDV-WEB-035", ids(response(response_body="Welcome to our blog")))
        self.assertNotIn("GDV-WEB-035", ids(response(
            response_body="Documentation mentions WordPress and wp-content/ as plain text.")))
        self.assertIn("GDV-WEB-035", ids(response(
            response_body='<link rel="https://api.w.org/" href="/wp-json/">')))

    def test_product_specific_platform_not_generic_login(self):
        jenkins = response(response_headers={"x-jenkins": "2.452"}, response_body="Jenkins")
        self.assertIn("GDV-WEB-036", ids(jenkins))
        self.assertNotIn("GDV-WEB-036", ids(response(response_body="<title>Login</title>")))

    def test_sensitive_cache_controls_are_context_gated(self):
        session = CookieEvidence("sessionid", True, True, False, True, "lax")
        self.assertIn("GDV-WEB-037", ids(response(cookies=(session,))))
        self.assertNotIn("GDV-WEB-037", ids(response(cookies=(session,), response_headers={"cache-control": "no-store"})))
        self.assertNotIn("GDV-WEB-037", ids(response()))


class IntelligenceTests(unittest.TestCase):
    def test_offline_match_states(self):
        record = IntelligenceRecord("OFFLINE-001", "nginx", "1.24.0", "high", summary="fixture")
        matcher = IntelligenceMatcher(FixtureIntelligenceProvider([record]))
        exact = matcher.match(fingerprint_web_technologies([response(server_header="nginx/1.24.0")])[0])
        self.assertEqual((exact.status, exact.confidence, exact.reference_id), ("exact_match", "high", "OFFLINE-001"))
        self.assertEqual(matcher.match(exact.fingerprint.__class__("nginx")).status, "insufficient_version")
        self.assertEqual(matcher.match(exact.fingerprint.__class__("Apache", "2.4")).status, "unknown")


if __name__ == "__main__":
    unittest.main()
