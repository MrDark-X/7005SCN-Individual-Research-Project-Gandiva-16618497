"""Unit tests for the network detection engine."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gandiva.core.scanner import discover_target
from gandiva.detections.network import (
    detect_network_findings,
    summarise_findings,
)
from gandiva.models.http import HttpResponseEvidence
from gandiva.models.tls import TlsEvidence


def scan_with_service(
    *,
    port: int = 443,
    state: str = "open",
    protocol: str = "tcp",
    name: str = "https",
    product: str = "nginx",
    version: str = "1.24.0",
    host_status: str = "up",
) -> dict[str, object]:
    """Build a representative parsed Nmap result."""
    service = {
        "target_address": "192.0.2.10",
        "hostname": "server.example.test",
        "host_status": host_status,
        "protocol": protocol,
        "port_number": port,
        "port_state": state,
        "service_name": name,
        "product": product,
        "version": version,
        "extra_information": "",
    }
    return {
        "hosts": [
            {
                "target_address": "192.0.2.10",
                "hostname": "server.example.test",
                "host_status": host_status,
                "services": [service],
            }
        ],
        "services": [service],
    }


def findings_by_id(
    scan_result: dict[str, object], finding_id: str
) -> list[dict[str, object]]:
    """Return findings matching one rule identifier."""
    return [
        finding
        for finding in detect_network_findings(scan_result)
        if finding["finding_id"] == finding_id
    ]


class NetworkDetectionTests(unittest.TestCase):
    """Verify network rule behavior and report aggregation."""

    def test_reachable_host_is_informational(self) -> None:
        finding = findings_by_id(scan_with_service(), "GDV-NET-001")[0]
        self.assertEqual(finding["severity"], "informational")
        self.assertEqual(finding["target"], "192.0.2.10")
        self.assertIsNone(finding["port"])

    def test_open_tcp_port_is_informational(self) -> None:
        finding = findings_by_id(scan_with_service(), "GDV-NET-002")[0]
        self.assertEqual(finding["severity"], "informational")
        self.assertEqual(finding["port"], 443)
        self.assertEqual(finding["protocol"], "tcp")

    def test_identified_service_is_informational(self) -> None:
        finding = findings_by_id(scan_with_service(), "GDV-NET-004")[0]
        self.assertEqual(finding["severity"], "informational")
        self.assertIn("https", str(finding["evidence"]))

    def test_identified_product_and_version_is_informational(self) -> None:
        finding = findings_by_id(scan_with_service(), "GDV-NET-005")[0]
        self.assertEqual(finding["severity"], "informational")
        self.assertIn("nginx", str(finding["evidence"]))
        self.assertIn("1.24.0", str(finding["evidence"]))

    def test_risky_smtp_service_is_low_exposure_with_recommendation(self) -> None:
        finding = findings_by_id(
            scan_with_service(
                port=25, name="smtp", product="Postfix", version="3.8"
            ),
            "GDV-NET-007",
        )[0]
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["finding_class"], "exposure")
        self.assertIn("SMTP", str(finding["title"]))
        self.assertTrue(finding["recommendation"])

    def test_risky_telnet_presence_is_low_exposure_with_recommendation(self) -> None:
        finding = findings_by_id(
            scan_with_service(port=23, name="telnet", product="", version=""),
            "GDV-NET-007",
        )[0]
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["finding_class"], "exposure")
        self.assertIn("SSH", str(finding["recommendation"]))

    def test_safe_https_service_is_not_flagged_as_risky(self) -> None:
        self.assertEqual(findings_by_id(scan_with_service(), "GDV-NET-007"), [])

    def test_only_open_tcp_ports_generate_port_findings(self) -> None:
        closed = findings_by_id(
            scan_with_service(state="closed"), "GDV-NET-002"
        )
        udp = findings_by_id(
            scan_with_service(protocol="udp"), "GDV-NET-002"
        )
        self.assertEqual(closed, [])
        self.assertEqual(udp, [])

    def test_severity_summary_includes_zero_counts(self) -> None:
        findings = detect_network_findings(
            scan_with_service(
                port=25, name="smtp", product="Postfix", version="3.8"
            )
        )
        self.assertEqual(
            summarise_findings(findings),
            {
                "informational": 4,
                "low": 1,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },
        )

    def test_findings_are_json_serialisable(self) -> None:
        json.dumps(detect_network_findings(scan_with_service()))

    @patch("gandiva.core.scanner.NmapRunner.run", return_value="""<nmaprun>
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="25"><state state="open"/>
      <service name="smtp" product="Postfix" version="3.8"/></port></ports></host>
      </nmaprun>""")
    def test_enhanced_json_report_is_saved(self, _mock_run: object) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "192.0.2.10", output_dir=Path(directory), timeout=1
            )
            report_path = Path(result["output_files"]["json"])
            saved = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["summary"]["total_findings"], 5)
        self.assertEqual(saved["summary"]["by_severity"]["low"], 1)
        risky = next(item for item in saved["findings"] if item["finding_id"] == "GDV-NET-007")
        self.assertEqual(risky["finding_class"], "exposure")
        self.assertEqual(risky["internet_exposure"], "unknown")
        self.assertEqual(saved["hosts"], result["hosts"])
        self.assertEqual(saved["findings"], result["findings"])

    @patch(
        "gandiva.core.scanner.HttpProbePlanner.assess", return_value=[]
    )
    @patch(
        "gandiva.core.scanner.HttpClient.assess",
        return_value=HttpResponseEvidence(
            target="example.test",
            url="http://example.test:80/",
            port=80,
            scheme="http",
            status_code=200,
            response_headers={},
            final_url="http://example.test:80/",
            response_length=0,
            server_header="",
            content_type="text/html",
        ),
    )
    @patch("gandiva.core.scanner.NmapRunner.run", return_value="""<nmaprun>
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http"/></port></ports></host></nmaprun>""")
    def test_http_assessment_is_saved_in_unified_report(
        self, _mock_nmap: object, _mock_http: object, _mock_probes: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "example.test", output_dir=Path(directory), timeout=1
            )
            saved = json.loads(
                Path(result["output_files"]["json"]).read_text(encoding="utf-8")
            )
        self.assertEqual(saved["http_assessments"][0]["status_code"], 200)
        finding_ids = {item["finding_id"] for item in saved["findings"]}
        self.assertIn("GDV-NET-001", finding_ids)
        self.assertIn("GDV-WEB-001", finding_ids)
        self.assertEqual(
            saved["summary"]["total_findings"], len(saved["findings"])
        )

    @patch(
        "gandiva.core.scanner.TlsClient.assess",
        return_value=TlsEvidence(
            target="192.0.2.10",
            hostname="example.test",
            port=443,
            certificate_trusted=False,
            certificate_self_signed=None,
            hostname_matches=True,
            negotiated_tls_version="TLSv1.2",
            negotiated_cipher="AES256-GCM-SHA384",
            supported_tls_versions=("TLSv1.2",),
            supported_ciphers=("AES256-GCM-SHA384",),
            error="unable to get local issuer certificate",
        ),
    )
    @patch(
        "gandiva.core.scanner.HttpClient.assess",
        return_value=HttpResponseEvidence(
            target="example.test",
            url="https://example.test:443/",
            port=443,
            scheme="https",
            status_code=None,
            response_headers={},
            final_url="https://example.test:443/",
            response_length=0,
            server_header="",
            content_type="",
            error="certificate verification failed",
            certificate_error=True,
        ),
    )
    @patch("gandiva.core.scanner.NmapRunner.run", return_value="""<nmaprun>
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="443"><state state="open"/>
      <service name="https"/></port></ports></host></nmaprun>""")
    def test_tls_assessment_is_saved_in_unified_report(
        self, _mock_nmap: object, _mock_http: object, _mock_tls: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "example.test", output_dir=Path(directory), timeout=1
            )
            saved = json.loads(
                Path(result["output_files"]["json"]).read_text(encoding="utf-8")
            )
        self.assertFalse(saved["tls_assessments"][0]["certificate_trusted"])
        finding_ids = {item["finding_id"] for item in saved["findings"]}
        self.assertIn("GDV-TLS-002", finding_ids)
        self.assertEqual(
            saved["summary"]["total_findings"], len(saved["findings"])
        )


if __name__ == "__main__":
    unittest.main()
