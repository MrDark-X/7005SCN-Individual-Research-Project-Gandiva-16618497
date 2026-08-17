"""Unit tests for passive traffic findings and unified reporting."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gandiva.core.scanner import discover_target
from gandiva.core.traffic import TrafficAssessmentResult
from gandiva.detections.network import summarise_findings
from gandiva.detections.traffic import detect_traffic_findings
from gandiva.models.traffic import TrafficEvidence
from gandiva.utils.redaction import REDACTED, redact_sensitive


def packet(**overrides: object) -> TrafficEvidence:
    """Build representative packet evidence."""
    values: dict[str, object] = {
        "source_file": "fixture.pcap",
        "capture_interface": "",
        "timestamp": "1720000000.5",
        "src_ip": "192.0.2.5",
        "dst_ip": "192.0.2.10",
        "src_port": 50123,
        "dst_port": 80,
        "transport_protocol": "tcp",
        "application_protocol": "http",
        "protocol_version": "",
        "info": "HTTP GET request observed.",
        "evidence_type": "http_traffic",
    }
    values.update(overrides)
    return TrafficEvidence(**values)  # type: ignore[arg-type]


def ids(items: list[TrafficEvidence], **options: int) -> set[str]:
    """Return finding identifiers."""
    return {
        item["finding_id"]
        for item in detect_traffic_findings(items, **options)
    }


NMAP_XML = """<nmaprun><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="25"><state state="open"/>
<service name="smtp"/></port></ports></host></nmaprun>"""


class TrafficDetectionTests(unittest.TestCase):
    """Verify passive protocol rules, thresholds, and safe reporting."""

    def test_http_plaintext_detection(self) -> None:
        self.assertIn("GDV-TRF-001", ids([packet()]))

    def test_http_basic_auth_detection_with_redaction(self) -> None:
        item = packet(
            evidence_type="http_basic_auth",
            username_present=True,
            password_present=True,
            info="HTTP Basic authentication material observed; value redacted.",
        )
        findings = detect_traffic_findings([item])
        self.assertIn("GDV-TRF-002", {finding["finding_id"] for finding in findings})
        self.assertNotIn("actual-secret", json.dumps(findings))

    def test_ftp_protocol_and_credentials(self) -> None:
        item = packet(
            application_protocol="ftp",
            dst_port=21,
            evidence_type="ftp_credentials",
            username_present=True,
            password_present=True,
            info="FTP PASS command observed; argument redacted.",
        )
        self.assertTrue(
            {"GDV-TRF-003", "GDV-TRF-004"}.issubset(ids([item]))
        )

    def test_telnet_detection(self) -> None:
        item = packet(
            application_protocol="telnet",
            dst_port=23,
            evidence_type="telnet_command_or_auth",
            info="Telnet data observed; content redacted.",
        )
        self.assertTrue(
            {"GDV-TRF-005", "GDV-TRF-006"}.issubset(ids([item]))
        )

    def test_pop3_detection(self) -> None:
        item = packet(application_protocol="pop3", dst_port=110)
        self.assertIn("GDV-TRF-007", ids([item]))

    def test_smbv1_detection(self) -> None:
        item = packet(application_protocol="smb1", dst_port=445)
        self.assertIn("GDV-TRF-009", ids([item]))

    def test_dns_is_informational(self) -> None:
        item = packet(
            transport_protocol="udp",
            application_protocol="dns",
            dst_port=53,
            dns_query="example.test",
        )
        findings = detect_traffic_findings([item])
        match = next(
            finding for finding in findings if finding["finding_id"] == "GDV-TRF-010"
        )
        self.assertEqual(match["severity"], "informational")

    def test_tcp_reset_threshold(self) -> None:
        below = [packet(tcp_reset=True) for _ in range(4)]
        at_threshold = [packet(tcp_reset=True) for _ in range(5)]
        self.assertNotIn("GDV-TRF-011", ids(below))
        self.assertIn("GDV-TRF-011", ids(at_threshold))

    def test_tcp_reset_threshold_is_per_service_port(self) -> None:
        mixed_ports = [
            packet(dst_port=80, tcp_reset=True) for _ in range(3)
        ] + [
            packet(dst_port=443, tcp_reset=True) for _ in range(2)
        ]
        self.assertNotIn("GDV-TRF-011", ids(mixed_ports))

    def test_syn_scan_threshold_positive(self) -> None:
        packets = [
            packet(dst_port=port, tcp_syn=True, tcp_ack=False)
            for port in range(1000, 1020)
        ]
        self.assertIn("GDV-TRF-012", ids(packets))

    def test_syn_scan_threshold_negative_for_completed_connections(self) -> None:
        attempts = [
            packet(dst_port=port, tcp_syn=True, tcp_ack=False)
            for port in range(1000, 1020)
        ]
        responses = [
            packet(
                src_ip="192.0.2.10",
                dst_ip="192.0.2.5",
                src_port=port,
                dst_port=50123,
                tcp_syn=True,
                tcp_ack=True,
            )
            for port in range(1000, 1020)
        ]
        self.assertNotIn("GDV-TRF-012", ids([*attempts, *responses]))

    def test_traffic_findings_json_serialisation_and_summary(self) -> None:
        findings = detect_traffic_findings(
            [
                packet(),
                packet(
                    transport_protocol="udp",
                    application_protocol="dns",
                    dst_port=53,
                ),
            ]
        )
        json.dumps(findings)
        counts = summarise_findings(findings)
        self.assertEqual(counts["medium"], 1)
        self.assertEqual(counts["informational"], 1)

    def test_recursive_sensitive_key_redaction(self) -> None:
        source = {
            "password": "actual-secret",
            "nested": {"Authorization": "Basic secret", "protocol": "password-auth"},
            "passive_protocol": "pass",
        }
        redacted = redact_sensitive(source)
        self.assertEqual(redacted["password"], REDACTED)
        self.assertEqual(redacted["nested"]["Authorization"], REDACTED)
        self.assertEqual(redacted["passive_protocol"], "pass")

    @patch("gandiva.core.scanner.NmapRunner.run", return_value=NMAP_XML)
    def test_scanner_remains_functional_without_traffic_options(
        self, _nmap: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "192.0.2.10", output_dir=Path(directory), timeout=1
            )
        self.assertEqual(result["traffic_assessments"], [])
        self.assertIsNone(result["traffic_source"])
        self.assertIn("correlations", result)
        self.assertEqual(result["summary"]["total_correlations"], 0)
        self.assertIn("correlations_by_severity", result["summary"])

    @patch("gandiva.core.scanner.NmapRunner.run", return_value=NMAP_XML)
    def test_scanner_does_not_persist_url_path_or_query(
        self, _nmap: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "https://example.test/private?token=planted-query-secret",
                output_dir=Path(directory),
                timeout=1,
            )
        encoded = json.dumps(result)
        self.assertEqual(result["input_target"], "example.test")
        self.assertNotIn("private", encoded)
        self.assertNotIn("planted-query-secret", encoded)

    @patch("gandiva.core.scanner.NmapRunner.run", return_value=NMAP_XML)
    def test_traffic_failure_does_not_crash_overall_scan(
        self, _nmap: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.pcap"
            result = discover_target(
                "192.0.2.10",
                output_dir=Path(directory),
                timeout=1,
                pcap=missing,
            )
        self.assertTrue(result["hosts"])
        self.assertIn("not found", result["traffic_source"]["error"])

    @patch("gandiva.core.scanner.assess_traffic", return_value=TrafficAssessmentResult(
        assessments=[], findings=[], source={"mode": "offline", "packets_captured": 0,
                                             "packets_analyzed": 0, "protocols": ()}))
    def test_live_capture_spans_nmap_and_is_always_cleaned(self, traffic) -> None:
        events = []
        with tempfile.TemporaryDirectory() as directory:
            capture_file = Path(directory) / "capture.pcapng"
            capture_file.write_bytes(b"pcap")

            class Session:
                interface = "eth0"
                duration = 1.25
                error = None

                def __init__(self, *_args): pass
                def start(self): events.append("capture-start"); return True
                def stop(self): events.append("capture-stop"); return capture_file
                def cleanup(self): events.append("capture-cleanup"); capture_file.unlink(missing_ok=True)

            def nmap(*_args, **_kwargs):
                events.append("nmap")
                return NMAP_XML

            with patch("gandiva.core.scanner.LiveCaptureSession", Session), \
                    patch("gandiva.core.scanner.NmapRunner.run", side_effect=nmap):
                result = discover_target(
                    "192.0.2.10", output_dir=Path(directory) / "nmap",
                    traffic_output_dir=Path(directory) / "traffic",
                    capture_interface="eth0", capture_seconds=10,
                    enable_vulnerability_intelligence=False,
                )
        self.assertLess(events.index("capture-start"), events.index("nmap"))
        self.assertLess(events.index("nmap"), events.index("capture-stop"))
        self.assertEqual(events[-1], "capture-cleanup")
        self.assertFalse(capture_file.exists())
        self.assertEqual(result["traffic_source"]["mode"], "live")
        self.assertEqual(result["traffic_source"]["capture_duration_seconds"], 1.25)
        traffic.assert_called_once()

    def test_unavailable_live_capture_is_nonfatal(self) -> None:
        class UnavailableSession:
            error = "Traffic capture unavailable: permission denied"
            def __init__(self, *_args): pass
            def start(self): return False
            def cleanup(self): pass

        with tempfile.TemporaryDirectory() as directory, \
                patch("gandiva.core.scanner.LiveCaptureSession", UnavailableSession), \
                patch("gandiva.core.scanner.NmapRunner.run", return_value=NMAP_XML):
            result = discover_target(
                "192.0.2.10", output_dir=Path(directory),
                capture_interface="eth0", enable_vulnerability_intelligence=False,
            )
        self.assertTrue(result["hosts"])
        self.assertIn("unavailable", result["traffic_source"]["error"].lower())

    @patch(
        "gandiva.core.scanner.assess_traffic",
        return_value=TrafficAssessmentResult(
            assessments=[
                {
                    "evidence_type": "ftp_credentials",
                    "password": "actual-secret",
                    "password_present": True,
                }
            ],
            findings=[],
            source={"mode": "offline", "source_file": "fixture.pcap"},
        ),
    )
    @patch("gandiva.core.scanner.NmapRunner.run", return_value=NMAP_XML)
    def test_no_plaintext_password_in_serialised_report(
        self, _nmap: object, _traffic: object
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target(
                "192.0.2.10", output_dir=Path(directory), timeout=1
            )
            serialised = json.dumps(result)
        self.assertNotIn("actual-secret", serialised)
        self.assertIn(REDACTED, serialised)


if __name__ == "__main__":
    unittest.main()
