"""Tests for parsing allowlisted TShark output."""

from pathlib import Path
import unittest

from gandiva.integrations.tshark_parser import (
    TsharkParseError,
    parse_tshark_output,
)
from gandiva.integrations.tshark_runner import TSHARK_FIELDS
from gandiva.models.traffic import TsharkOutput


def row(**fields: str) -> str:
    """Build one quoted tabular TShark row."""
    values = {field: "" for field in TSHARK_FIELDS}
    values.update(fields)
    return "\t".join(f'"{values[field]}"' for field in TSHARK_FIELDS)


class TsharkParserTests(unittest.TestCase):
    """Verify safe metadata and marker parsing."""

    def test_valid_offline_pcap_parsing(self) -> None:
        packet = row(
            **{
                "frame.number": "7",
                "frame.time_epoch": "1720000000.5",
                "ip.src": "192.0.2.5",
                "ip.dst": "192.0.2.10",
                "tcp.srcport": "50123",
                "tcp.dstport": "80",
                "frame.protocols": "eth:ip:tcp:http",
                "_ws.col.Protocol": "HTTP",
                "http.request.method": "GET",
            }
        )
        result = parse_tshark_output(
            TsharkOutput(packet, "http_basic\t7\n"),
            source_file=Path("fixture.pcap"),
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].application_protocol, "http")
        self.assertEqual(result[0].evidence_type, "http_basic_auth")
        self.assertTrue(result[0].username_present)
        self.assertTrue(result[0].password_present)
        self.assertIn("redacted", result[0].info)
        self.assertNotIn("actual-secret", result[0].info)

    def test_malformed_tshark_output(self) -> None:
        with self.assertRaises(TsharkParseError):
            parse_tshark_output(
                TsharkOutput("too\tfew\tfields", ""),
                source_file=Path("broken.pcap"),
            )

    def test_tls_packet_metadata_extraction(self) -> None:
        packet = row(
            **{
                "frame.number": "3",
                "ip.src": "192.0.2.5",
                "ip.dst": "192.0.2.10",
                "tcp.srcport": "50123",
                "tcp.dstport": "443",
                "frame.protocols": "eth:ip:tcp:tls",
                "tls.record.version": "0x0303",
                "tls.handshake.version": "0x0304",
                "tls.handshake.ciphersuite": "0x1301",
            }
        )
        item = parse_tshark_output(
            TsharkOutput(packet, ""), source_file=Path("tls.pcapng")
        )[0]
        self.assertEqual(item.application_protocol, "tls")
        self.assertEqual(item.tls_version, "TLS 1.3")
        self.assertEqual(item.tls_cipher, "0x1301")

    def test_ftp_pass_value_is_never_requested_or_stored(self) -> None:
        packet = row(
            **{
                "frame.number": "4",
                "ip.src": "192.0.2.5",
                "ip.dst": "192.0.2.10",
                "tcp.dstport": "21",
                "frame.protocols": "eth:ip:tcp:ftp",
                "ftp.request.command": "PASS",
            }
        )
        item = parse_tshark_output(
            TsharkOutput(packet, ""), source_file=Path("ftp.pcap")
        )[0]
        self.assertTrue(item.password_present)
        self.assertIn("redacted", item.info)
        self.assertNotIn("actual-secret", str(item.to_dict()))

    def test_smtp_auth_marker_without_tls_is_redacted(self) -> None:
        packet = row(**{"frame.number": "12", "ip.src": "192.0.2.5", "ip.dst": "192.0.2.10",
                        "tcp.dstport": "25", "frame.protocols": "eth:ip:tcp:smtp", "_ws.col.Protocol": "SMTP"})
        item = parse_tshark_output(TsharkOutput(packet, "smtp_auth\t12\n"), source_file=Path("mail.pcap"))[0]
        self.assertEqual(item.evidence_type, "smtp_auth_plaintext")
        self.assertTrue(item.smtp_auth_present)
        self.assertFalse(item.tls_active)
        self.assertIn("redacted", item.info.lower())

    def test_smtp_auth_marker_inside_tls_is_not_plaintext(self) -> None:
        packet = row(**{"frame.number": "13", "ip.src": "192.0.2.5", "ip.dst": "192.0.2.10",
                        "tcp.dstport": "465", "frame.protocols": "eth:ip:tcp:tls:smtp", "_ws.col.Protocol": "SMTP"})
        item = parse_tshark_output(TsharkOutput(packet, "smtp_auth\t13\n"), source_file=Path("mail.pcap"))[0]
        self.assertNotEqual(item.evidence_type, "smtp_auth_plaintext")
        self.assertTrue(item.tls_active)


if __name__ == "__main__":
    unittest.main()
