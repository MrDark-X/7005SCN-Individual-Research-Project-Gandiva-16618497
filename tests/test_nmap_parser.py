"""Unit tests for Nmap XML parsing."""

import unittest

from gandiva.integrations.nmap_parser import NmapParseError, parse_nmap_xml


SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="server.example.test" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0" extrainfo="Ubuntu"/>
      </port>
      <port protocol="udp" portid="53"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>
"""


class NmapParserTests(unittest.TestCase):
    """Verify host and service extraction from representative XML."""

    def test_parses_host_and_service_fields(self) -> None:
        result = parse_nmap_xml(SAMPLE_XML)
        host = result["hosts"][0]
        service = result["services"][0]
        self.assertEqual(host["target_address"], "192.0.2.10")
        self.assertEqual(host["hostname"], "server.example.test")
        self.assertEqual(host["host_status"], "up")
        self.assertEqual(
            service,
            {
                "target_address": "192.0.2.10",
                "hostname": "server.example.test",
                "host_status": "up",
                "protocol": "tcp",
                "port_number": 443,
                "port_state": "open",
                "service_name": "https",
                "product": "nginx",
                "version": "1.24.0",
                "extra_information": "Ubuntu",
            },
        )

    def test_missing_service_metadata_uses_clear_defaults(self) -> None:
        service = parse_nmap_xml(SAMPLE_XML)["services"][1]
        self.assertEqual(service["service_name"], "unknown")
        self.assertEqual(service["product"], "")
        self.assertEqual(service["version"], "")
        self.assertEqual(service["extra_information"], "")

    def test_empty_scan_is_serialisable_shape(self) -> None:
        self.assertEqual(parse_nmap_xml("<nmaprun/>"), {"hosts": [], "services": []})

    def test_rejects_malformed_or_wrong_xml(self) -> None:
        for xml in ("<nmaprun>", "<notnmap />"):
            with self.subTest(xml=xml), self.assertRaises(NmapParseError):
                parse_nmap_xml(xml)


if __name__ == "__main__":
    unittest.main()
