"""Detection Matrix v1.5 network-rule tests."""

import unittest

from gandiva.detections.network import detect_network_findings
from gandiva.integrations.nmap_parser import parse_nmap_xml


def result(port=80, state="open", name="http", product="", os_fingerprint=None):
    service = {"target_address": "192.0.2.10", "hostname": "host.test", "host_status": "up",
               "protocol": "tcp", "port_number": port, "port_state": state,
               "service_name": name, "product": product, "version": "", "extra_information": ""}
    host = {"target_address": "192.0.2.10", "hostname": "host.test", "host_status": "up",
            "services": [service], "os_fingerprint": os_fingerprint}
    return {"hosts": [host], "services": [service]}


def matches(data, rule):
    return [item for item in detect_network_findings(data) if item["finding_id"] == rule]


class DetectionMatrixNetworkTests(unittest.TestCase):
    def test_filtered_port_positive_and_open_negative(self):
        finding = matches(result(state="open|filtered"), "GDV-NET-003")[0]
        self.assertEqual((finding["severity"], finding["confidence"]), ("informational", "high"))
        self.assertIn("open|filtered", finding["evidence"])
        self.assertEqual(matches(result(state="open"), "GDV-NET-003"), [])

    def test_os_fingerprint_confidence_and_absence(self):
        high = matches(result(os_fingerprint={"name": "Linux 5.x", "vendor": "Linux", "family": "Linux", "generation": "5.X", "accuracy": 94, "cpe": "cpe:/o:linux:linux_kernel:5"}), "GDV-NET-006")[0]
        low = matches(result(os_fingerprint={"name": "Possible Unix", "accuracy": 52}), "GDV-NET-006")[0]
        self.assertEqual(high["confidence"], "high")
        self.assertIn("94%", high["evidence"])
        self.assertEqual(low["confidence"], "low")
        self.assertEqual(matches(result(), "GDV-NET-006"), [])

    def test_parser_selects_best_os_candidate(self):
        parsed = parse_nmap_xml('''<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
        <os><osmatch name="Guess" accuracy="60"/><osmatch name="Linux 5.x" accuracy="94"><osclass vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="94"><cpe>cpe:/o:linux:linux_kernel:5</cpe></osclass></osmatch></os></host></nmaprun>''')
        self.assertEqual(parsed["hosts"][0]["os_fingerprint"]["name"], "Linux 5.x")

    def test_administrative_ssh_rdp_vnc_and_port_inference(self):
        for port, name in ((22, "ssh"), (3389, "ms-wbt-server"), (5907, "vnc")):
            with self.subTest(port=port):
                finding = matches(result(port=port, name=name), "GDV-NET-008")[0]
                self.assertEqual(finding["confidence"], "high")
                self.assertNotIn("publicly", finding["description"].lower())
        inferred = matches(result(port=22, name="unknown"), "GDV-NET-008")[0]
        self.assertEqual(inferred["confidence"], "medium")

    def test_https_is_not_administrative(self):
        self.assertEqual(matches(result(port=443, name="https"), "GDV-NET-008"), [])
        self.assertEqual(matches(result(port=9090, name="prometheus"), "GDV-NET-008"), [])


if __name__ == "__main__":
    unittest.main()
