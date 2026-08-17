"""High-level v2.1 orchestration regressions with all network I/O mocked."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gandiva.core.scanner import discover_target

SSH_XML = """<nmaprun><host><status state="up"/><address addr="10.15.20.23" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu 3ubuntu13.18"/></port></ports>
</host></nmaprun>"""


class BrokenEngine:
    def assess(self, _result):
        raise RuntimeError("provider planted-secret")


class ScannerV21IntegrationTests(unittest.TestCase):
    @patch("gandiva.core.scanner.NmapRunner.run", return_value=SSH_XML)
    def test_private_ssh_presence_is_not_a_vulnerability(self, _run):
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target("10.15.20.23", output_dir=Path(directory),
                                     network_check_timeout=0.01,
                                     enable_vulnerability_intelligence=False)
        by_id = {item["finding_id"]: item for item in result["findings"]}
        for rule_id in ("GDV-NET-001", "GDV-NET-002", "GDV-NET-004", "GDV-NET-005"):
            self.assertEqual((by_id[rule_id]["finding_class"], by_id[rule_id]["severity"]),
                             ("observation", "informational"))
        admin = by_id["GDV-NET-008"]
        self.assertEqual((admin["finding_class"], admin["severity"], admin["target_scope"]),
                         ("exposure", "low", "private"))
        self.assertEqual(admin["internet_exposure"], "not_confirmed")
        self.assertNotIn("vulnerable", admin["description"].lower())
        self.assertNotIn("internet exposed", admin["description"].lower())
        from gandiva import AUTHOR
        self.assertEqual(result["application_metadata"]["developed_by"], AUTHOR)

    @patch("gandiva.core.scanner.NmapRunner.run", return_value=SSH_XML)
    def test_intelligence_engine_failure_never_loses_scan(self, _run):
        with tempfile.TemporaryDirectory() as directory:
            result = discover_target("10.15.20.23", output_dir=Path(directory),
                                     network_check_timeout=0.01,
                                     vulnerability_engine=BrokenEngine())
        self.assertTrue(result["services"])
        self.assertTrue(result["findings"])
        self.assertEqual(result["vulnerabilities"], [])
        self.assertEqual(result["intelligence_status"]["engine"]["status"], "error")
        self.assertNotIn("provider planted-secret", str(result))


if __name__ == "__main__":
    unittest.main()
