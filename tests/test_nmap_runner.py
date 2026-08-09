"""Safe OS-fingerprinting invocation and privilege fallback tests."""

import subprocess
import unittest
from unittest.mock import patch

from gandiva.integrations.nmap_runner import NmapNotFoundError, NmapRunner


class NmapRunnerOsTests(unittest.TestCase):
    @patch("gandiva.integrations.nmap_runner.subprocess.run")
    def test_requests_os_detection_with_safe_argument_list(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout="<nmaprun/>", stderr="")
        self.assertEqual(NmapRunner(timeout=5).run("192.0.2.10"), "<nmaprun/>")
        arguments = run.call_args.args[0]
        self.assertIn("-O", arguments)
        self.assertIn("--osscan-limit", arguments)
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(arguments[-2:], ["--", "192.0.2.10"])

    @patch("gandiva.integrations.nmap_runner.subprocess.run")
    def test_os_privilege_failure_falls_back_to_service_scan(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 1, stdout="", stderr="OS scan requires root privileges"),
            subprocess.CompletedProcess([], 0, stdout="<nmaprun/>", stderr=""),
        ]
        self.assertEqual(NmapRunner(timeout=5).run("host.test"), "<nmaprun/>")
        self.assertEqual(run.call_count, 2)
        self.assertNotIn("-O", run.call_args_list[1].args[0])
        self.assertFalse(run.call_args_list[1].kwargs["shell"])
        self.assertLessEqual(run.call_args_list[1].kwargs["timeout"], 5)

    @patch("gandiva.integrations.nmap_runner.subprocess.run")
    def test_fallback_execution_error_is_normalized(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 1, stdout="", stderr="requires root"),
            FileNotFoundError(),
        ]
        with self.assertRaises(NmapNotFoundError):
            NmapRunner(timeout=5).run("host.test")


if __name__ == "__main__":
    unittest.main()
