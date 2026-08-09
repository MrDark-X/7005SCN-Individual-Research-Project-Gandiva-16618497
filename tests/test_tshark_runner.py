"""Mocked tests for safe TShark subprocess execution."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from gandiva.integrations.tshark_runner import (
    MAX_CAPTURE_SECONDS,
    TsharkExecutionError,
    TsharkNotFoundError,
    TsharkRunner,
)


class TsharkRunnerTests(unittest.TestCase):
    """Verify missing-tool handling and safe offline commands."""

    @patch(
        "gandiva.integrations.tshark_runner.subprocess.run",
        side_effect=FileNotFoundError,
    )
    def test_tshark_missing(self, _run: object) -> None:
        with tempfile.NamedTemporaryFile(suffix=".pcap") as capture:
            with self.assertRaises(TsharkNotFoundError):
                TsharkRunner().analyse_file(Path(capture.name))

    @patch("gandiva.integrations.tshark_runner.subprocess.run")
    def test_offline_analysis_uses_argument_lists(self, run: object) -> None:
        mock_run = run
        mock_run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout="packet-fields", stderr=""),
            subprocess.CompletedProcess([], 0, stdout="7\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout="9\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout="11\n", stderr=""),
            *[subprocess.CompletedProcess([], 0, stdout="", stderr="") for _ in range(8)],
        ]
        with tempfile.NamedTemporaryFile(suffix=".pcapng") as capture:
            result = TsharkRunner().analyse_file(Path(capture.name))
        self.assertEqual(result.packet_fields, "packet-fields")
        self.assertIn("http_basic\t7", result.sensitive_frame_markers)
        self.assertIn("telnet_data\t9", result.sensitive_frame_markers)
        self.assertIn("smtp_auth\t11", result.sensitive_frame_markers)
        for call in mock_run.call_args_list:
            self.assertIsInstance(call.args[0], list)
            self.assertFalse(call.kwargs["shell"])
        timeouts = [call.kwargs["timeout"] for call in mock_run.call_args_list]
        self.assertTrue(all(timeout <= 120 for timeout in timeouts))
        primary_arguments = mock_run.call_args_list[0].args[0]
        self.assertIn("-T", primary_arguments)
        self.assertIn("fields", primary_arguments)
        self.assertNotIn("http.authorization", [
            primary_arguments[index + 1]
            for index, value in enumerate(primary_arguments[:-1])
            if value == "-e"
        ])

    def test_live_capture_is_duration_bounded(self) -> None:
        runner = TsharkRunner()
        with tempfile.TemporaryDirectory() as directory:
            def create_capture(arguments: list[str], _timeout: float) -> str:
                Path(arguments[-1]).touch()
                return ""

            with patch.object(
                TsharkRunner, "_run", side_effect=create_capture
            ) as run:
                output = runner.capture("eth0", 30, Path(directory))
        arguments = run.call_args.args[0]
        self.assertIn("duration:30", arguments)
        self.assertEqual(output.suffix, ".pcapng")

    def test_live_capture_rejects_unbounded_duration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(TsharkExecutionError):
                TsharkRunner().capture(
                    "eth0", MAX_CAPTURE_SECONDS + 1, Path(directory)
                )


if __name__ == "__main__":
    unittest.main()
