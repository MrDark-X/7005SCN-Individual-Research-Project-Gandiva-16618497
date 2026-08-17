"""Markdown report generation tests."""

from pathlib import Path
import tempfile
import unittest

from gandiva.reporting.report_builder import ReportBuilder
from tests.report_fixture import sample_result


class MarkdownReportTests(unittest.TestCase):
    def test_markdown_report_generated_with_required_sections(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(sample_result()).generate(["markdown"], Path(directory))
            output = Path(generated.paths["markdown"]).read_text(encoding="utf-8")
        for heading in ("## Executive Summary", "## Discovered Services", "## Detection Findings", "## Known Vulnerabilities", "## Correlated Findings", "## TLS Assessment", "## Passive Traffic Assessment", "## Recommendations Summary", "## Methodology and Limitations"):
            self.assertIn(heading, output)
        self.assertIn("nginx", output)
        self.assertNotIn("password-secret", output)
        from gandiva import AUTHOR
        self.assertIn(f"Developed by {AUTHOR}", output)
        self.assertIn("Capture duration: 12.5 s", output)
        self.assertIn("Packets captured: 1", output)


if __name__ == "__main__":
    unittest.main()
