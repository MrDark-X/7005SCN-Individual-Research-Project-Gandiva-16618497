"""Central report orchestration and path-safety tests."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from gandiva.main import build_parser, main
from gandiva.reporting.report_builder import ReportBuilder, safe_report_basename, safe_report_path
from tests.report_fixture import sample_result


class ReportBuilderTests(unittest.TestCase):
    def test_all_produces_required_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(sample_result()).generate(["all"], Path(directory))
            self.assertEqual(set(generated.paths), {"html", "markdown", "csv"})
            self.assertTrue(all(Path(path).is_file() for path in generated.paths.values()))

    def test_json_format_does_not_create_presentation_file(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(sample_result()).generate(["json"], Path(directory))
            self.assertEqual((generated.paths, generated.errors), ({}, {}))

    def test_existing_json_result_is_unchanged(self):
        result = sample_result()
        original = deepcopy(result)
        with tempfile.TemporaryDirectory() as directory:
            ReportBuilder(result).generate(["all"], Path(directory))
        self.assertEqual(result, original)

    def test_safe_filename_and_traversal_target(self):
        basename = safe_report_basename({"scan_target": "../../evil<script>", "scanned_at": "20260808T001139Z"})
        self.assertNotIn("/", basename)
        self.assertNotIn("<", basename)
        with tempfile.TemporaryDirectory() as directory:
            path = safe_report_path(Path(directory), "../../escape", ".html")
            self.assertEqual(path.parent, Path(directory).resolve())

    def test_malformed_records_do_not_crash(self):
        result = sample_result()
        result["findings"].extend([None, "broken"])
        result["correlations"].extend([None, 7])
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(result).generate(["all"], Path(directory))
        self.assertFalse(generated.errors)

    def test_cli_defaults_to_json(self):
        args = build_parser().parse_args(["192.0.2.10"])
        self.assertEqual(args.report_format, "json")
        self.assertEqual(args.report_dir, Path("outputs/reports"))

    @patch("gandiva.main.ReportBuilder")
    @patch("gandiva.main.discover_target", return_value={"hosts": [], "findings": []})
    def test_cli_html_delegates_to_builder(self, _scan, builder):
        builder.return_value.generate.return_value = MagicMock(paths={"html": "/tmp/report.html"}, errors={})
        with patch("builtins.print"):
            self.assertEqual(main(["192.0.2.10", "--report-format", "html"]), 0)
        builder.return_value.generate.assert_called_once_with(["html"], output_dir=Path("outputs/reports"))

    @patch("gandiva.main.ReportBuilder")
    @patch("gandiva.main.discover_target", return_value={"hosts": [], "findings": []})
    def test_cli_all_delegates_to_builder(self, _scan, builder):
        builder.return_value.generate.return_value = MagicMock(paths={}, errors={"html": "failed"})
        with patch("builtins.print"):
            self.assertEqual(main(["192.0.2.10", "--report-format", "all"]), 0)
        builder.return_value.generate.assert_called_once_with(["all"], output_dir=Path("outputs/reports"))


if __name__ == "__main__":
    unittest.main()
