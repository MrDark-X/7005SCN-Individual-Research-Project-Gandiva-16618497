"""CSV findings and correlation export tests."""

import csv
from pathlib import Path
import tempfile
import unittest

from gandiva.reporting.report_builder import ReportBuilder
from tests.report_fixture import sample_result


class CsvReportTests(unittest.TestCase):
    def test_csv_contains_findings_correlations_and_flattened_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(sample_result()).generate(["csv"], Path(directory))
            with Path(generated.paths["csv"]).open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual([row["record_type"] for row in rows], ["finding", "finding", "correlation"])
        correlation = rows[-1]
        self.assertEqual(correlation["id"], "GDV-COR-005")
        self.assertIn("http / GDV-WEB-003 / CSP absent", correlation["evidence"])
        self.assertNotIn("password-secret", str(rows))


if __name__ == "__main__":
    unittest.main()
