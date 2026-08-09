"""Final traceability and secret-safety acceptance tests for Matrix v2.0."""

import json
from pathlib import Path
import re
import tempfile
import unittest

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.reporting.report_builder import ReportBuilder
from gandiva.utils.redaction import redact_sensitive
from tests.report_fixture import sample_result


class DetectionMatrixV2AcceptanceTests(unittest.TestCase):
    def test_matrix_has_exactly_120_unique_implemented_tested_ids(self):
        text = Path("docs/detection-matrix-v2.0.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (GDV-(?:NET|WEB|TLS|TRF|COR)-\d{3}) .*"
                          r"\| IMPLEMENTED \| TESTED \|$", text, re.MULTILINE)
        self.assertEqual(len(rows), 120)
        self.assertEqual(len(set(rows)), 120)
        expected = ({f"GDV-NET-{n:03d}" for n in range(1, 22)}
                    | {f"GDV-WEB-{n:03d}" for n in range(1, 38)}
                    | {f"GDV-TLS-{n:03d}" for n in range(1, 17)}
                    | {f"GDV-TRF-{n:03d}" for n in range(1, 27)}
                    | {f"GDV-COR-{n:03d}" for n in range(1, 21)})
        self.assertEqual(set(rows), expected)
        self.assertEqual(DETECTION_MATRIX_VERSION, "2.0")

    def test_planted_secrets_do_not_survive_json_html_markdown_or_csv(self):
        result = sample_result()
        secrets = {
            "password": "pw-secret", "authorization": "basic-secret",
            "ftp-pass": "ftp-secret", "smtp-auth": "smtp-secret",
            "bearer": "bearer-secret", "jwt": "jwt-secret", "api-key": "api-secret",
            "credential": "ntlm-secret", "private-key": "pem-secret",
            "token": "token-secret", "cookie": "cookie-secret-v2",
            "set-cookie": "set-cookie-secret-v2", "secret": "card-secret",
        }
        result["traffic_source"]["sensitive_test"] = secrets
        safe_json = json.dumps(redact_sensitive(result))
        with tempfile.TemporaryDirectory() as directory:
            generated = ReportBuilder(result).generate(["all"], Path(directory))
            rendered = "\n".join(Path(path).read_text(encoding="utf-8")
                                    for path in generated.paths.values())
        for planted in secrets.values():
            self.assertNotIn(planted, safe_json)
            self.assertNotIn(planted, rendered)


if __name__ == "__main__":
    unittest.main()
