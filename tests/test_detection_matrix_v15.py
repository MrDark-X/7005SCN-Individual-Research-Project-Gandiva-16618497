"""Academic traceability guard for the complete Detection Matrix v1.5."""

from pathlib import Path
import re
import unittest


class DetectionMatrixTraceabilityTests(unittest.TestCase):
    def test_documented_matrix_has_47_unique_implemented_rules(self):
        document = Path("docs/detection-matrix-v1.5.md").read_text(encoding="utf-8")
        identifiers = re.findall(r"\| (GDV-(?:NET|WEB|TLS|TRF|COR)-\d{3}) \| IMPLEMENTED \|", document)
        self.assertEqual(len(identifiers), 47)
        self.assertEqual(len(set(identifiers)), 47)
        self.assertIn("| **Total** | **47/47** |", document)


if __name__ == "__main__":
    unittest.main()
