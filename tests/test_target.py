"""Unit tests for target validation."""

import unittest

from gandiva.core.target import InvalidTargetError, validate_target


class TargetValidationTests(unittest.TestCase):
    """Verify accepted targets and injection-resistant rejection."""

    def test_accepts_ipv4(self) -> None:
        target = validate_target("192.0.2.10")
        self.assertEqual((target.hostname, target.target_type), ("192.0.2.10", "ipv4"))

    def test_accepts_and_normalises_hostname(self) -> None:
        target = validate_target("WWW.Example.COM.")
        self.assertEqual(
            (target.hostname, target.target_type), ("www.example.com", "hostname")
        )

    def test_extracts_hostname_from_url(self) -> None:
        target = validate_target("https://Example.com:8443/a/path?q=1")
        self.assertEqual((target.hostname, target.target_type), ("example.com", "url"))

    def test_url_with_ipv4_host_is_accepted(self) -> None:
        self.assertEqual(validate_target("http://192.0.2.1/").hostname, "192.0.2.1")

    def test_rejects_invalid_targets(self) -> None:
        invalid = [
            "",
            "999.999.999.999",
            "example.com other.net",
            "example.com;id",
            "ftp://example.com",
            "https://user:pass@example.com",
            "2001:db8::1",
            "example.com/path",
            "-Pn",
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(InvalidTargetError):
                validate_target(value)


if __name__ == "__main__":
    unittest.main()
