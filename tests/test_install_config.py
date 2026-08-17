"""Tests for optional first-install NVD configuration."""

from io import StringIO
import os
from pathlib import Path
import tempfile
from unittest import TestCase, mock

from gandiva.config import read_config
from gandiva.install_config import configure_optional_nvd_key


class InteractiveInput(StringIO):
    def isatty(self) -> bool:
        return True


class InstallConfigurationTests(TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "gandiva.env"
        self.path.write_text(
            "# retained\nGANDIVA_BIND=0.0.0.0\nGANDIVA_PORT=8834\nNVD_API_KEY=\n"
            "GANDIVA_OUTPUT_DIR=/var/lib/gandiva/nmap\n"
            "GANDIVA_REPORT_DIR=/var/lib/gandiva/reports\n"
            "GANDIVA_CACHE_DIR=/var/lib/gandiva/cache\n"
            "GANDIVA_TRAFFIC_DIR=/var/lib/gandiva/traffic\n"
            "GANDIVA_LOG_DIR=/var/log/gandiva\n", encoding="utf-8"
        )
        self.path.chmod(0o640)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_fresh_interactive_key_is_confirmed_persisted_and_hidden(self) -> None:
        secret = "FAKE-NVD-FIRST-INSTALL-12345"
        values = iter((secret, secret))
        output = StringIO()
        configured = configure_optional_nvd_key(
            self.path, fresh=True, input_stream=InteractiveInput("\n"),
            output=output, secret_reader=lambda _prompt: next(values),
        )
        self.assertTrue(configured)
        self.assertEqual(read_config(self.path)["NVD_API_KEY"], secret)
        self.assertNotIn(secret, output.getvalue())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def test_fresh_interactive_skip_is_nonfatal(self) -> None:
        output = StringIO()
        self.assertFalse(configure_optional_nvd_key(
            self.path, fresh=True, input_stream=InteractiveInput("n\n"),
            output=output, secret_reader=lambda _prompt: "unused",
        ))
        self.assertEqual(read_config(self.path)["NVD_API_KEY"], "")
        self.assertIn("configure it later", output.getvalue())

    def test_existing_configured_key_is_preserved_without_prompt(self) -> None:
        from gandiva.config import update_config
        update_config(self.path, "NVD_API_KEY", "EXISTING-SECRET-123")
        output = StringIO()
        self.assertTrue(configure_optional_nvd_key(
            self.path, fresh=False, input_stream=InteractiveInput(""), output=output,
            secret_reader=lambda _prompt: self.fail("secret prompt was called"),
        ))
        self.assertEqual(read_config(self.path)["NVD_API_KEY"], "EXISTING-SECRET-123")
        self.assertNotIn("EXISTING-SECRET-123", output.getvalue())
        self.assertIn("preserved", output.getvalue())

    def test_existing_blank_key_is_offered_configuration(self) -> None:
        values = iter(("BLANK-TO-SET-123", "BLANK-TO-SET-123"))
        output = StringIO()
        self.assertTrue(configure_optional_nvd_key(
            self.path, fresh=False, input_stream=InteractiveInput("y\n"), output=output,
            secret_reader=lambda _prompt: next(values),
        ))
        self.assertIn("currently not configured", output.getvalue())

    def test_noninteractive_install_never_prompts(self) -> None:
        output = StringIO()
        self.assertFalse(configure_optional_nvd_key(
            self.path, fresh=True, input_stream=StringIO(""), output=output,
            secret_reader=lambda _prompt: self.fail("secret prompt was called"),
        ))
        self.assertIn("non-interactive installation", output.getvalue())

    def test_invalid_key_can_retry_without_leaking_either_value(self) -> None:
        bad = "INVALID KEY VALUE"
        good = "VALID-RETRY-KEY-123"
        values = iter((bad, bad, good, good))
        output = StringIO()
        self.assertTrue(configure_optional_nvd_key(
            self.path, fresh=True, input_stream=InteractiveInput("\n\n"), output=output,
            secret_reader=lambda _prompt: next(values),
        ))
        rendered = output.getvalue()
        self.assertIn("Invalid NVD API key format", rendered)
        self.assertNotIn(bad, rendered)
        self.assertNotIn(good, rendered)
        self.assertEqual(read_config(self.path)["NVD_API_KEY"], good)

    def test_reinstall_retains_key_and_uninstaller_preserves_configuration(self) -> None:
        secret = "REINSTALL-PRESERVED-123"
        values = iter((secret, secret))
        configure_optional_nvd_key(
            self.path, fresh=True, input_stream=InteractiveInput("y\n"),
            output=StringIO(), secret_reader=lambda _prompt: next(values),
        )
        configure_optional_nvd_key(
            self.path, fresh=False, input_stream=InteractiveInput(""), output=StringIO(),
            secret_reader=lambda _prompt: self.fail("reinstall prompted"),
        )
        self.assertEqual(read_config(self.path)["NVD_API_KEY"], secret)
        root = Path(__file__).resolve().parents[1]
        operational = (root / "uninstall.sh").read_text().split("cat <<'EOF'", 1)[0]
        self.assertNotIn("rm -rf -- /etc/gandiva", operational)

    def test_fake_secret_does_not_enter_process_environment(self) -> None:
        secret = "ENVIRONMENT-ABSENT-SECRET-123"
        values = iter((secret, secret))
        before = dict(os.environ)
        configure_optional_nvd_key(
            self.path, fresh=True, input_stream=InteractiveInput("y\n"),
            output=StringIO(), secret_reader=lambda _prompt: next(values),
        )
        self.assertEqual(before, dict(os.environ))

    def test_atomic_save_preserves_acl_metadata_path(self) -> None:
        values = iter(("ACL-PRESERVED-KEY-123", "ACL-PRESERVED-KEY-123"))
        with mock.patch("gandiva.config.os.getxattr", return_value=b"acl-data"), \
             mock.patch("gandiva.config.os.setxattr") as set_acl:
            self.assertTrue(configure_optional_nvd_key(
                self.path, fresh=True, input_stream=InteractiveInput("y\n"),
                output=StringIO(), secret_reader=lambda _prompt: next(values),
            ))
        set_acl.assert_called_once()
