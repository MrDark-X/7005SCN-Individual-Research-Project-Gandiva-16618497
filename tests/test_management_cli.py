"""Offline tests for Gandiva's installed management command layer."""

from io import StringIO
import os
from pathlib import Path
import tarfile
import tempfile
from unittest import TestCase, mock

from gandiva import launcher
from gandiva.management import (
    InstallPaths,
    _restore_archive,
    _update_config,
    _validate_archive,
    command_backup,
    command_benchmark,
    command_config,
    command_info,
    command_providers,
    command_restore,
    command_self_test,
    command_service,
    command_status,
    command_update,
    command_update_intelligence,
    read_config,
    validate_config_file,
)


class ManagementCliTests(TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.paths = InstallPaths(
            config_file=root / "etc/gandiva/gandiva.env",
            app_dir=root / "opt/gandiva/app",
            runtime_dir=root / "opt/gandiva/runtime",
            data_dir=root / "var/lib/gandiva",
            log_dir=root / "var/log/gandiva",
            service_file=root / "etc/systemd/system/gandiva.service",
        )
        self.paths.config_file.parent.mkdir(parents=True)
        self.paths.config_file.write_text(
            "GANDIVA_BIND=0.0.0.0\nGANDIVA_PORT=8834\n"
            "NVD_API_KEY=PLANTED-NVD-SECRET\n"
            f"GANDIVA_REPORT_DIR={root}/reports\n"
            f"GANDIVA_CACHE_DIR={root}/cache\n"
            f"GANDIVA_TRAFFIC_DIR={root}/traffic\n"
            f"GANDIVA_LOG_DIR={root}/logs\n"
        )
        self.paths.config_file.chmod(0o640)
        (self.paths.data_dir / "reports").mkdir(parents=True)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_launcher_dispatches_management_command(self) -> None:
        with mock.patch("gandiva.management.dispatch", return_value=9) as dispatch:
            self.assertEqual(launcher.main(["info"]), 9)
            dispatch.assert_called_once_with("info", [])

    def test_help_and_info_use_canonical_metadata(self) -> None:
        output = StringIO()
        with mock.patch("sys.stdout", output):
            self.assertEqual(launcher.main(["--help"]), 0)
        self.assertIn("Integrated Security Assessment Platform", output.getvalue())
        output = StringIO()
        self.assertEqual(command_info([], output, self.paths), 0)
        self.assertIn("120 static rules", output.getvalue())
        self.assertIn("Network      21", output.getvalue())
        from gandiva import AUTHOR
        self.assertIn(f"Developed by {AUTHOR}", output.getvalue())

    def test_config_show_masks_secret(self) -> None:
        output = StringIO()
        self.assertEqual(command_config(["show"], output, self.paths), 0)
        self.assertIn("Configured", output.getvalue())
        self.assertNotIn("PLANTED-NVD-SECRET", output.getvalue())

    def test_config_show_uses_safe_defaults_when_development_file_is_absent(self) -> None:
        self.paths.config_file.unlink()
        output = StringIO()
        self.assertEqual(command_config(["show"], output, self.paths), 0)
        self.assertIn("0.0.0.0", output.getvalue())
        self.assertIn("Not configured", output.getvalue())

    @mock.patch("os.geteuid", return_value=0)
    @mock.patch("getpass.getpass", return_value="NEW-SECRET")
    def test_config_set_and_unset_nvd_key_are_atomic_and_masked(
        self, prompt: mock.Mock, geteuid: mock.Mock
    ) -> None:
        inode = self.paths.config_file.stat().st_ino
        output = StringIO()
        self.assertEqual(command_config(["set", "nvd-api-key"], output, self.paths), 0)
        self.assertNotEqual(inode, self.paths.config_file.stat().st_ino)
        self.assertEqual(self.paths.config_file.stat().st_mode & 0o777, 0o640)
        self.assertEqual(read_config(self.paths.config_file)["NVD_API_KEY"], "NEW-SECRET")
        self.assertNotIn("NEW-SECRET", output.getvalue())
        self.assertEqual(command_config(["unset", "nvd-api-key"], StringIO(), self.paths), 0)
        self.assertEqual(read_config(self.paths.config_file)["NVD_API_KEY"], "")

    @mock.patch("os.geteuid", return_value=0)
    def test_config_set_reads_redirected_secret_from_stdin(self, geteuid: mock.Mock) -> None:
        secret = "REDIRECTED-NVD-SECRET"
        output = StringIO()
        with mock.patch("sys.stdin", StringIO(secret + "\n")), \
                mock.patch("getpass.getpass") as prompt:
            self.assertEqual(command_config(["set", "nvd-api-key"], output, self.paths), 0)
        prompt.assert_not_called()
        self.assertEqual(read_config(self.paths.config_file)["NVD_API_KEY"], secret)
        self.assertNotIn(secret, output.getvalue())

    @mock.patch("os.geteuid", return_value=0)
    def test_invalid_config_values_are_rejected(self, geteuid: mock.Mock) -> None:
        for arguments in (["set", "port", "0"], ["set", "port", "70000"],
                          ["set", "bind", "example.com"],
                          ["set", "report-dir", "relative/path"]):
            with self.assertRaises(ValueError):
                command_config(list(arguments), StringIO(), self.paths)
        with mock.patch("getpass.getpass", return_value="bad\nkey"):
            with self.assertRaises(ValueError):
                command_config(["set", "nvd-api-key"], StringIO(), self.paths)

    def test_update_config_preserves_comments_and_mode(self) -> None:
        self.paths.config_file.write_text("# retained\nGANDIVA_PORT=8834\n")
        self.paths.config_file.chmod(0o640)
        _update_config(self.paths.config_file, "GANDIVA_PORT", "9443")
        self.assertIn("# retained", self.paths.config_file.read_text())
        self.assertEqual(read_config(self.paths.config_file)["GANDIVA_PORT"], "9443")
        self.assertEqual(self.paths.config_file.stat().st_mode & 0o777, 0o640)

    def test_config_replace_unset_reset_and_idempotency_with_realistic_file(self) -> None:
        original = self.paths.config_file.read_text()
        _update_config(self.paths.config_file, "NVD_API_KEY", "FIRST-SECRET")
        _update_config(self.paths.config_file, "NVD_API_KEY", "SECOND-SECRET")
        _update_config(self.paths.config_file, "NVD_API_KEY", "SECOND-SECRET")
        self.assertEqual(self.paths.config_file.read_text().count("NVD_API_KEY="), 1)
        self.assertEqual(read_config(self.paths.config_file)["NVD_API_KEY"], "SECOND-SECRET")
        _update_config(self.paths.config_file, "NVD_API_KEY", "")
        self.assertEqual(read_config(self.paths.config_file)["NVD_API_KEY"], "")
        self.assertEqual(self.paths.config_file.stat().st_mode & 0o777, 0o640)
        self.assertNotEqual(original, self.paths.config_file.read_text())

    def test_config_update_rejects_duplicate_key_and_symlink(self) -> None:
        self.paths.config_file.write_text("NVD_API_KEY=one\nNVD_API_KEY=two\n")
        with self.assertRaises(ValueError):
            _update_config(self.paths.config_file, "NVD_API_KEY", "three")
        target = Path(self.temporary.name) / "real.env"
        target.write_text("NVD_API_KEY=\n")
        self.paths.config_file.unlink()
        self.paths.config_file.symlink_to(target)
        with self.assertRaises(ValueError):
            _update_config(self.paths.config_file, "NVD_API_KEY", "three")

    def test_installed_config_blank_value_overrides_inherited_secret(self) -> None:
        from gandiva.config import load_environment, restore_environment
        self.paths.config_file.write_text("NVD_API_KEY=\n")
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "INHERITED-SECRET"}):
            prior = load_environment(self.paths.config_file)
            self.assertEqual(os.environ["NVD_API_KEY"], "")
            restore_environment(prior)
            self.assertEqual(os.environ["NVD_API_KEY"], "INHERITED-SECRET")

    def test_config_schema_rejects_runtime_environment_injection(self) -> None:
        self.paths.config_file.write_text("GANDIVA_BIND=0.0.0.0\nPYTHONPATH=/tmp/evil\n")
        with self.assertRaises(ValueError):
            validate_config_file(self.paths.config_file)

    @mock.patch("gandiva.management._service_active", return_value=True)
    @mock.patch("gandiva.management._systemctl_value", return_value="1234")
    def test_status_is_local_and_masks_provider_key(self, pid: mock.Mock, active: mock.Mock) -> None:
        output = StringIO()
        self.assertEqual(command_status([], output, self.paths), 0)
        self.assertIn("running (PID 1234)", output.getvalue())
        self.assertNotIn("PLANTED-NVD-SECRET", output.getvalue())

    def test_providers_default_does_not_contact_network(self) -> None:
        output = StringIO()
        with mock.patch("gandiva.management.urlopen") as network:
            self.assertEqual(command_providers([], output, self.paths), 0)
            network.assert_not_called()

    def test_providers_check_is_bounded_through_connectivity_helper(self) -> None:
        with mock.patch("gandiva.management._connectivity", return_value="Available") as check:
            self.assertEqual(command_providers(["--check"], StringIO(), self.paths), 0)
            self.assertEqual(check.call_count, 2)
            self.assertEqual(check.call_args_list[0].args[1], {"apiKey": "PLANTED-NVD-SECRET"})
            self.assertIsNone(check.call_args_list[1].args[1])

    def test_provider_connectivity_key_is_header_only_and_never_output(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"x"
        with mock.patch("gandiva.management.urlopen", return_value=response) as open_url:
            output = StringIO()
            self.assertEqual(command_providers(["--check"], output, self.paths), 0)
        request = open_url.call_args_list[0].args[0]
        self.assertEqual(request.headers["Apikey"], "PLANTED-NVD-SECRET")
        self.assertNotIn("PLANTED-NVD-SECRET", request.full_url)
        self.assertNotIn("PLANTED-NVD-SECRET", output.getvalue())

    @mock.patch("os.geteuid", return_value=0)
    @mock.patch("subprocess.run")
    def test_service_commands_use_argument_lists(self, run: mock.Mock, geteuid: mock.Mock) -> None:
        run.return_value.returncode = 0
        self.assertEqual(command_service(["restart"], StringIO(), self.paths), 0)
        run.assert_called_once_with(["systemctl", "restart", "gandiva.service"],
                                    check=False, shell=False)

    @mock.patch("subprocess.run")
    def test_service_logs_follow_uses_journalctl_without_shell(self, run: mock.Mock) -> None:
        run.return_value.returncode = 0
        self.assertEqual(command_service(["logs", "--follow"], StringIO(), self.paths), 0)
        run.assert_called_once_with(["journalctl", "-u", "gandiva.service", "-f"],
                                    check=False, shell=False)

    @mock.patch("os.geteuid", return_value=0)
    def test_backup_is_private_and_excludes_application_and_pcap(self, geteuid: mock.Mock) -> None:
        report = self.paths.data_dir / "reports/result.html"
        report.write_text("report")
        (self.paths.data_dir / "capture.pcap").write_text("packet")
        destination = Path(self.temporary.name) / "backup.tar.gz"
        self.assertEqual(command_backup([str(destination)], StringIO(), self.paths), 0)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        with tarfile.open(destination) as archive:
            names = archive.getnames()
        self.assertTrue(any(name.endswith("gandiva.env") for name in names))
        self.assertTrue(any(name.endswith("result.html") for name in names))
        self.assertFalse(any("pcap" in name or "opt/gandiva" in name for name in names))

    def test_restore_rejects_traversal_absolute_symlink_and_device(self) -> None:
        cases = (("../../escape", tarfile.REGTYPE), ("/etc/passwd", tarfile.REGTYPE),
                 ("etc/gandiva/link", tarfile.SYMTYPE),
                 ("etc/gandiva/hardlink", tarfile.LNKTYPE),
                 ("etc/gandiva/device", tarfile.CHRTYPE))
        for index, (name, kind) in enumerate(cases):
            archive_path = Path(self.temporary.name) / f"bad-{index}.tar"
            with tarfile.open(archive_path, "w") as archive:
                info = tarfile.TarInfo(name)
                info.type = kind
                if kind == tarfile.SYMTYPE:
                    info.linkname = "/etc/passwd"
                elif kind == tarfile.LNKTYPE:
                    info.linkname = "etc/gandiva/gandiva.env"
                archive.addfile(info)
            with self.assertRaises(ValueError):
                _validate_archive(archive_path)

    @mock.patch("os.geteuid", return_value=0)
    def test_backup_destination_inside_reports_does_not_include_itself(
        self, geteuid: mock.Mock
    ) -> None:
        destination = self.paths.data_dir / "reports/gandiva-backup.tar.gz"
        self.assertEqual(command_backup([str(destination)], StringIO(), self.paths), 0)
        with tarfile.open(destination) as archive:
            self.assertNotIn("var/lib/gandiva/reports/gandiva-backup.tar.gz",
                             archive.getnames())

    def test_restore_rejects_unknown_configuration_keys(self) -> None:
        archive_path = Path(self.temporary.name) / "bad-config.tar"
        content = b"GANDIVA_BIND=0.0.0.0\nPYTHONPATH=/tmp/evil\n"
        from io import BytesIO
        with tarfile.open(archive_path, "w") as archive:
            info = tarfile.TarInfo("etc/gandiva/gandiva.env")
            info.size = len(content)
            archive.addfile(info, BytesIO(content))
        with self.assertRaises(ValueError):
            _validate_archive(archive_path)

    def test_restore_rejects_duplicate_archive_paths_and_control_values(self) -> None:
        from io import BytesIO
        duplicate = Path(self.temporary.name) / "duplicate.tar"
        with tarfile.open(duplicate, "w") as archive:
            for content in (b"first", b"second"):
                info = tarfile.TarInfo("var/lib/gandiva/reports/result.txt")
                info.size = len(content)
                archive.addfile(info, BytesIO(content))
        with self.assertRaises(ValueError):
            _validate_archive(duplicate)
        self.paths.config_file.write_bytes(b"GANDIVA_LOG_DIR=/var/log/gandiva\tunsafe\n")
        with self.assertRaises(ValueError):
            validate_config_file(self.paths.config_file)

    def test_restore_rejects_existing_destination_symlink(self) -> None:
        archive_path = Path(self.temporary.name) / "safe.tar"
        content = b"safe"
        with tarfile.open(archive_path, "w") as archive:
            info = tarfile.TarInfo("var/lib/gandiva/reports/nested/result.txt")
            info.size = len(content)
            from io import BytesIO
            archive.addfile(info, BytesIO(content))
        reports = self.paths.data_dir / "reports"
        (reports / "nested").symlink_to(Path(self.temporary.name))
        with self.assertRaises(ValueError):
            _restore_archive(archive_path, self.paths)

    @mock.patch("os.geteuid", return_value=0)
    @mock.patch("gandiva.management._service_active", return_value=False)
    def test_restore_valid_backup_leaves_stopped_service_stopped(
        self, active: mock.Mock, geteuid: mock.Mock
    ) -> None:
        destination = Path(self.temporary.name) / "backup.tar.gz"
        command_backup([str(destination)], StringIO(), self.paths)
        with mock.patch("gandiva.management._run_checked") as service:
            self.assertEqual(command_restore([str(destination)], StringIO(), self.paths), 0)
            service.assert_not_called()

    @mock.patch("os.geteuid", return_value=0)
    @mock.patch("gandiva.management._service_active", return_value=True)
    def test_restore_restarts_previously_running_service(
        self, active: mock.Mock, geteuid: mock.Mock
    ) -> None:
        destination = Path(self.temporary.name) / "running-backup.tar.gz"
        command_backup([str(destination)], StringIO(), self.paths)
        with mock.patch("gandiva.management._run_checked") as service:
            self.assertEqual(command_restore([str(destination)], StringIO(), self.paths), 0)
        self.assertEqual(service.call_args_list, [
            mock.call(["systemctl", "stop", "gandiva.service"]),
            mock.call(["systemctl", "start", "gandiva.service"]),
        ])

    @mock.patch("gandiva.management._command_version", return_value="installed")
    def test_self_test_and_benchmark(self, version: mock.Mock) -> None:
        self.assertEqual(command_self_test([], StringIO(), self.paths), 0)
        output = StringIO()
        self.assertEqual(command_benchmark([], output, self.paths), 0)
        self.assertIn("Scanner timing parameters were not modified", output.getvalue())

    def test_update_commands_are_non_destructive(self) -> None:
        output = StringIO()
        self.assertEqual(command_update_intelligence([], output, self.paths), 0)
        self.assertIn("no local mirror", output.getvalue())
        with mock.patch("subprocess.run") as run:
            self.assertEqual(command_update([], StringIO(), self.paths), 0)
            run.assert_not_called()

    def test_installer_and_uninstaller_encode_clean_reinstall_lifecycle(self) -> None:
        root = Path(__file__).resolve().parents[1]
        installer = (root / "install.sh").read_text()
        uninstaller = (root / "uninstall.sh").read_text()
        self.assertIn('if [[ ! -e "$CONFIG_DIR/gandiva.env" ]]', installer)
        self.assertIn("systemctl enable --now gandiva.service", installer)
        self.assertIn('rm -rf -- /opt/gandiva', uninstaller)
        operational = uninstaller.split("cat <<'EOF'", 1)[0]
        self.assertNotIn("rm -rf -- /etc/gandiva", operational)
        self.assertNotIn("rm -rf -- /var/lib/gandiva", operational)
