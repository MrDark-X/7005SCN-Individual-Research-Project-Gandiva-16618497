"""Offline regression tests for the Linux packaging layer."""

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest import TestCase, mock

from gandiva import launcher
from gandiva.config import read_config
from gandiva.doctor import run_doctor
from gandiva.web.app import create_app


ROOT = Path(__file__).resolve().parents[1]


class LinuxPackagingTests(TestCase):
    def test_packaging_files_and_private_runtime_contract(self) -> None:
        installer = (ROOT / "install.sh").read_text()
        service = (ROOT / "packaging/gandiva.service").read_text()
        wrapper = (ROOT / "packaging/gandiva-launcher").read_text()
        self.assertIn('RUNTIME_DIR="$APP_ROOT/runtime"', installer)
        self.assertNotIn("--break-system-packages", installer)
        self.assertNotIn("sudo pip", installer)
        self.assertIn("User=gandiva", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertIn("/opt/gandiva/runtime/bin/python", wrapper)
        self.assertIn("unset PYTHONHOME PYTHONPATH VIRTUAL_ENV", wrapper)
        self.assertIn(" -I -B -c ", wrapper)
        self.assertNotIn("Environment=PYTHONPATH", service)
        self.assertIn("EnvironmentFile=/etc/gandiva/gandiva.env", service)

    def test_installer_preserves_existing_configuration_and_data(self) -> None:
        installer = (ROOT / "install.sh").read_text()
        uninstaller = (ROOT / "uninstall.sh").read_text()
        self.assertIn('if [[ ! -e "$CONFIG_DIR/gandiva.env" ]]', installer)
        self.assertIn("ensure_config NVD_API_KEY", installer)
        self.assertNotIn("rm -rf -- /etc/gandiva", uninstaller.split("cat <<'EOF'", 1)[0])
        self.assertNotIn("rm -rf -- /var/lib/gandiva", uninstaller.split("cat <<'EOF'", 1)[0])

    def test_ubuntu_searchsploit_and_optional_nvd_installer_contract(self) -> None:
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("https://gitlab.com/exploit-database/exploitdb.git", installer)
        self.assertIn("/opt/exploitdb/searchsploit", installer)
        self.assertIn("/usr/local/bin/searchsploit", installer)
        self.assertIn("check_searchsploit", installer)
        self.assertIn("merge --ff-only FETCH_HEAD", installer)
        self.assertNotIn("checkout --detach FETCH_HEAD", installer)
        self.assertIn("gandiva.install_config import main", installer)
        self.assertNotIn("--nvd-api-key", installer)
        self.assertNotIn("set -x", installer)
        self.assertLess(installer.index("install_searchsploit"),
                        installer.index("Creating isolated Python runtime"))
        service = (ROOT / "packaging/gandiva.service").read_text(encoding="utf-8")
        self.assertIn("EnvironmentFile=/etc/gandiva/gandiva.env", service)
        uninstaller = (ROOT / "uninstall.sh").read_text(encoding="utf-8")
        self.assertIn("/opt/exploitdb", uninstaller)
        self.assertIn("/usr/local/bin/searchsploit", uninstaller)

    def test_launcher_dispatches_direct_and_scan_alias_to_canonical_cli(self) -> None:
        with mock.patch("gandiva.main.main", return_value=7) as scan:
            self.assertEqual(launcher.main(["scan", "10.0.0.1"]), 7)
            self.assertEqual(scan.call_args.args[0][0], "10.0.0.1")
        with mock.patch("gandiva.main.main", return_value=8) as scan:
            self.assertEqual(launcher.main(["10.0.0.2"]), 8)
            self.assertEqual(scan.call_args.args[0][0], "10.0.0.2")

    def test_launcher_version_and_help(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(launcher.main(["--version"]), 0)
        self.assertIn("2.1", output.getvalue())
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(launcher.main(["--help"]), 0)
        self.assertIn("gandiva doctor", output.getvalue())

    def test_environment_parser_does_not_execute_values(self) -> None:
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as directory:
            marker = Path(directory) / "executed"
            env_file = Path(directory) / "gandiva.env"
            env_file.write_text(f"GANDIVA_TEST=$(touch {marker})\n")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GANDIVA_TEST", None)
                with self.assertRaises(ValueError):
                    launcher._load_environment(env_file)
                self.assertFalse(marker.exists())
                self.assertNotIn("GANDIVA_TEST", os.environ)

    def test_real_wrapper_isolates_checkout_and_persists_key_across_processes(self) -> None:
        """Exercise the shell wrapper, secure prompt, disk write, and fresh readers."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install_root = root / "opt/gandiva"
            app = install_root / "app"
            runtime_bin = install_root / "runtime/bin"
            shutil.copytree(ROOT / "gandiva", app / "gandiva")
            runtime_bin.mkdir(parents=True)
            config = root / "etc/gandiva/gandiva.env"
            config.parent.mkdir(parents=True)
            config.write_text(
                "# retained\nGANDIVA_BIND=0.0.0.0\nGANDIVA_PORT=8834\nNVD_API_KEY=\n"
                f"GANDIVA_OUTPUT_DIR={root}/nmap\nGANDIVA_REPORT_DIR={root}/reports\n"
                f"GANDIVA_CACHE_DIR={root}/cache\nGANDIVA_TRAFFIC_DIR={root}/traffic\n"
                f"GANDIVA_LOG_DIR={root}/logs\n", encoding="utf-8"
            )
            config.chmod(0o640)
            wrapper = root / "gandiva"
            wrapper_source = ((ROOT / "packaging/gandiva-launcher").read_text(encoding="utf-8")
                              .replace("/opt/gandiva", str(install_root)))
            wrapper_source = wrapper_source.replace(
                str(runtime_bin / "python"), sys.executable
            )
            wrapper.write_text(wrapper_source, encoding="utf-8")
            wrapper.chmod(0o755)
            hostile = root / "hostile"
            (hostile / "gandiva").mkdir(parents=True)
            (hostile / "gandiva/__init__.py").write_text(
                "raise RuntimeError('CHECKOUT-SHADOWED-INSTALLED-CODE')\n", encoding="utf-8"
            )
            environment = {
                **os.environ,
                "GANDIVA_CONFIG_FILE": str(config),
                "PYTHONPATH": str(hostile),
                "VIRTUAL_ENV": "/unrelated/virtualenv",
            }
            secret = "PROCESS-BOUNDARY-NVD-SECRET-90210"
            setting = subprocess.run(
                [str(wrapper), "config", "set", "nvd-api-key"], cwd=hostile,
                env=environment, input=secret + "\n", text=True,
                capture_output=True, timeout=15, check=False,
            )
            self.assertEqual(setting.returncode, 0, setting.stderr)
            self.assertNotIn(secret, setting.stdout + setting.stderr)
            self.assertIn(f"NVD_API_KEY={secret}", config.read_text(encoding="utf-8"))
            self.assertIn("# retained", config.read_text(encoding="utf-8"))
            for command, expected in ((["config", "show"], "NVD API Key       Configured"),
                                      (["providers"], "NVD            Configured")):
                result = subprocess.run([str(wrapper), *command], cwd=hostile,
                                        env=environment, text=True, capture_output=True,
                                        timeout=15, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
                self.assertNotIn(secret, result.stdout + result.stderr)
            unset = subprocess.run([str(wrapper), "config", "unset", "nvd-api-key"],
                                   cwd=hostile, env=environment, text=True,
                                   capture_output=True, timeout=15, check=False)
            self.assertEqual(unset.returncode, 0, unset.stderr)
            self.assertEqual(read_config(config)["NVD_API_KEY"], "")

    def test_web_app_uses_environment_paths_and_listener(self) -> None:
        with mock.patch.dict(os.environ, {
            "GANDIVA_BIND": "127.0.0.2", "GANDIVA_PORT": "9911",
            "GANDIVA_REPORT_DIR": "/tmp/gandiva-reports",
            "GANDIVA_OUTPUT_DIR": "/tmp/gandiva-nmap",
        }):
            app = create_app({"TESTING": True})
        self.assertEqual(app.config["GANDIVA_BIND_HOST"], "127.0.0.2")
        self.assertEqual(app.config["GANDIVA_BIND_PORT"], 9911)
        manager = app.extensions["gandiva_scan_manager"]
        self.assertEqual(manager.output_dir, Path("/tmp/gandiva-nmap"))

    @mock.patch("gandiva.doctor._port_available", return_value=True)
    @mock.patch("gandiva.doctor._service_active", return_value=False)
    @mock.patch("gandiva.doctor._command_version", return_value="test-version")
    def test_doctor_never_prints_nvd_key(self, command: mock.Mock,
                                         service: mock.Mock, port: mock.Mock) -> None:
        output = StringIO()
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "PLANTED-NVD-SECRET",
                                          "GANDIVA_REPORT_DIR": "/tmp",
                                          "GANDIVA_CACHE_DIR": "/tmp",
                                          "GANDIVA_TRAFFIC_DIR": "/tmp",
                                          "GANDIVA_LOG_DIR": "/tmp",
                                          "GANDIVA_TEMPORARY_SCAN_DIR": "/tmp",
                                          "GANDIVA_SAVED_SCAN_DIR": "/tmp"}):
            self.assertEqual(run_doctor(output), 0)
        self.assertNotIn("PLANTED-NVD-SECRET", output.getvalue())
        self.assertIn("Configured", output.getvalue())
