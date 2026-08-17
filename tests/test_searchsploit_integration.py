"""Canonical SearchSploit health and lifecycle regression tests."""

from io import StringIO
from pathlib import Path
import subprocess
import tempfile
from unittest import TestCase, mock

from gandiva.doctor import run_doctor
from gandiva.intelligence.searchsploit import (
    ExploitDbRepository,
    SearchSploitHealth,
    SearchSploitState,
    check_searchsploit,
    inspect_exploitdb_repository,
    _parse,
)
from gandiva.management import InstallPaths, command_providers, command_update_intelligence


class SearchSploitIntegrationTests(TestCase):
    def executable(self, root: Path) -> Path:
        path = root / "searchsploit"
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_missing_and_broken_symlink(self):
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(check_searchsploit().state, SearchSploitState.NOT_INSTALLED)
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / "searchsploit"
            link.symlink_to(Path(directory) / "missing")
            self.assertEqual(check_searchsploit(executable=str(link)).state,
                             SearchSploitState.BROKEN)

    def test_help_signature_is_required_and_never_uses_long_options(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = self.executable(Path(directory))
            valid = subprocess.CompletedProcess([], 2, "", "Usage: searchsploit [options]\nOptions")
            with mock.patch("subprocess.run", return_value=valid) as run:
                health = check_searchsploit(executable=str(executable))
            self.assertTrue(health.usable)
            self.assertEqual(run.call_args.args[0], [str(executable), "-h"])
            self.assertFalse(run.call_args.kwargs["shell"])

            illegal = subprocess.CompletedProcess([], 0, "SearchSploit", "illegal option -- -")
            with mock.patch("subprocess.run", return_value=illegal):
                self.assertEqual(check_searchsploit(executable=str(executable)).state,
                                 SearchSploitState.BROKEN)
            failed = subprocess.CompletedProcess([], 3, "Usage: searchsploit [options]\nOptions", "")
            with mock.patch("subprocess.run", return_value=failed):
                self.assertEqual(check_searchsploit(executable=str(executable)).state,
                                 SearchSploitState.BROKEN)

    def test_timeout_is_distinct_and_nonfatal(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = self.executable(Path(directory))
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("searchsploit", 5)):
                self.assertEqual(check_searchsploit(executable=str(executable)).state,
                                 SearchSploitState.TIMEOUT)
            with mock.patch("subprocess.run", side_effect=PermissionError("denied")):
                self.assertEqual(check_searchsploit(executable=str(executable)).state,
                                 SearchSploitState.BROKEN)

    def test_metadata_results_are_bounded_and_contain_no_exploit_content(self):
        import json
        rows = [{"EDB-ID": str(index), "Title": f"Reference {index}",
                 "Path": f"exploits/{index}.py", "Code": "DO-NOT-STORE"}
                for index in range(75)]
        identifiers, titles = _parse(json.dumps({"RESULTS_EXPLOIT": rows}))
        self.assertEqual(len(identifiers), 50)
        self.assertEqual(len(titles), 50)
        self.assertNotIn("DO-NOT-STORE", repr((identifiers, titles)))
        self.assertNotIn("exploits/", repr((identifiers, titles)))

    def test_repository_origin_cleanliness_and_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "exploitdb"
            (repository / ".git").mkdir(parents=True)
            with mock.patch("gandiva.intelligence.searchsploit._git",
                            side_effect=["https://gitlab.com/exploit-database/exploitdb.git", "", "abc123"]):
                state = inspect_exploitdb_repository(repository)
            self.assertTrue(state.official_remote)
            self.assertTrue(state.clean)
            self.assertEqual(state.revision, "abc123")
            with mock.patch("gandiva.intelligence.searchsploit._git",
                            side_effect=["https://example.invalid/wrong.git", "modified", "def456"]):
                state = inspect_exploitdb_repository(repository)
            self.assertFalse(state.official_remote)
            self.assertFalse(state.clean)

    def test_providers_default_is_local_and_check_uses_health(self):
        paths = InstallPaths(config_file=Path("/nonexistent/gandiva.env"))
        installed = SearchSploitHealth(SearchSploitState.INSTALLED, "/usr/bin/searchsploit")
        with mock.patch("gandiva.management.check_searchsploit", return_value=installed) as health:
            output = StringIO()
            command_providers([], output, paths)
            health.assert_called_once_with(validate=False)
            self.assertIn("SearchSploit   Installed", output.getvalue())
        available = SearchSploitHealth(SearchSploitState.AVAILABLE, "/usr/bin/searchsploit")
        with mock.patch("gandiva.management.check_searchsploit",
                        side_effect=[installed, available]), \
                mock.patch("gandiva.management._connectivity", return_value="Unavailable"):
            output = StringIO()
            command_providers(["--check"], output, paths)
        self.assertIn("SearchSploit check: Available", output.getvalue())

    def test_doctor_never_reports_illegal_option_as_pass(self):
        broken = SearchSploitHealth(SearchSploitState.BROKEN,
                                    "/usr/local/bin/searchsploit", detail="illegal option -- -")
        with mock.patch("gandiva.doctor.check_searchsploit", return_value=broken), \
                mock.patch("gandiva.doctor._command_version", return_value="fixture"), \
                mock.patch("gandiva.doctor._is_writable", return_value=True), \
                mock.patch("gandiva.doctor._secure_config", return_value=True), \
                mock.patch("gandiva.doctor._service_active", return_value=False), \
                mock.patch("gandiva.doctor._port_available", return_value=True), \
                mock.patch.object(Path, "is_file", return_value=True):
            output = StringIO()
            run_doctor(output)
        rendered = output.getvalue()
        self.assertIn("Installed but unusable", rendered)
        self.assertNotIn("illegal option", rendered)
        self.assertNotIn("[PASS    ] SearchSploit", rendered)

    def test_update_skips_dirty_repository_without_git_mutation(self):
        local = SearchSploitHealth(SearchSploitState.INSTALLED, "/usr/local/bin/searchsploit")
        repository = ExploitDbRepository(Path("/opt/exploitdb"), True, True, True, False)
        with mock.patch("gandiva.management.check_searchsploit", return_value=local), \
                mock.patch("gandiva.management.inspect_exploitdb_repository", return_value=repository), \
                mock.patch("gandiva.management.subprocess.run") as run:
            output = StringIO()
            command_update_intelligence([], output, InstallPaths())
        run.assert_not_called()
        self.assertIn("local changes detected", output.getvalue())
