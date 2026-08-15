"""Local management commands for the packaged Gandiva application."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import getpass
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import TextIO
from urllib.request import Request, urlopen

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION, RULE_CATEGORIES, RULE_COUNT
from gandiva.config import (
    SETTING_KEYS,
    read_config,
    update_config as _update_config,
    validate_config_file,
    validate_config_payload as _validate_config_payload,
    validate_setting as _validate_setting,
)
from gandiva.core.target import validate_target
from gandiva.detections.policy import RULE_POLICIES, enrich_finding
from gandiva.detections.network import detect_network_findings
from gandiva.doctor import _command_version, _service_active, run_doctor
from gandiva.intelligence.searchsploit import (
    DEFAULT_EXPLOITDB_PATH,
    SearchSploitState,
    check_searchsploit,
    inspect_exploitdb_repository,
)
from gandiva.reporting.report_builder import REPORT_FORMATS, ReportBuilder
from gandiva.utils.redaction import redact_sensitive
from gandiva.web.app import create_app


@dataclass(frozen=True, slots=True)
class InstallPaths:
    config_file: Path = Path("/etc/gandiva/gandiva.env")
    app_dir: Path = Path("/opt/gandiva/app")
    runtime_dir: Path = Path("/opt/gandiva/runtime")
    data_dir: Path = Path("/var/lib/gandiva")
    log_dir: Path = Path("/var/log/gandiva")
    service_file: Path = Path("/etc/systemd/system/gandiva.service")


def dispatch(command: str, arguments: list[str], *, output: TextIO = sys.stdout,
             paths: InstallPaths | None = None) -> int:
    """Dispatch a management command without invoking scanner logic."""
    paths = paths or InstallPaths(config_file=Path(os.getenv("GANDIVA_CONFIG_FILE", "/etc/gandiva/gandiva.env")))
    handlers = {
        "info": command_info, "status": command_status, "providers": command_providers,
        "config": command_config, "doctor": lambda a, o, p: run_doctor(o),
        "self-test": command_self_test, "benchmark": command_benchmark,
        "service": command_service, "backup": command_backup,
        "restore": command_restore, "update-intelligence": command_update_intelligence,
        "update": command_update,
    }
    handler = handlers.get(command)
    if handler is None:
        return 2
    return handler(arguments, output, paths)


def command_info(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments:
        return _usage_error("gandiva info accepts no arguments", output)
    print(f"Project Gandiva {PROJECT_VERSION}", file=output)
    print(f"Developed by {AUTHOR}\n", file=output)
    print(f"Detection Matrix {DETECTION_MATRIX_VERSION} ({RULE_COUNT} static rules)", file=output)
    for name, count in RULE_CATEGORIES.items():
        print(f"  {name:<12} {count}", file=output)
    print("\nModules: Nmap, network checks, HTTP, TLS, TShark, correlation, vulnerability intelligence", file=output)
    print("Reports: " + ", ".join(("json", *REPORT_FORMATS)), file=output)
    print(f"Application: {paths.app_dir}\nRuntime: {paths.runtime_dir}\nConfiguration: {paths.config_file}\nData: {paths.data_dir}", file=output)
    return 0


def command_status(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments:
        return _usage_error("gandiva status accepts no arguments", output)
    config = _read_management_config(paths.config_file)
    active = _service_active()
    pid = _systemctl_value("MainPID") if active else "0"
    print(f"Service: {'running' if active else 'stopped'}" + (f" (PID {pid})" if active and pid != "0" else ""), file=output)
    print(f"Listener: {config['GANDIVA_BIND']}:{config['GANDIVA_PORT']}", file=output)
    print(f"Detection Matrix: {DETECTION_MATRIX_VERSION}", file=output)
    print(f"NVD: {'configured' if config['NVD_API_KEY'] else 'not configured'}", file=output)
    searchsploit = check_searchsploit(validate=False)
    print(f"SearchSploit: {'installed' if searchsploit.state != SearchSploitState.NOT_INSTALLED else 'not installed'}", file=output)
    for name, key in (("Reports", "GANDIVA_REPORT_DIR"), ("Cache", "GANDIVA_CACHE_DIR"), ("Logs", "GANDIVA_LOG_DIR")):
        path = Path(config[key])
        try:
            writable = path.is_dir() and os.access(path, os.W_OK)
        except OSError:
            writable = False
        print(f"{name}: {path} ({'writable' if writable else 'not writable/inaccessible'})", file=output)
    return 0


def command_providers(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments not in ([], ["--check"]):
        return _usage_error("usage: gandiva providers [--check]", output)
    config = _read_management_config(paths.config_file)
    print(f"NVD            {'Configured' if config['NVD_API_KEY'] else 'Unconfigured (API key optional)'}", file=output)
    print("CISA KEV       Enabled; queried on demand", file=output)
    searchsploit = check_searchsploit(validate=False)
    print(f"SearchSploit   {'Installed' if searchsploit.state != SearchSploitState.NOT_INSTALLED else 'Not Installed'}", file=output)
    print("EPSS           Disabled", file=output)
    if arguments:
        checks = (
            ("NVD", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
             {"apiKey": config["NVD_API_KEY"]} if config["NVD_API_KEY"] else None),
            ("CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", None),
        )
        for name, url, headers in checks:
            print(f"{name} check: {_connectivity(url, headers)}", file=output)
        search_check = check_searchsploit()
        label = "Available" if search_check.usable else search_check.state.value.replace("_", " ").title()
        print(f"SearchSploit check: {label}", file=output)
    return 0


def command_config(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if not arguments or arguments == ["show"]:
        _show_config(_read_management_config(paths.config_file), output)
        return 0
    if arguments[0] == "set" and len(arguments) in (2, 3):
        setting = arguments[1]
        if setting not in SETTING_KEYS:
            return _usage_error("Unknown configuration setting", output)
        _require_root()
        if setting == "nvd-api-key":
            if len(arguments) != 2:
                return _usage_error("NVD API key must be entered at the secure prompt", output)
            value = _read_secret("Enter NVD API Key: ")
        else:
            if len(arguments) != 3:
                return _usage_error(f"A value is required for {setting}", output)
            value = arguments[2]
        _validate_setting(setting, value)
        _update_config(paths.config_file, SETTING_KEYS[setting], value)
        print("Configuration saved.\n\nRestart Gandiva to apply the change:\n\n"
              "  sudo gandiva service restart", file=output)
        return 0
    if arguments == ["unset", "nvd-api-key"]:
        _require_root()
        _update_config(paths.config_file, "NVD_API_KEY", "")
        print("Configuration saved.\n\nRestart Gandiva to apply the change:\n\n"
              "  sudo gandiva service restart", file=output)
        return 0
    return _usage_error("usage: gandiva config [show|set SETTING [VALUE]|unset nvd-api-key]", output)


def _read_secret(prompt: str) -> str:
    """Read a secret from the actual input channel without leaking its value."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    try:
        value = sys.stdin.readline()
    except OSError:
        # Some embedding and test environments expose an unreadable stdin.
        # Preserve the normal hidden-prompt behaviour in that case.
        return getpass.getpass(prompt)
    if value == "":
        raise ValueError("NVD API key input ended before a value was received.")
    return value.rstrip("\r\n")


def command_service(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if not arguments:
        return _usage_error("usage: gandiva service start|stop|restart|status|logs [--follow]", output)
    action = arguments[0]
    if action in {"start", "stop", "restart"}:
        if len(arguments) != 1:
            return _usage_error("Unexpected service arguments", output)
        _require_root()
        return _run_passthrough(["systemctl", action, "gandiva.service"])
    if action == "status" and len(arguments) == 1:
        return _run_passthrough(["systemctl", "status", "gandiva.service", "--no-pager"])
    if action == "logs" and arguments[1:] in ([], ["--follow"]):
        command = ["journalctl", "-u", "gandiva.service", "-n", "100", "--no-pager"]
        if arguments[1:] == ["--follow"]:
            command = ["journalctl", "-u", "gandiva.service", "-f"]
        return _run_passthrough(command)
    return _usage_error("Invalid service command", output)


def command_backup(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if len(arguments) > 1:
        return _usage_error("usage: sudo gandiva backup [OUTPUT]", output)
    _require_root()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = Path(arguments[0] if arguments else f"gandiva-backup-{timestamp}.tar.gz").resolve()
    _create_backup(destination, paths)
    print(f"Backup created: {destination}\nWARNING: Backup contains sensitive configuration.", file=output)
    return 0


def command_restore(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if len(arguments) != 1:
        return _usage_error("usage: sudo gandiva restore FILE", output)
    _require_root()
    source = Path(arguments[0]).resolve()
    if not source.is_file():
        raise ValueError(f"Backup not found: {source}")
    _validate_archive(source)
    rollback = source.parent / f"gandiva-rollback-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.tar.gz"
    _create_backup(rollback, paths)
    active = _service_active()
    if active:
        _run_checked(["systemctl", "stop", "gandiva.service"])
    try:
        _restore_archive(source, paths)
    except Exception:
        _restore_archive(rollback, paths)
        if active:
            _run_checked(["systemctl", "start", "gandiva.service"])
        raise
    if active:
        _run_checked(["systemctl", "start", "gandiva.service"])
    print(f"Restore completed. Rollback backup: {rollback}", file=output)
    return 0


def command_self_test(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments not in ([], ["--localhost"]):
        return _usage_error("usage: gandiva self-test [--localhost]", output)
    checks: list[tuple[str, bool]] = []
    checks.append(("Target validation", validate_target("127.0.0.1").hostname == "127.0.0.1"))
    checks.append(("Detection Matrix", _matrix_reconciled()))
    finding = enrich_finding({"finding_id": "GDV-NET-001", "severity": "informational"}, "loopback")
    checks.append(("Synthetic finding", finding.get("finding_class") == "observation"))
    checks.append(("Redaction", "PLANTED" not in json.dumps(redact_sensitive({"password": "PLANTED"}))))
    with tempfile.TemporaryDirectory() as directory:
        result = {"scan_target": "127.0.0.1", "scanned_at": "20260101T000000Z", "findings": [], "correlations": [], "summary": {}}
        generated = ReportBuilder(result).generate(["all"], Path(directory))
        checks.append(("ReportBuilder", len(generated.paths) == 3 and not generated.errors))
    checks.append(("Flask app", create_app({"TESTING": True}).testing))
    checks.append(("Nmap", bool(_command_version("nmap"))))
    tshark = shutil.which("tshark")
    checks.append(("TShark", not tshark or bool(_command_version("tshark"))))
    searchsploit = check_searchsploit()
    print(f"[{'PASS' if searchsploit.usable else 'OPTIONAL'}] SearchSploit: "
          f"{'Available' if searchsploit.usable else searchsploit.state.value.replace('_', ' ').title()}",
          file=output)
    if arguments == ["--localhost"]:
        from gandiva.core.scanner import discover_target
        with tempfile.TemporaryDirectory() as directory:
            try:
                discover_target("127.0.0.1", timeout=30, output_dir=Path(directory),
                                network_check_timeout=1, enable_vulnerability_intelligence=False)
                checks.append(("Bounded localhost scan", True))
            except Exception:
                checks.append(("Bounded localhost scan", False))
    for name, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}", file=output)
    ok = all(passed for _, passed in checks)
    print(f"\nSelf-test result: {'PASS' if ok else 'FAIL'}", file=output)
    return 0 if ok else 1


def command_benchmark(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments:
        return _usage_error("gandiva benchmark accepts no arguments", output)
    started = time.perf_counter()
    for _ in range(1000):
        validate_target("10.15.20.23")
        detect_network_findings({"hosts": [{"target_address": "10.15.20.23", "hostname": "", "host_status": "up", "services": []}]})
        redact_sensitive({"authorization": "secret", "safe": [1, 2, 3]})
        json.dumps({"rules": list(RULE_POLICIES), "version": PROJECT_VERSION})
    elapsed = time.perf_counter() - started
    with tempfile.TemporaryDirectory() as directory:
        ReportBuilder({"scan_target": "benchmark", "findings": [], "correlations": [], "summary": {}}).generate(["all"], Path(directory))
    print(f"Project Gandiva local benchmark\nPython: {platform.python_version()}\nCPU: {os.cpu_count() or 'unknown'} logical\nRAM: {_ram_mib()} MiB\nOperations: 1000\nElapsed: {elapsed:.4f}s", file=output)
    print("Scanner timing parameters were not modified.", file=output)
    return 0


def command_update_intelligence(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments:
        return _usage_error("gandiva update-intelligence accepts no arguments", output)
    print("CISA KEV      Query-on-demand; refreshed during each intelligence-enabled scan", file=output)
    print("NVD           Query-on-demand; no local mirror", file=output)
    print(f"SearchSploit  {_update_searchsploit()}", file=output)
    print("EPSS          Disabled", file=output)
    return 0


def command_update(arguments: list[str], output: TextIO, paths: InstallPaths) -> int:
    if arguments not in ([], ["--development"]):
        return _usage_error("usage: gandiva update [--development]", output)
    if arguments == ["--development"]:
        root = Path.cwd()
        if not (root / ".git").exists():
            print("Not a development Git checkout; no update performed.", file=output)
            return 1
        result = subprocess.run(["git", "status", "--porcelain"], cwd=root,
                                capture_output=True, text=True, timeout=5,
                                check=False, shell=False)
        if result.returncode or result.stdout.strip():
            print("Development checkout is dirty; update refused.", file=output)
            return 1
        print("Development checkout is clean. Automatic Git updates are intentionally disabled; fetch and review a trusted release manually.", file=output)
        return 0
    print(f"Automatic release updates are not yet configured.\nCurrent version: {PROJECT_VERSION}", file=output)
    return 0


def _update_searchsploit() -> str:
    """Safely fast-forward the approved clean Exploit-DB checkout."""
    health = check_searchsploit(validate=False)
    if health.state == SearchSploitState.NOT_INSTALLED:
        return "Unavailable"
    repository = inspect_exploitdb_repository(DEFAULT_EXPLOITDB_PATH)
    if not repository.git_repository:
        checked = check_searchsploit()
        return "Available; managed outside /opt/exploitdb" if checked.usable else "Unavailable"
    if not repository.official_remote:
        return "Update skipped: repository origin is not the approved Exploit-DB GitLab remote"
    if repository.clean is not True:
        return "Update skipped: local changes detected"
    before = repository.revision
    try:
        fetched = subprocess.run(
            ["git", "-C", str(DEFAULT_EXPLOITDB_PATH), "fetch", "--depth", "1", "origin"],
            capture_output=True, text=True, timeout=60, check=False, shell=False,
        )
        if fetched.returncode != 0:
            return "Unavailable: update fetch failed"
        merged = subprocess.run(
            ["git", "-C", str(DEFAULT_EXPLOITDB_PATH), "merge", "--ff-only", "FETCH_HEAD"],
            capture_output=True, text=True, timeout=30, check=False, shell=False,
        )
        if merged.returncode != 0:
            return "Update skipped: fast-forward was not possible"
    except (OSError, subprocess.TimeoutExpired):
        return "Unavailable: update command failed"
    after = inspect_exploitdb_repository(DEFAULT_EXPLOITDB_PATH).revision
    checked = check_searchsploit()
    if not checked.usable:
        return "Updated but SearchSploit is unusable"
    return "Already current" if before and before == after else "Updated"


def _show_config(config: dict[str, str], output: TextIO) -> None:
    print("Web UI", file=output)
    print(f"  Bind Address      {config['GANDIVA_BIND']}\n  Port              {config['GANDIVA_PORT']}", file=output)
    print("\nIntelligence", file=output)
    print(f"  NVD API Key       {'Configured' if config['NVD_API_KEY'] else 'Not configured'}", file=output)
    searchsploit = check_searchsploit(validate=False)
    print(f"  CISA KEV          Enabled\n  SearchSploit      "
          f"{'Installed' if searchsploit.state != SearchSploitState.NOT_INSTALLED else 'Not installed'}"
          "\n  EPSS              Disabled", file=output)
    print("\nStorage", file=output)
    for label, key in (("Reports", "GANDIVA_REPORT_DIR"), ("Cache", "GANDIVA_CACHE_DIR"),
                       ("Traffic", "GANDIVA_TRAFFIC_DIR"), ("Logs", "GANDIVA_LOG_DIR"),
                       ("Temporary scans", "GANDIVA_TEMPORARY_SCAN_DIR"),
                       ("Saved scans", "GANDIVA_SAVED_SCAN_DIR")):
        print(f"  {label:<17} {config[key]}", file=output)


def _read_management_config(path: Path) -> dict[str, str]:
    """Fail explicitly rather than displaying defaults for a broken installation."""
    if path.exists() or path.is_symlink():
        validate_config_file(path)
    return read_config(path)


def _create_backup(destination: Path, paths: InstallPaths) -> None:
    if destination.exists():
        raise FileExistsError(f"Backup destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination, "w:gz") as archive:
        if paths.config_file.is_file() and not paths.config_file.is_symlink():
            validate_config_file(paths.config_file)
            archive.add(paths.config_file, arcname="etc/gandiva/gandiva.env", recursive=False)
        _add_tree(archive, paths.data_dir / "reports",
                  PurePosixPath("var/lib/gandiva/reports"), exclude=destination)
    destination.chmod(0o600)


def _add_tree(archive: tarfile.TarFile, source: Path, arc_root: PurePosixPath,
              *, exclude: Path | None = None) -> None:
    if not source.exists():
        return
    for item in sorted(source.rglob("*")):
        if (exclude is not None and item.resolve() == exclude.resolve()) or item.is_symlink() or not item.is_file():
            continue
        archive.add(item, arcname=str(arc_root / item.relative_to(source)), recursive=False)


def _validate_archive(source: Path) -> None:
    total = 0
    seen: set[PurePosixPath] = set()
    with tarfile.open(source, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > 10_000:
            raise ValueError("Backup contains too many entries.")
        for member in members:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Backup contains an unsafe path.")
            if path in seen:
                raise ValueError("Backup contains a duplicate path.")
            seen.add(path)
            if not _approved_member(path) or not (member.isfile() or member.isdir()):
                raise ValueError("Backup contains an unsupported entry.")
            total += member.size
            if total > 1_000_000_000:
                raise ValueError("Backup expands beyond the one-gigabyte safety limit.")
            if path == PurePosixPath("etc/gandiva/gandiva.env") and member.isfile():
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("Configuration entry cannot be read.")
                _validate_config_payload(stream.read(65_537))


def _approved_member(path: PurePosixPath) -> bool:
    parts = path.parts
    config = parts == ("etc", "gandiva") or parts == ("etc", "gandiva", "gandiva.env")
    reports = parts[:4] == ("var", "lib", "gandiva", "reports")
    return config or reports


def _restore_archive(source: Path, paths: InstallPaths) -> None:
    _validate_archive(source)
    with tarfile.open(source, "r:*") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            archive_path = PurePosixPath(member.name)
            if archive_path.parts[:2] == ("etc", "gandiva"):
                relative = Path(*archive_path.parts[2:])
                root = paths.config_file.parent
            else:
                relative = Path(*archive_path.parts[4:])
                root = paths.data_dir / "reports"
            destination = _safe_destination(root, relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("Backup member could not be read.")
            descriptor, temporary = tempfile.mkstemp(prefix=".restore.", dir=destination.parent)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    shutil.copyfileobj(stream, handle, length=64 * 1024)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temporary, member.mode & 0o770 or 0o600)
                access_acl: bytes | None = None
                if destination == paths.config_file and destination.exists():
                    try:
                        access_acl = os.getxattr(destination, "system.posix_acl_access")
                    except OSError:
                        pass
                if access_acl is not None:
                    os.setxattr(temporary, "system.posix_acl_access", access_acl)
                os.replace(temporary, destination)
                try:
                    if root == paths.config_file.parent:
                        shutil.chown(destination, user="root", group="gandiva")
                        destination.chmod(0o640)
                    else:
                        shutil.chown(destination, user="gandiva", group="gandiva")
                except (LookupError, PermissionError):
                    pass
                except OSError as exc:
                    # Some rootless/user-namespace filesystems reject otherwise
                    # valid mapped ownership changes with EINVAL.
                    if exc.errno != errno.EINVAL:
                        raise
                directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass


def _require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("This command requires sudo/root privileges.")


def _safe_destination(root: Path, relative: Path) -> Path:
    """Return an allowlisted restore destination with no symlink escape."""
    root_resolved = root.resolve()
    current = root
    for component in relative.parts[:-1]:
        current = current / component
        if current.is_symlink():
            raise ValueError("Restore destination contains a symlink.")
    raw_candidate = root / relative
    if raw_candidate.is_symlink():
        raise ValueError("Restore destination is a symlink.")
    candidate = raw_candidate.resolve(strict=False)
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise ValueError("Restore destination escapes the approved root.")
    return candidate


def _matrix_reconciled() -> bool:
    """Reconcile documentation, detector code, and canonical policy IDs."""
    root = Path(__file__).resolve().parents[1]
    document = root / "docs/detection-matrix-v2.1.md"
    pattern = re.compile(r"GDV-(?:NET|WEB|TLS|TRF|COR)-[0-9]{3}")
    try:
        documented = set(pattern.findall(document.read_text(encoding="utf-8")))
        implemented: set[str] = set()
        for directory in (root / "gandiva/detections", root / "gandiva/correlation"):
            for source in directory.glob("*.py"):
                implemented.update(pattern.findall(source.read_text(encoding="utf-8")))
    except OSError:
        return False
    return documented == implemented == set(RULE_POLICIES) and len(documented) == RULE_COUNT


def _run_passthrough(arguments: list[str]) -> int:
    try:
        return subprocess.run(arguments, check=False, shell=False).returncode
    except KeyboardInterrupt:
        return 130
    except FileNotFoundError:
        print(f"Required command not found: {arguments[0]}", file=sys.stderr)
        return 1


def _run_checked(arguments: list[str]) -> None:
    subprocess.run(arguments, check=True, shell=False, timeout=30)


def _systemctl_value(property_name: str) -> str:
    try:
        result = subprocess.run(["systemctl", "show", "gandiva.service", "--property", property_name, "--value"],
                                capture_output=True, text=True, timeout=3, check=False, shell=False)
        return result.stdout.strip()[:40]
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _connectivity(url: str, extra_headers: dict[str, str] | None = None) -> str:
    try:
        headers = {"User-Agent": f"Project-Gandiva/{PROJECT_VERSION}"}
        if extra_headers:
            headers.update(extra_headers)
        request = Request(url, headers=headers)
        with urlopen(request, timeout=4) as response:
            response.read(1)
        return "Available"
    except Exception as exc:
        return f"Unavailable ({exc.__class__.__name__})"


def _ram_mib() -> int | str:
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // (1024 * 1024)
    except (ValueError, OSError, AttributeError):
        return "unknown"


def _usage_error(message: str, output: TextIO) -> int:
    print(message, file=output)
    return 2
