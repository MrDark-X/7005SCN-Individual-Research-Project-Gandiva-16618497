"""Installation diagnostics for the packaged Gandiva application."""

from __future__ import annotations

import os
import platform
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import TextIO

from gandiva import DETECTION_MATRIX_VERSION, PROJECT_VERSION, RULE_CATEGORIES, RULE_COUNT
from gandiva.intelligence.searchsploit import (
    SearchSploitState, check_searchsploit, inspect_exploitdb_repository,
)


def run_doctor(output: TextIO = sys.stdout) -> int:
    """Print bounded, non-secret installation diagnostics."""
    rows: list[tuple[str, str, str]] = [
        ("PASS", "Gandiva", PROJECT_VERSION),
        ("PASS", "Detection Matrix", DETECTION_MATRIX_VERSION),
        ("PASS", "Static rules", str(RULE_COUNT)),
        ("PASS", "Python", sys.version.split()[0]),
    ]
    required_ok = True
    for label, command in (("Nmap", "nmap"), ("TShark", "tshark"),
                           ("tcpdump", "tcpdump"), ("OpenSSL", "openssl")):
        version = _command_version(command)
        state = "PASS" if version else "FAIL"
        rows.append((state, label, version or "Not installed"))
        required_ok &= bool(version)
    searchsploit = check_searchsploit()
    search_state = "PASS" if searchsploit.usable else "OPTIONAL"
    search_detail = ("Installed" if searchsploit.usable else
                     "Not installed" if searchsploit.state == SearchSploitState.NOT_INSTALLED
                     else "Installed but unusable")
    rows.append((search_state, "SearchSploit", search_detail))
    if searchsploit.executable:
        rows.append(("INFO", "SearchSploit path", searchsploit.executable))
    if searchsploit.database:
        rows.append(("INFO", "Exploit-DB database", searchsploit.database))
        repository = inspect_exploitdb_repository(Path(searchsploit.database))
        if repository.revision:
            rows.append(("INFO", "Exploit-DB revision", repository.revision))
    rows.append(("PASS" if os.getenv("NVD_API_KEY") else "OPTIONAL", "NVD API key",
                 "Configured" if os.getenv("NVD_API_KEY") else "Not configured"))
    rows.append(("INFO", "CISA KEV", "Network provider; non-fatal when unavailable"))
    rows.append(("INFO", "EPSS", "Disabled/unavailable"))
    rows.extend((
        ("INFO", "CPU", f"{os.cpu_count() or 'unknown'} logical CPUs ({platform.machine()})"),
        ("INFO", "RAM", _memory_summary()),
    ))
    for label, default, variable in (
        ("Reports directory", "/var/lib/gandiva/reports", "GANDIVA_REPORT_DIR"),
        ("Cache directory", "/var/lib/gandiva/cache", "GANDIVA_CACHE_DIR"),
        ("Traffic workspace", "/var/lib/gandiva/traffic", "GANDIVA_TRAFFIC_DIR"),
        ("Logs directory", "/var/log/gandiva", "GANDIVA_LOG_DIR"),
        ("Temporary scans", "/var/lib/gandiva/temporary-scans", "GANDIVA_TEMPORARY_SCAN_DIR"),
        ("Saved scans", "/var/lib/gandiva/saved-scans", "GANDIVA_SAVED_SCAN_DIR"),
    ):
        path = Path(os.getenv(variable, default))
        writable = _is_writable(path)
        rows.append(("PASS" if writable else "FAIL", label,
                     f"{path} ({'writable' if writable else 'not writable'})"))
        required_ok &= writable
        if label == "Temporary scans":
            rows.append(("INFO", "Temporary retention", "24 hours"))
        elif label == "Saved scans":
            rows.append(("INFO", "Saved retention", "Persistent"))
    disk_path = Path(os.getenv("GANDIVA_REPORT_DIR", "/var/lib/gandiva/reports"))
    try:
        free = shutil.disk_usage(disk_path).free // (1024 * 1024)
        rows.append(("INFO", "Free disk", f"{free} MiB"))
    except OSError:
        rows.append(("INFO", "Free disk", "Unknown"))
    config = Path(os.getenv("GANDIVA_CONFIG_FILE", "/etc/gandiva/gandiva.env"))
    installed = (os.getenv("GANDIVA_INSTALLED") == "1" or
                 Path("/opt/gandiva/runtime") in Path(sys.executable).parents)
    config_ok = _secure_config(config)
    rows.append(("PASS" if config_ok else ("FAIL" if installed else "INFO"), "Configuration", f"{config} ({'secure' if config_ok else 'missing/insecure'})"))
    required_ok &= config_ok or not installed
    runtime = Path(sys.executable)
    runtime_ok = not installed or Path("/opt/gandiva/runtime") in runtime.parents
    rows.append(("PASS" if runtime_ok else "FAIL", "Runtime", str(runtime)))
    required_ok &= runtime_ok
    unit = Path(os.getenv("GANDIVA_SERVICE_FILE", "/etc/systemd/system/gandiva.service"))
    rows.append(("PASS" if unit.is_file() else ("FAIL" if installed else "INFO"), "Systemd unit", str(unit)))
    required_ok &= unit.is_file() or not installed
    active = _service_active()
    port = int(os.getenv("GANDIVA_PORT", "8834"))
    port_free = _port_available(port)
    rows.append(("PASS" if port_free or active else "FAIL", f"Port {port}",
                 "Available" if port_free else "In use; process ownership not asserted"))
    rows.append(("INFO", "Web service", "Running" if active else "Stopped/unknown"))
    capture_tool = shutil.which("dumpcap") or shutil.which("tcpdump")
    rows.append(("INFO", "Live capture", "Tool available; capture authorisation is environment-specific"
                 if capture_tool else "Unavailable (optional)"))
    rows.append(("PASS" if shutil.which("tshark") else "FAIL", "Offline traffic",
                 "Available" if shutil.which("tshark") else "Unavailable"))
    try:
        from gandiva.web.app import create_app
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory)
            rules = {rule.rule for rule in create_app({
                "TESTING": True,
                "GANDIVA_REPORT_DIR": probe / "reports",
                "GANDIVA_OUTPUT_DIR": probe / "nmap",
                "GANDIVA_TEMPORARY_SCAN_DIR": probe / "temporary-scans",
                "GANDIVA_SAVED_SCAN_DIR": probe / "saved-scans",
            }).url_map.iter_rules()}
        progress_ok = ("/scans/<uuid:scan_id>/progress" in rules and
                       "/scans/<uuid:scan_id>/status" in rules)
    except Exception:
        progress_ok = False
    rows.append(("PASS" if progress_ok else "FAIL", "Progress subsystem",
                 "Available" if progress_ok else "Unavailable"))
    required_ok &= progress_ok
    print("Project Gandiva Doctor\n", file=output)
    print("Rules: " + ", ".join(f"{name} {count}" for name, count in RULE_CATEGORIES.items()) + "\n", file=output)
    for state, label, detail in rows:
        print(f"[{state:<8}] {label:<22} {detail}", file=output)
    print(f"\nDoctor result: {'PASS' if required_ok else 'FAIL'}", file=output)
    return 0 if required_ok else 1


def _command_version(command: str) -> str:
    executable = shutil.which(command)
    if not executable:
        return ""
    arguments = [executable, "--version"]
    if command == "openssl":
        arguments = [executable, "version"]
    try:
        result = subprocess.run(arguments, capture_output=True, text=True,
                                timeout=5, check=False, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if result.returncode != 0:
        return ""
    text = (result.stdout or result.stderr).splitlines()
    return text[0][:160] if text else "Installed"


def _service_active() -> bool:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        result = subprocess.run([systemctl, "is-active", "--quiet", "gandiva.service"],
                                timeout=3, check=False, shell=False,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _port_available(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def _memory_summary() -> str:
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        return f"{pages * size // (1024 * 1024)} MiB"
    except (ValueError, OSError, AttributeError):
        return "Unknown"


def _secure_config(path: Path) -> bool:
    try:
        stat = path.stat()
        return path.is_file() and stat.st_uid == 0 and stat.st_mode & 0o027 == 0
    except OSError:
        return False


def _is_writable(path: Path) -> bool:
    try:
        return path.is_dir() and os.access(path, os.W_OK)
    except OSError:
        return False
