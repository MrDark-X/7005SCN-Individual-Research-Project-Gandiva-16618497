"""Installed command dispatcher for Project Gandiva."""

from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import sys
import tarfile

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION
from gandiva.config import load_environment, restore_environment
from gandiva.utils.redaction import redact_text

ENV_FILE = Path("/etc/gandiva/gandiva.env")


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch installed commands to canonical Gandiva modules."""
    try:
        changed = load_environment(Path(os.getenv("GANDIVA_CONFIG_FILE", str(ENV_FILE))))
    except (OSError, ValueError) as exc:
        print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
        return 1
    try:
        return _dispatch(list(sys.argv[1:] if argv is None else argv))
    finally:
        restore_environment(changed)


def _dispatch(arguments: list[str]) -> int:
    """Dispatch one command while its installed environment is active."""
    if not arguments or arguments[0] in {"-h", "--help", "help"}:
        print(_help())
        return 0
    if arguments[0] in {"-V", "--version", "version"}:
        print(f"Project Gandiva {PROJECT_VERSION} (Detection Matrix {DETECTION_MATRIX_VERSION})")
        return 0
    command = arguments.pop(0)
    management_commands = {"info", "status", "providers", "config", "doctor",
                           "self-test", "benchmark", "service", "backup", "restore",
                           "update-intelligence", "update"}
    if command in management_commands:
        from gandiva.management import dispatch
        try:
            return dispatch(command, arguments)
        except (OSError, ValueError, PermissionError, tarfile.TarError) as exc:
            print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
            return 1
    if command == "web":
        if arguments:
            print("gandiva web does not accept command-line arguments", file=sys.stderr)
            return 2
        from gandiva.web.app import main as web_main
        web_main()
        return 0
    if command != "scan":
        arguments.insert(0, command)
    from gandiva.main import main as scan_main
    return scan_main(_storage_arguments(arguments))


def _storage_arguments(arguments: list[str]) -> list[str]:
    """Apply installed storage defaults without overriding explicit CLI flags."""
    result = list(arguments)
    for flag, variable in (("--output-dir", "GANDIVA_OUTPUT_DIR"),
                           ("--report-dir", "GANDIVA_REPORT_DIR")):
        value = os.getenv(variable)
        if value and flag not in result:
            result.extend([flag, value])
    return result


def _load_environment(path: Path) -> set[str]:
    """Compatibility wrapper for the canonical configuration loader."""
    return set(load_environment(path))


def _help() -> str:
    return f"""Project Gandiva {PROJECT_VERSION}
Developed by {AUTHOR}
Integrated Security Assessment Platform

Usage:
  gandiva <target> [scan options]
  gandiva COMMAND [options]

Assessment:
  scan                 Assess one target

Application:
  web                  Run the Web UI in the foreground
  status               Show fast local status
  info                 Show application and matrix information

Configuration:
  config               Show or safely update configuration
  providers            Show intelligence-provider status

Maintenance:
  doctor               Diagnose the installed environment
  self-test            Run offline functional checks
  benchmark            Benchmark local internal operations
  update-intelligence  Describe/refresh supported intelligence data
  update               Show safe release-update status

Data:
  backup               Back up configuration and reports
  restore              Restore an approved Gandiva backup

Service:
  service start|stop|restart|status|logs

Version:
  version

Examples:
  gandiva 10.15.20.23 --verbose
  gandiva config show
  sudo gandiva config set nvd-api-key
  gandiva providers
  gandiva doctor

Run 'gandiva scan --help' for scanner options.
The Web UI listens according to /etc/gandiva/gandiva.env.
"""


if __name__ == "__main__":
    raise SystemExit(main())
