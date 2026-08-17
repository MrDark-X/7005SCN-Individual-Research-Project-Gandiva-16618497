"""Interactive, secret-safe first-install configuration helpers."""

from __future__ import annotations

import getpass
from pathlib import Path
import sys
from typing import Callable, TextIO

from gandiva.config import read_config, update_config, validate_config_file, validate_setting


def configure_optional_nvd_key(
    path: Path,
    *,
    fresh: bool,
    input_stream: TextIO = sys.stdin,
    output: TextIO = sys.stdout,
    secret_reader: Callable[[str], str] = getpass.getpass,
) -> bool:
    """Offer optional NVD configuration and return whether a key is configured."""
    validate_config_file(path)
    if read_config(path)["NVD_API_KEY"]:
        print("[PASS] Existing NVD API configuration preserved.", file=output)
        return True

    if not input_stream.isatty():
        print("[INFO] NVD API key not configured during non-interactive installation.\n"
              "       Configure later with:\n"
              "       sudo gandiva config set nvd-api-key", file=output)
        return False

    print("\n--------------------------------------------------\n"
          "Vulnerability Intelligence Configuration\n"
          "--------------------------------------------------\n\n"
          "Gandiva can use the NIST NVD API for CVE enrichment.\n\n"
          "An API key is recommended but not required.\n", file=output)
    prompt = ("Configure an NVD API key now? [Y/n]: " if fresh else
              "NVD API key is currently not configured.\nConfigure one now? [Y/n]: ")
    if not _yes_no(prompt, input_stream, output):
        _print_skipped(output)
        return False

    while True:
        first = secret_reader("Enter NVD API Key: ")
        second = secret_reader("Confirm NVD API Key: ")
        if first != second:
            print("NVD API keys do not match.", file=output)
        else:
            try:
                validate_setting("nvd-api-key", first)
            except ValueError:
                print("Invalid NVD API key format.", file=output)
            else:
                update_config(path, "NVD_API_KEY", first)
                print("[PASS] NVD API key saved securely", file=output)
                print("\nVerify provider connectivity later with:\n\n"
                      "  gandiva providers --check", file=output)
                return True
        if not _yes_no("Retry? [Y/n]: ", input_stream, output):
            _print_skipped(output)
            return False


def main(argv: list[str] | None = None) -> int:
    """Run the installed helper; no API key is accepted as an argument."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    fresh = False
    if arguments == ["--fresh"]:
        fresh = True
    elif arguments:
        print("usage: install-config [--fresh]", file=sys.stderr)
        return 2
    try:
        configure_optional_nvd_key(
            Path("/etc/gandiva/gandiva.env"), fresh=fresh
        )
    except (OSError, ValueError) as exc:
        # Validation errors contain no configuration values.
        print(f"ERROR: NVD configuration could not be updated ({exc}).", file=sys.stderr)
        return 1
    return 0


def _yes_no(prompt: str, input_stream: TextIO, output: TextIO) -> bool:
    while True:
        output.write(prompt)
        output.flush()
        response = input_stream.readline()
        if response == "":
            return False
        normalized = response.strip().lower()
        if normalized in {"", "y", "yes"}:
            return True
        if normalized in {"n", "no"}:
            return False
        print("Please answer yes or no.", file=output)


def _print_skipped(output: TextIO) -> None:
    print("[INFO] NVD API key not configured.\n"
          "       You can configure it later with:\n\n"
          "       sudo gandiva config set nvd-api-key", file=output)


if __name__ == "__main__":
    raise SystemExit(main())
