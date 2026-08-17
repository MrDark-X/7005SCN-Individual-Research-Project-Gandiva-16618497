"""Canonical installed and development configuration handling."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import tempfile

DEFAULT_CONFIG: dict[str, str] = {
    "GANDIVA_BIND": "0.0.0.0",
    "GANDIVA_PORT": "8834",
    "NVD_API_KEY": "",
    "GANDIVA_OUTPUT_DIR": "/var/lib/gandiva/nmap",
    "GANDIVA_REPORT_DIR": "/var/lib/gandiva/reports",
    "GANDIVA_CACHE_DIR": "/var/lib/gandiva/cache",
    "GANDIVA_TRAFFIC_DIR": "/var/lib/gandiva/traffic",
    "GANDIVA_LOG_DIR": "/var/log/gandiva",
    "GANDIVA_TEMPORARY_SCAN_DIR": "/var/lib/gandiva/temporary-scans",
    "GANDIVA_SAVED_SCAN_DIR": "/var/lib/gandiva/saved-scans",
}
SETTING_KEYS: dict[str, str] = {
    "nvd-api-key": "NVD_API_KEY",
    "bind": "GANDIVA_BIND",
    "port": "GANDIVA_PORT",
    "report-dir": "GANDIVA_REPORT_DIR",
    "cache-dir": "GANDIVA_CACHE_DIR",
}
DEFAULT_CONFIG_PATH = Path("/etc/gandiva/gandiva.env")


def configured_path() -> Path:
    """Return the explicit test/development override or installed source of truth."""
    return Path(os.getenv("GANDIVA_CONFIG_FILE", str(DEFAULT_CONFIG_PATH)))


def read_config(path: Path | None = None) -> dict[str, str]:
    """Read the strict environment schema without evaluating shell syntax."""
    path = path or configured_path()
    values = dict(DEFAULT_CONFIG)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        if key in DEFAULT_CONFIG:
            values[key] = _unquote(value)
    return values


def load_environment(path: Path | None = None) -> dict[str, str | None]:
    """Load allowlisted values and return prior state for exact restoration."""
    path = path or configured_path()
    try:
        payload = path.read_bytes()
    except OSError:
        return {}
    validate_config_payload(payload)
    lines = payload.decode("utf-8").splitlines()
    previous: dict[str, str | None] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        if key in DEFAULT_CONFIG:
            previous.setdefault(key, os.environ.get(key))
            # The installed file is authoritative, including an intentionally
            # blank NVD key; inherited values must not silently override it.
            os.environ[key] = _unquote(value)
    return previous


def restore_environment(previous: dict[str, str | None]) -> None:
    """Restore environment values changed by :func:`load_environment`."""
    for key, value in previous.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def validate_config_file(path: Path | None = None) -> None:
    path = path or configured_path()
    if path.is_symlink():
        raise ValueError("Configuration must not be a symbolic link.")
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Configuration cannot be read: {path}") from exc
    validate_config_payload(payload)


def validate_setting(setting: str, value: str) -> None:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("Configuration values must not contain control characters.")
    if setting == "port":
        try:
            port = int(value)
        except ValueError as exc:
            raise ValueError("Port must be an integer from 1 to 65535.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("Port must be an integer from 1 to 65535.")
    elif setting == "bind":
        if value != "localhost":
            try:
                ipaddress.IPv4Address(value)
            except ipaddress.AddressValueError as exc:
                raise ValueError("Bind must be localhost or a valid IPv4 address.") from exc
    elif setting.endswith("-dir") and not Path(value).is_absolute():
        raise ValueError("Installed filesystem paths must be absolute.")
    elif setting == "nvd-api-key":
        if not value:
            raise ValueError("NVD API key must not be empty; use unset instead.")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
            raise ValueError("NVD API key contains unsupported characters.")


def update_config(path: Path, key: str, value: str) -> None:
    """Atomically update exactly one validated key and fsync file and directory."""
    if key not in DEFAULT_CONFIG:
        raise ValueError("Unknown configuration key.")
    if path.is_symlink():
        raise ValueError("Configuration must not be a symbolic link.")
    validate_config_file(path)
    original = path.read_text(encoding="utf-8").splitlines()
    updated: list[str] = []
    replacements = 0
    for line in original:
        if line.split("=", 1)[0].strip() == key and not line.lstrip().startswith("#"):
            updated.append(f"{key}={value}")
            replacements += 1
        else:
            updated.append(line)
    if replacements > 1:
        raise ValueError("Configuration contains a duplicate key.")
    if not replacements:
        updated.append(f"{key}={value}")
    stat = path.stat()
    access_acl: bytes | None = None
    try:
        access_acl = os.getxattr(path, "system.posix_acl_access")
    except OSError:
        pass
    descriptor, temporary = tempfile.mkstemp(prefix=".gandiva.env.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write("\n".join(updated) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, stat.st_mode & 0o7777)
        os.chown(temporary, stat.st_uid, stat.st_gid)
        if access_acl is not None:
            os.setxattr(temporary, "system.posix_acl_access", access_acl)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def validate_config_payload(payload: bytes) -> None:
    if len(payload) > 65_536:
        raise ValueError("Configuration exceeds the 64 KiB safety limit.")
    try:
        lines = payload.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("Configuration is not valid UTF-8.") from exc
    seen: set[str] = set()
    values: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise ValueError("Configuration contains a malformed line.")
        key, value = stripped.split("=", 1)
        if key not in DEFAULT_CONFIG or key in seen:
            raise ValueError("Configuration contains an unknown or duplicate key.")
        seen.add(key)
        parsed = _unquote(value)
        if any(ord(character) < 32 or ord(character) == 127 for character in parsed):
            raise ValueError("Configuration values must not contain control characters.")
        values[key] = parsed
    merged = {**DEFAULT_CONFIG, **values}
    validate_setting("bind", merged["GANDIVA_BIND"])
    validate_setting("port", merged["GANDIVA_PORT"])
    for setting, key in (("report-dir", "GANDIVA_REPORT_DIR"),
                         ("cache-dir", "GANDIVA_CACHE_DIR")):
        validate_setting(setting, merged[key])
    for key in ("GANDIVA_OUTPUT_DIR", "GANDIVA_TRAFFIC_DIR", "GANDIVA_LOG_DIR",
                "GANDIVA_TEMPORARY_SCAN_DIR", "GANDIVA_SAVED_SCAN_DIR"):
        if not Path(merged[key]).is_absolute():
            raise ValueError("Installed filesystem paths must be absolute.")
    if merged["NVD_API_KEY"]:
        validate_setting("nvd-api-key", merged["NVD_API_KEY"])


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value
