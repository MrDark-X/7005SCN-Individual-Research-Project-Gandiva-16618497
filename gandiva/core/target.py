"""Validation and normalisation of scan targets."""

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit


class InvalidTargetError(ValueError):
    """Raised when a scan target is not a supported single target."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """A validated target ready to be passed to Nmap."""

    original: str
    hostname: str
    target_type: str


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _is_hostname(value: str) -> bool:
    """Return whether value is a syntactically valid DNS hostname."""
    candidate = value[:-1] if value.endswith(".") else value
    if not candidate or len(candidate) > 253 or ":" in candidate:
        return False
    labels = candidate.split(".")
    if all(label.isdigit() for label in labels):
        return False
    return all(_HOST_LABEL.fullmatch(label) is not None for label in labels)


def validate_target(value: str) -> ValidatedTarget:
    """Validate an IPv4 address, hostname, or HTTP(S) URL.

    URLs are reduced to their hostname so paths, query strings, credentials, and
    ports can never become Nmap command arguments.
    """
    original = value
    value = value.strip()
    if not value or any(character.isspace() for character in value):
        raise InvalidTargetError("Target must be one non-empty IPv4 address, hostname, or URL.")

    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise InvalidTargetError("Only HTTP or HTTPS URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise InvalidTargetError("URLs containing credentials are not accepted.")
        try:
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError as exc:
            raise InvalidTargetError(f"Invalid URL: {exc}") from exc
        if hostname is None:
            raise InvalidTargetError("The URL does not contain a hostname.")
        normalized, _ = _validate_host_value(hostname)
        return ValidatedTarget(original=original, hostname=normalized, target_type="url")

    hostname, target_type = _validate_host_value(value)
    return ValidatedTarget(original=original, hostname=hostname, target_type=target_type)


def _validate_host_value(value: str) -> tuple[str, str]:
    """Validate and classify a hostname-like value."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if _is_hostname(value):
            return value.rstrip(".").lower(), "hostname"
        raise InvalidTargetError(f"Invalid target: {value!r}.") from None
    if address.version != 4:
        raise InvalidTargetError("IPv6 targets are not supported in Milestone 1.")
    return str(address), "ipv4"
