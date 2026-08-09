"""Conservative target-scope classification for assessment context."""

from ipaddress import ip_address, ip_network
from typing import Any, Mapping

_RFC1918 = tuple(ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def classify_target_scope(value: str) -> str:
    """Classify a literal address without equating routability with exposure."""
    try:
        address = ip_address(value.strip())
    except (ValueError, AttributeError):
        return "unknown"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.version == 4 and any(address in network for network in _RFC1918):
        return "private"
    if address.is_global:
        return "public"
    return "unknown"


def assessment_scope(result: Mapping[str, Any]) -> str:
    """Prefer Nmap's resolved scan address over a possibly unresolved hostname."""
    hosts = result.get("hosts", [])
    if isinstance(hosts, list):
        for host in hosts:
            if isinstance(host, Mapping):
                scope = classify_target_scope(str(host.get("target_address", "")))
                if scope != "unknown":
                    return scope
    return classify_target_scope(str(result.get("scan_target", "")))


def internet_exposure_for_scope(scope: str) -> str:
    """Return only what address scope proves; public addressing is not exposure."""
    return "not_confirmed" if scope in {"loopback", "private", "link_local"} else "unknown"
