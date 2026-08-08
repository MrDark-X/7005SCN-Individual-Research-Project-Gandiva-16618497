"""Nmap-gated orchestration of safe network configuration checks."""

import ipaddress
import logging
import socket
from typing import Any, Callable, Mapping

from gandiva.integrations.dns_check import DnsAxfrCheck
from gandiva.integrations.ftp_check import FtpCheck
from gandiva.integrations.http_api_checks import DockerCheck, ElasticsearchCheck, KubernetesCheck
from gandiva.integrations.mongodb_check import MongoDbCheck
from gandiva.integrations.redis_check import RedisCheck
from gandiva.integrations.smb_check import SmbCheck
from gandiva.integrations.smtp_check import SmtpRelayCheck
from gandiva.integrations.snmp_ntp_check import NtpCheck, SnmpCheck
from gandiva.models.network_checks import NetworkCheckEvidence

LOGGER = logging.getLogger(__name__)


def run_network_checks(scan_result: Mapping[str, Any], *, timeout: float = 3.0) -> list[dict[str, Any]]:
    """Run only checks made relevant by open Nmap service evidence."""
    if timeout <= 0:
        raise ValueError("Network-check timeout must be greater than zero.")
    results: list[NetworkCheckEvidence] = []
    seen: set[tuple[str, int, str]] = set()
    zone = _zone(scan_result.get("scan_target"))
    for target, port, protocol, name in _open_services(scan_result):
        lowered = name.lower()
        checks: list[tuple[str, Callable[[], NetworkCheckEvidence | list[NetworkCheckEvidence]]]] = []
        if protocol == "tcp" and (port == 21 or "ftp" in lowered):
            checks.append(("anonymous_ftp", lambda t=target, p=port: FtpCheck().run(t, p, timeout)))
        if protocol == "tcp" and (port in {139, 445} or any(value in lowered for value in ("smb", "microsoft-ds", "netbios"))):
            checks.append(("smb", lambda t=target, p=port: SmbCheck().run(t, p, timeout)))
        if protocol == "udp" and (port == 161 or "snmp" in lowered):
            checks.append(("snmp_public", lambda t=target, p=port: SnmpCheck().run(t, p, timeout)))
        if protocol == "udp" and (port == 123 or "ntp" in lowered):
            checks.append(("ntp_legacy_control", lambda t=target, p=port: NtpCheck().run(t, p, timeout)))
        if protocol == "tcp" and (port == 6379 or "redis" in lowered):
            checks.append(("redis_no_auth", lambda t=target, p=port: RedisCheck().run(t, p, timeout)))
        if protocol == "tcp" and (port == 27017 or "mongo" in lowered):
            checks.append(("mongodb_no_auth", lambda t=target, p=port: MongoDbCheck().run(t, p, timeout)))
        if protocol == "tcp" and (port == 9200 or "elastic" in lowered):
            checks.append(("elasticsearch_unrestricted", lambda t=target, p=port, n=lowered: ElasticsearchCheck().run(t, p, timeout, _tls_service(p, n))))
        if protocol == "tcp" and (port in {2375, 2376} or "docker" in lowered):
            checks.append(("docker_remote_api", lambda t=target, p=port, n=lowered: DockerCheck().run(t, p, timeout, _tls_service(p, n))))
        if protocol == "tcp" and (port == 6443 or "kubernetes" in lowered):
            checks.append(("kubernetes_api", lambda t=target, p=port, n=lowered: KubernetesCheck().run(t, p, timeout, _tls_service(p, n))))
        if port == 53 and ("domain" in lowered or "dns" in lowered) and zone:
            checks.append(("dns_axfr", lambda t=target, p=port, z=zone: DnsAxfrCheck().run(t, p, z, timeout)))
        if protocol == "tcp" and (port in {25, 465, 587} or "smtp" in lowered):
            checks.append(("smtp_open_relay", lambda t=target, p=port: SmtpRelayCheck().run(t, p, timeout)))
        for check_name, operation in checks:
            key = (target, port, check_name)
            if key in seen:
                continue
            seen.add(key)
            try:
                evidence = operation()
                results.extend(evidence if isinstance(evidence, list) else [evidence])
            except Exception as exc:
                LOGGER.warning("Safe network check %s failed for %s:%s (%s)", check_name, target, port, exc.__class__.__name__)
                results.append(NetworkCheckEvidence(target, port, protocol, check_name,
                    reachable=None, capability_confirmed=None,
                    response_summary="Safe check was inconclusive.", error=_diagnostic(exc), confidence="unknown"))
    return [item.to_dict() for item in results]


def _open_services(scan_result: Mapping[str, Any]):
    hosts = scan_result.get("hosts", [])
    if not isinstance(hosts, list):
        return
    for host in hosts:
        if not isinstance(host, Mapping):
            continue
        target = str(host.get("target_address") or host.get("hostname") or "")
        services = host.get("services", [])
        if not target or not isinstance(services, list):
            continue
        for service in services:
            if not isinstance(service, Mapping) or service.get("port_state") != "open":
                continue
            try:
                port = int(service.get("port_number"))
            except (TypeError, ValueError):
                continue
            yield target, port, str(service.get("protocol", "")).lower(), str(service.get("service_name", ""))


def _tls_service(port: int, name: str) -> bool:
    return port in {443, 2376, 6443} or "ssl" in name or "https" in name or "tls" in name


def _zone(value: Any) -> str:
    candidate = str(value or "").rstrip(".")
    try:
        ipaddress.ip_address(candidate)
        return ""
    except ValueError:
        return candidate if "." in candidate and all(part for part in candidate.split(".")) else ""


def _diagnostic(exc: Exception) -> str:
    """Return a useful diagnostic without persisting server-controlled text."""
    if isinstance(exc, TimeoutError):
        return "TimeoutError: safe check timed out."
    if isinstance(exc, ConnectionError):
        return f"{exc.__class__.__name__}: connection failed."
    return f"{exc.__class__.__name__}: safe check failed."
