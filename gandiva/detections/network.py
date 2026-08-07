"""Rule-based network findings derived from parsed Nmap results."""

from dataclasses import dataclass
import logging
from typing import Any, Final, Mapping

from gandiva.models.finding import Finding

LOGGER = logging.getLogger(__name__)

SEVERITIES: Final[tuple[str, ...]] = (
    "informational",
    "low",
    "medium",
    "high",
    "critical",
)


@dataclass(frozen=True, slots=True)
class RiskyServiceRule:
    """Static classification and guidance for an exposed network service."""

    service: str
    severity: str
    recommendation: str


RISKY_SERVICE_RULES: Final[Mapping[int, RiskyServiceRule]] = {
    21: RiskyServiceRule(
        "FTP",
        "high",
        "Disable FTP where possible; otherwise restrict access and migrate to an encrypted protocol such as SFTP.",
    ),
    23: RiskyServiceRule(
        "Telnet",
        "high",
        "Disable Telnet and replace it with SSH; restrict management access to trusted networks.",
    ),
    25: RiskyServiceRule(
        "SMTP",
        "medium",
        "Restrict SMTP exposure to required systems and verify relay, authentication, and anti-abuse controls.",
    ),
    139: RiskyServiceRule(
        "SMB",
        "high",
        "Restrict SMB to trusted networks, disable legacy SMB versions, and enforce strong authentication.",
    ),
    445: RiskyServiceRule(
        "SMB",
        "high",
        "Restrict SMB to trusted networks, disable legacy SMB versions, and enforce strong authentication.",
    ),
    3389: RiskyServiceRule(
        "RDP",
        "high",
        "Restrict RDP behind a VPN or trusted management network and require network-level authentication and MFA.",
    ),
    1433: RiskyServiceRule(
        "Microsoft SQL Server",
        "high",
        "Restrict database access to authorised application hosts and require strong authentication and encryption.",
    ),
    1521: RiskyServiceRule(
        "Oracle Database",
        "high",
        "Restrict database access to authorised application hosts and require strong authentication and encryption.",
    ),
    3306: RiskyServiceRule(
        "MySQL",
        "high",
        "Restrict database access to authorised application hosts and require strong authentication and encryption.",
    ),
    5432: RiskyServiceRule(
        "PostgreSQL",
        "high",
        "Restrict database access to authorised application hosts and require strong authentication and encryption.",
    ),
    27017: RiskyServiceRule(
        "MongoDB",
        "high",
        "Restrict database access to authorised application hosts and require authentication and encryption.",
    ),
    6379: RiskyServiceRule(
        "Redis",
        "high",
        "Bind Redis to trusted interfaces, restrict network access, and require authentication and TLS where supported.",
    ),
    9200: RiskyServiceRule(
        "Elasticsearch",
        "high",
        "Restrict Elasticsearch to trusted networks and enable authentication, authorisation, and TLS.",
    ),
    9300: RiskyServiceRule(
        "Elasticsearch",
        "high",
        "Restrict Elasticsearch transport access to trusted cluster members and enable TLS.",
    ),
}


def detect_network_findings(scan_result: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Generate JSON-serialisable findings from parsed Nmap host data."""
    findings: list[Finding] = []
    hosts = scan_result.get("hosts", [])
    if not isinstance(hosts, list):
        LOGGER.warning("Nmap result contains a non-list 'hosts' value")
        return []

    for host in hosts:
        if not isinstance(host, dict):
            LOGGER.warning("Skipping malformed host entry in Nmap result")
            continue
        target = _target_for(host)
        if host.get("host_status") == "up":
            findings.append(_reachable_finding(target))

        services = host.get("services", [])
        if not isinstance(services, list):
            LOGGER.warning("Skipping malformed services for target %s", target)
            continue
        for service in services:
            if not isinstance(service, dict):
                continue
            if service.get("port_state") != "open" or service.get("protocol") != "tcp":
                continue
            findings.extend(_open_service_findings(target, service))

    LOGGER.info("Generated %d network findings", len(findings))
    return [finding.to_dict() for finding in findings]


def summarise_findings(findings: list[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings by every supported severity."""
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity = str(finding.get("severity", "")).lower()
        if severity in counts:
            counts[severity] += 1
        else:
            LOGGER.warning("Finding has unsupported severity %r", severity)
    return counts


def _target_for(host: Mapping[str, Any]) -> str:
    """Choose the most useful host identifier."""
    return str(host.get("target_address") or host.get("hostname") or "unknown")


def _reachable_finding(target: str) -> Finding:
    """Build an informational reachable-host finding."""
    return Finding(
        finding_id="GDV-NET-001",
        title="Host reachable",
        description="Nmap reported that the target host is reachable.",
        target=target,
        port=None,
        protocol="",
        severity="informational",
        confidence="high",
        source="nmap",
        evidence="Host status: up",
        recommendation="Review the exposed services to confirm they are required and appropriately restricted.",
    )


def _open_service_findings(
    target: str, service: Mapping[str, Any]
) -> list[Finding]:
    """Build applicable findings for one open TCP service."""
    port = _port_number(service)
    protocol = str(service.get("protocol", "tcp"))
    name = str(service.get("service_name", "")).strip()
    product = str(service.get("product", "")).strip()
    version = str(service.get("version", "")).strip()
    findings = [
        Finding(
            finding_id="GDV-NET-002",
            title="Open TCP port detected",
            description="Nmap detected an open TCP port on the target.",
            target=target,
            port=port,
            protocol=protocol,
            severity="informational",
            confidence="high",
            source="nmap",
            evidence=f"TCP port {port} state: open",
            recommendation="Confirm that this port is required and restrict access to authorised networks where possible.",
        )
    ]

    if name and name.lower() not in {"unknown", "unrecognized"}:
        findings.append(
            Finding(
                finding_id="GDV-NET-004",
                title="Service identified",
                description="Nmap identified the service exposed on an open TCP port.",
                target=target,
                port=port,
                protocol=protocol,
                severity="informational",
                confidence="high",
                source="nmap",
                evidence=f"Service name: {name}",
                recommendation="Verify that the identified service is expected and securely configured.",
            )
        )

    if product and version:
        findings.append(
            Finding(
                finding_id="GDV-NET-005",
                title="Product and version identified",
                description="Nmap identified the product and version for an exposed service.",
                target=target,
                port=port,
                protocol=protocol,
                severity="informational",
                confidence="high",
                source="nmap",
                evidence=f"Product: {product}; version: {version}",
                recommendation="Maintain the product at a supported and fully patched version.",
            )
        )

    risky_rule = RISKY_SERVICE_RULES.get(port)
    if risky_rule is not None:
        findings.append(
            Finding(
                finding_id="GDV-NET-007",
                title=f"Potentially risky service exposed: {risky_rule.service}",
                description=(
                    f"{risky_rule.service} is exposed on its commonly associated "
                    "TCP port and may increase the target's attack surface."
                ),
                target=target,
                port=port,
                protocol=protocol,
                severity=risky_rule.severity,
                confidence="high",
                source="nmap",
                evidence=(
                    f"TCP port {port} is open"
                    + (f"; Nmap service: {name}" if name else "")
                ),
                recommendation=risky_rule.recommendation,
            )
        )
    return findings


def _port_number(service: Mapping[str, Any]) -> int:
    """Return a parsed port number from trusted parser output."""
    value = service.get("port_number", 0)
    try:
        return int(value)
    except (TypeError, ValueError):
        LOGGER.warning("Service has invalid port number %r; using 0", value)
        return 0
