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

ADMIN_PORTS: Final[Mapping[int, tuple[str, tuple[str, ...]]]] = {
    22: ("SSH", ("ssh",)), 23: ("Telnet", ("telnet",)),
    2375: ("Docker API", ("docker",)), 2376: ("Docker TLS API", ("docker",)),
    3389: ("RDP", ("ms-wbt-server", "rdp")), 5985: ("WinRM", ("wsman", "winrm")),
    5986: ("WinRM-TLS", ("wsman", "winrm")), 6443: ("Kubernetes API", ("kubernetes",)),
    9090: ("Cockpit", ("cockpit",)), 10000: ("Webmin", ("webmin",)),
}

SafeRule = tuple[str, str, str, str, str]
_SAFE_CHECK_RULES: Final[Mapping[str, SafeRule]] = {
    "anonymous_ftp": ("GDV-NET-009", "Anonymous FTP enabled", "high", "The FTP service accepted an anonymous login.", "Disable anonymous FTP access and require authenticated, encrypted file-transfer services."),
    "smb_signing": ("GDV-NET-010", "SMB signing disabled or not required", "high", "SMB negotiation confirmed that message signing is not required.", "Require SMB signing and restrict SMB access to trusted systems."),
    "smb1_enabled": ("GDV-NET-011", "SMBv1 enabled", "high", "Active protocol negotiation confirmed legacy SMBv1 support.", "Disable SMBv1 and require a supported SMBv2 or SMBv3 configuration."),
    "snmp_public": ("GDV-NET-012", "SNMP default public community accepted", "high", "A read-only SNMP request using the default public community received a valid response.", "Replace default SNMP communities, restrict access, and prefer authenticated SNMPv3."),
    "ntp_legacy_control": ("GDV-NET-013", "Legacy NTP monitoring or control functionality exposed", "medium", "A single bounded metadata probe confirmed legacy NTP control capability.", "Disable legacy NTP control queries and restrict NTP management access."),
    "redis_no_auth": ("GDV-NET-014", "Redis accessible without authentication", "critical", "Redis accepted a safe metadata command without authentication.", "Require Redis authentication, bind to trusted interfaces, and restrict network access."),
    "mongodb_no_auth": ("GDV-NET-015", "MongoDB accessible without authentication", "critical", "MongoDB returned server metadata without authentication.", "Enable MongoDB authentication and restrict database access to authorised systems."),
    "elasticsearch_unrestricted": ("GDV-NET-016", "Elasticsearch API exposed without appropriate restriction", "high", "Elasticsearch root metadata was accessible without authentication.", "Require authentication and authorisation and restrict Elasticsearch API access."),
    "docker_remote_api": ("GDV-NET-017", "Docker Remote API exposed", "critical", "Unauthenticated Docker metadata endpoints confirmed Remote API access.", "Require authenticated TLS and restrict Docker API access to trusted management systems."),
    "kubernetes_api": ("GDV-NET-018", "Kubernetes API exposed", "high", "The Kubernetes API version endpoint was accessible without authentication; this does not prove administrative access.", "Restrict Kubernetes API access and enforce authenticated, authorised requests."),
    "dns_axfr": ("GDV-NET-019", "DNS zone transfer permitted", "high", "A bounded AXFR request for the assessed zone returned a complete transfer.", "Restrict zone transfers to explicitly authorised secondary DNS servers."),
    "smtp_open_relay": ("GDV-NET-020", "SMTP open relay configuration confirmed", "critical", "The SMTP server accepted an unauthenticated external-to-external relay envelope; Gandiva reset the transaction before DATA.", "Require relay authentication or trusted-source restrictions and reject unauthorised relay recipients."),
    "smb_guest": ("GDV-NET-021", "SMB guest access permitted", "high", "SMB session setup confirmed guest or anonymous access without accessing shares or files.", "Disable guest SMB access, require authenticated accounts, and restrict SMB to trusted networks."),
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
        os_fingerprint = host.get("os_fingerprint")
        if isinstance(os_fingerprint, Mapping) and str(os_fingerprint.get("name", "")).strip():
            findings.append(_os_finding(target, os_fingerprint))

        services = host.get("services", [])
        if not isinstance(services, list):
            LOGGER.warning("Skipping malformed services for target %s", target)
            continue
        for service in services:
            if not isinstance(service, dict):
                continue
            if service.get("protocol") != "tcp":
                continue
            if service.get("port_state") in {"filtered", "open|filtered"}:
                findings.append(_filtered_finding(target, service))
                continue
            if service.get("port_state") != "open":
                continue
            findings.extend(_open_service_findings(target, service))

    findings.extend(_safe_check_findings(scan_result.get("network_checks", [])))

    LOGGER.info("Generated %d network findings", len(findings))
    return [finding.to_dict() for finding in findings]


def _safe_check_findings(value: Any) -> list[Finding]:
    """Convert confirmed, structured safe-check evidence into findings."""
    if not isinstance(value, list):
        LOGGER.warning("Scan result contains malformed network-check evidence")
        return []
    findings: list[Finding] = []
    for evidence in value:
        if not isinstance(evidence, Mapping) or evidence.get("capability_confirmed") is not True:
            continue
        check_type = str(evidence.get("check_type", ""))
        rule = _SAFE_CHECK_RULES.get(check_type)
        if rule is None:
            continue
        metadata = evidence.get("metadata", {})
        metadata = metadata if isinstance(metadata, Mapping) else {}
        if check_type == "smb_signing" and metadata.get("signing_required") is not False:
            continue
        if check_type == "smb1_enabled" and metadata.get("smb1_enabled") is not True:
            continue
        if check_type == "smb_guest" and evidence.get("anonymous_access") is not True:
            continue
        finding_id, title, severity, description, recommendation = rule
        try:
            port = int(evidence.get("port", 0))
        except (TypeError, ValueError):
            LOGGER.warning("Skipping safe-check evidence with invalid port")
            continue
        findings.append(Finding(
            finding_id=finding_id, title=title, description=description,
            target=str(evidence.get("target", "unknown")), port=port,
            protocol=str(evidence.get("protocol", "tcp")), severity=severity,
            confidence=str(evidence.get("confidence") or "confirmed"),
            source="network-safe-check",
            evidence=str(evidence.get("response_summary") or "Capability safely confirmed."),
            recommendation=recommendation,
        ))
    return findings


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
    admin = _administrative_service(port, name, product)
    if admin is not None:
        label, confirmed = admin
        high = confirmed and (port in {23, 2375} or "kubernetes dashboard" in f"{name} {product}".lower())
        findings.append(
            Finding(
                finding_id="GDV-NET-008",
                title="Administrative service exposed",
                description="A remote administrative or management service is exposed on the assessed interface.",
                target=target,
                port=port,
                protocol=protocol,
                severity="high" if high else "medium",
                confidence="high" if confirmed else "medium",
                source="nmap",
                evidence=(f"{label} administrative service on TCP port {port}; service: {name or 'inferred by port'}"
                          + (f"; product: {product}" if product else "")
                          + (f"; version: {version}" if version else "")),
                recommendation="Restrict administrative services to trusted management networks, VPNs, bastion hosts, or allowlisted addresses and enforce strong authentication.",
            )
        )
    return findings


def _filtered_finding(target: str, service: Mapping[str, Any]) -> Finding:
    port, state = _port_number(service), str(service.get("port_state", "unknown"))
    return Finding(
        finding_id="GDV-NET-003", title="Filtered TCP port detected",
        description="A TCP port appears filtered by a firewall or packet-filtering device; this is an informational control observation, not a vulnerability.",
        target=target, port=port, protocol="tcp", severity="informational", confidence="high", source="nmap",
        evidence=f"Target {target}; TCP port {port}; exact Nmap state: {state}.",
        recommendation="Review firewall policy and confirm that filtering behaviour matches the intended security architecture.",
    )


def _os_finding(target: str, candidate: Mapping[str, Any]) -> Finding:
    accuracy = _bounded_accuracy(candidate.get("accuracy"))
    confidence = "high" if accuracy >= 90 else ("medium" if accuracy >= 70 else "low")
    details = [str(candidate.get("name", "")).strip()]
    for key in ("vendor", "family", "generation"):
        value = str(candidate.get(key, "")).strip()
        if value and value not in details:
            details.append(value)
    cpe = str(candidate.get("cpe", "")).strip()
    return Finding(
        finding_id="GDV-NET-006", title="Operating system fingerprint identified",
        description="Nmap provided a probabilistic operating-system fingerprint; the identification is not definitive.",
        target=target, port=None, protocol="", severity="informational", confidence=confidence, source="nmap",
        evidence=f"Nmap OS fingerprint suggests {' '.join(details)} with {accuracy}% accuracy" + (f"; CPE: {cpe}." if cpe else "."),
        recommendation="Maintain the identified operating system on a supported and fully patched release.",
    )


def _administrative_service(port: int, name: str, product: str) -> tuple[str, bool] | None:
    combined = f"{name} {product}".lower()
    unknown = name.lower() in {"", "unknown", "unrecognized", "tcpwrapped"}
    if 5900 <= port <= 5909:
        confirmed = any(token in combined for token in ("vnc", "rfb"))
        return ("VNC", confirmed) if confirmed or unknown else None
    if "kubernetes dashboard" in combined:
        return "Kubernetes Dashboard", True
    rule = ADMIN_PORTS.get(port)
    if rule is None:
        return None
    label, identities = rule
    confirmed = any(identity in combined for identity in identities)
    return (label, confirmed) if confirmed or unknown else None


def _bounded_accuracy(value: Any) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError):
        return 0


def _port_number(service: Mapping[str, Any]) -> int:
    """Return a parsed port number from trusted parser output."""
    value = service.get("port_number", 0)
    try:
        return int(value)
    except (TypeError, ValueError):
        LOGGER.warning("Service has invalid port number %r; using 0", value)
        return 0
