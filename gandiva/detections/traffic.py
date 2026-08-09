"""Passive security detections over structured traffic evidence."""

from collections import defaultdict
import logging
from typing import Any, Sequence

from gandiva.models.finding import Finding
from gandiva.models.traffic import TrafficEvidence

LOGGER = logging.getLogger(__name__)


def detect_traffic_findings(
    evidence: Sequence[TrafficEvidence],
    *,
    reset_threshold: int = 5,
    syn_port_threshold: int = 20,
) -> list[dict[str, Any]]:
    """Generate passive findings with conservative aggregate thresholds."""
    if reset_threshold < 2:
        raise ValueError("TCP reset threshold must be at least 2.")
    if syn_port_threshold < 10:
        raise ValueError("SYN port threshold must be at least 10.")
    findings: list[Finding] = []
    findings.extend(_protocol_findings(evidence))
    findings.extend(_reset_findings(evidence, reset_threshold))
    findings.extend(_syn_scan_findings(evidence, syn_port_threshold))
    LOGGER.info("Generated %d passive traffic findings", len(findings))
    return [finding.to_dict() for finding in findings]


def _protocol_findings(evidence: Sequence[TrafficEvidence]) -> list[Finding]:
    """Emit at most one finding per rule/target/port observation group."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, int | None]] = set()
    for item in evidence:
        application = item.application_protocol
        candidates: list[tuple[str, str, str, str, str]] = []
        if application == "http":
            candidates.append(
                (
                    "GDV-TRF-001",
                    "Plaintext HTTP traffic observed",
                    "medium",
                    "Unencrypted HTTP traffic was observed; this does not by itself indicate compromise.",
                    "Use HTTPS for sensitive and authenticated web traffic.",
                )
            )
            if item.evidence_type == "http_basic_auth":
                candidates.append(
                    (
                        "GDV-TRF-002",
                        "HTTP Basic Authentication observed over plaintext HTTP",
                        "high",
                        "HTTP Basic authentication material was transmitted over plaintext HTTP; credential values were redacted.",
                        "Require HTTPS before authentication and avoid plaintext Basic authentication.",
                    )
                )
        elif application == "ftp":
            candidates.append(
                (
                    "GDV-TRF-003",
                    "FTP traffic observed",
                    "medium",
                    "Unencrypted FTP protocol traffic was observed.",
                    "Replace FTP with an encrypted alternative such as SFTP.",
                )
            )
            if item.evidence_type == "ftp_credentials":
                candidates.append(
                    (
                        "GDV-TRF-004",
                        "FTP credential exchange observed in plaintext",
                        "critical",
                        "An FTP USER or PASS command was observed; all argument values were redacted.",
                        "Stop plaintext FTP authentication and migrate immediately to an encrypted service.",
                    )
                )
        elif application == "telnet":
            candidates.append(
                (
                    "GDV-TRF-005",
                    "Telnet traffic observed",
                    "high",
                    "Unencrypted Telnet traffic was observed.",
                    "Disable Telnet and use SSH for remote administration.",
                )
            )
            if item.evidence_type == "telnet_command_or_auth":
                candidates.append(
                    (
                        "GDV-TRF-006",
                        "Telnet authentication or command traffic observed",
                        "critical",
                        "Telnet command or authentication data was observed; content was not retained.",
                        "Terminate plaintext Telnet use and rotate potentially exposed credentials.",
                    )
                )
        elif application == "pop3":
            candidates.append(
                (
                    "GDV-TRF-007",
                    "Unencrypted POP3 traffic observed",
                    "high",
                    "POP3 traffic was observed without a TLS record layer.",
                    "Require POP3 over TLS or migrate to a securely configured mail-access protocol.",
                )
            )
        elif application == "smb1":
            candidates.append(
                (
                    "GDV-TRF-009",
                    "SMBv1 traffic observed",
                    "high",
                    "Traffic was decoded as legacy SMBv1.",
                    "Disable SMBv1 and require a supported SMB version.",
                )
            )
        elif application == "dns":
            candidates.append(
                (
                    "GDV-TRF-010",
                    "DNS traffic observed in plaintext",
                    "informational",
                    "A plaintext DNS query was observed; normal DNS traffic is not classified as malicious.",
                    "Use encrypted DNS where confidentiality is required and operationally appropriate.",
                )
            )
        elif application == "smtp" and item.evidence_type == "smtp_auth_plaintext" and not item.tls_active:
            candidates.append(
                (
                    "GDV-TRF-008",
                    "SMTP authentication observed over unencrypted transport",
                    "high",
                    "SMTP authentication negotiation was directly observed before adequate TLS protection; authentication material was redacted.",
                    "Require STARTTLS before authentication or use SMTPS with modern TLS and disable plaintext authentication over unencrypted sessions.",
                )
            )
        elif application in _V2_PASSIVE_PROTOCOLS and not item.tls_active:
            finding_id, title, severity, description, recommendation = _V2_PASSIVE_PROTOCOLS[application]
            candidates.append((finding_id, title, severity, description, recommendation))
        if item.ntlm_auth_present:
            candidates.append(("GDV-TRF-022", "NTLM authentication metadata observed", "medium",
                "NTLM authentication exchange metadata was observed; challenge and response material was not retained.",
                "Prefer modern authentication protocols and protect authentication exchanges with strong transport security."))
        if item.digest_auth_present or item.negotiate_auth_present:
            candidates.append(("GDV-TRF-023", "HTTP Digest or Negotiate authentication metadata observed", "medium",
                "Digest or Negotiate authentication scheme presence was observed; Authorization values were not retained.",
                "Review authentication scheme requirements and require protected transport."))
        if item.bearer_token_present or item.jwt_present or item.api_key_present:
            candidates.append(("GDV-TRF-024", "Bearer, JWT, or API-key authorization metadata observed",
                "informational" if item.tls_active else "high",
                "Authorization token or API-key presence was observed; the credential value was discarded immediately.",
                "Never transmit bearer tokens or API keys over plaintext transport and minimize credential exposure."))
        if item.private_key_material_present:
            candidates.append(("GDV-TRF-025", "Potential private-key material observed", "critical",
                "A recognizable private-key container marker was observed in captured plaintext traffic; key content was not retained.",
                "Stop transmitting private keys, rotate the affected key material, and investigate the transfer path."))
        if item.payment_card_like_material_present:
            candidates.append(("GDV-TRF-026", "Potential payment-card-like material observed", "critical",
                "Luhn-valid payment-card-like material was observed in captured plaintext traffic; the number was not retained and fraud is not inferred.",
                "Prevent payment-card data transmission over plaintext channels and review applicable data-handling controls."))
        for finding_id, title, severity, description, recommendation in candidates:
            key = (finding_id, item.dst_ip, item.dst_port)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    item,
                    finding_id,
                    title,
                    severity,
                    description,
                    recommendation,
                    item.info,
                )
            )
    return findings


_V2_PASSIVE_PROTOCOLS = {
    "ldap": ("GDV-TRF-013", "Unencrypted LDAP traffic observed", "high", "LDAP application traffic was observed without a TLS record layer; payload content was not retained.", "Require LDAPS or StartTLS before transmitting LDAP authentication or directory data."),
    "rdp": ("GDV-TRF-014", "RDP traffic observed", "medium", "RDP protocol traffic was observed; this presence finding does not imply insecure encryption or vulnerability.", "Restrict RDP to authorised management paths and enforce modern transport and authentication controls."),
    "vnc": ("GDV-TRF-015", "VNC traffic observed", "high", "VNC/RFB protocol traffic was observed without retaining screen or session content.", "Restrict VNC access and use a securely encrypted tunnel or TLS-capable deployment."),
    "tftp": ("GDV-TRF-016", "TFTP traffic observed", "medium", "TFTP traffic was observed; transferred file content was not retained.", "Replace TFTP where possible or strictly isolate it to required provisioning networks."),
    "sip": ("GDV-TRF-017", "SIP signalling observed", "low", "SIP signalling was observed without retaining call or message content.", "Use protected SIP signalling where confidentiality is required and restrict signalling endpoints."),
    "rtsp": ("GDV-TRF-018", "RTSP traffic observed", "medium", "RTSP control traffic was observed without retaining media or command content.", "Restrict RTSP endpoints and use protected transport and authentication where supported."),
    "mqtt": ("GDV-TRF-019", "MQTT traffic observed without TLS", "high", "MQTT protocol traffic was observed without a TLS record layer; message payloads were not retained.", "Require MQTT over TLS and authenticated, authorised broker access."),
    "amqp": ("GDV-TRF-020", "AMQP traffic observed without TLS", "high", "AMQP protocol traffic was observed without a TLS record layer; message content was not retained.", "Require AMQP over TLS and restrict broker access."),
    "imap": ("GDV-TRF-021", "Unencrypted IMAP traffic observed", "high", "IMAP traffic was observed without a TLS record layer; credentials, commands, and messages were not retained.", "Require IMAPS or StartTLS before authentication and mail access."),
}


def _reset_findings(
    evidence: Sequence[TrafficEvidence], threshold: int
) -> list[Finding]:
    groups: dict[tuple[str, str, int | None], list[TrafficEvidence]] = defaultdict(list)
    for item in evidence:
        if item.transport_protocol == "tcp" and item.tcp_reset:
            groups[(item.src_ip, item.dst_ip, item.dst_port)].append(item)
    findings: list[Finding] = []
    for (_source, _target, _port), packets in groups.items():
        if len(packets) >= threshold:
            item = packets[0]
            findings.append(
                _finding(
                    item,
                    "GDV-TRF-011",
                    "Repeated TCP connection failures/resets observed",
                    "low",
                    "Multiple TCP reset packets were observed between the same endpoints.",
                    "Review service availability, filtering, and connection logs for the affected endpoints.",
                    f"{len(packets)} TCP reset packets observed; threshold: {threshold}.",
                )
            )
    return findings


def _syn_scan_findings(
    evidence: Sequence[TrafficEvidence], threshold: int
) -> list[Finding]:
    attempts: dict[tuple[str, str], dict[int, TrafficEvidence]] = defaultdict(dict)
    completed: dict[tuple[str, str], set[int]] = defaultdict(set)
    for item in evidence:
        if item.transport_protocol != "tcp":
            continue
        if item.tcp_syn and not item.tcp_ack and item.dst_port is not None:
            attempts[(item.src_ip, item.dst_ip)][item.dst_port] = item
        if item.tcp_syn and item.tcp_ack and item.src_port is not None:
            completed[(item.dst_ip, item.src_ip)].add(item.src_port)
    findings: list[Finding] = []
    for pair, ports in attempts.items():
        if len(ports) < threshold:
            continue
        completed_count = len(set(ports).intersection(completed[pair]))
        if completed_count > max(2, len(ports) // 5):
            continue
        item = next(iter(ports.values()))
        findings.append(
            _finding(
                item,
                "GDV-TRF-012",
                "Possible SYN-scan-like traffic pattern observed",
                "medium",
                "One source sent SYN packets to many destination ports on one target with few observed SYN-ACK responses.",
                "Validate whether the source is an authorised scanner and review target firewall logs.",
                (
                    f"{len(ports)} distinct destination ports received SYN packets; "
                    f"{completed_count} matching SYN-ACK response(s) observed."
                ),
                port=None,
            )
        )
    return findings


def _finding(
    item: TrafficEvidence,
    finding_id: str,
    title: str,
    severity: str,
    description: str,
    recommendation: str,
    evidence_text: str,
    *,
    port: int | None = None,
) -> Finding:
    """Build a traffic finding with later-correlation metadata."""
    relevant_port = item.dst_port if port is None and finding_id != "GDV-TRF-012" else port
    return Finding(
        finding_id=finding_id,
        title=title,
        description=description,
        target=item.dst_ip,
        port=relevant_port,
        protocol=item.transport_protocol or item.application_protocol,
        severity=severity,
        confidence=("confirmed" if finding_id == "GDV-TRF-008" else
                    ("high" if finding_id not in {"GDV-TRF-011", "GDV-TRF-012"} else "medium")),
        source="tshark",
        evidence=f"{evidence_text} Timestamp: {item.timestamp or 'unavailable'}.",
        recommendation=recommendation,
    )
