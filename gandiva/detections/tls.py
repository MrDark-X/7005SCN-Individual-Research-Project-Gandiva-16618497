"""TLS service selection and evidence-based security detections."""

import logging
import re
from typing import Any, Final, Mapping, Sequence

from gandiva.models.finding import Finding
from gandiva.models.tls import TlsEndpoint, TlsEvidence

LOGGER = logging.getLogger(__name__)

WELL_KNOWN_TLS_PORTS: Final[frozenset[int]] = frozenset(
    {443, 465, 636, 853, 990, 993, 995, 8443}
)
_WEAK_CIPHER = re.compile(
    r"(?:^|[-_])(?:NULL|ADH|AECDH|EXPORT|RC4|3DES|DES-CBC|CBC3|IDEA|MD5)(?:$|[-_])",
    re.IGNORECASE,
)


def discover_tls_endpoints(scan_result: Mapping[str, Any]) -> list[TlsEndpoint]:
    """Select open TCP services identified as direct TLS endpoints."""
    endpoints: list[TlsEndpoint] = []
    connection_target = str(scan_result.get("scan_target", ""))
    hosts = scan_result.get("hosts", [])
    if not isinstance(hosts, list):
        return endpoints

    seen: set[tuple[str, str, int]] = set()
    for host in hosts:
        if not isinstance(host, dict):
            continue
        address = str(host.get("target_address") or connection_target)
        hostname = connection_target or str(host.get("hostname") or address)
        services = host.get("services", [])
        if not address or not hostname or not isinstance(services, list):
            continue
        for service in services:
            if not isinstance(service, dict):
                continue
            if service.get("protocol") != "tcp" or service.get("port_state") != "open":
                continue
            port = _port_number(service.get("port_number"))
            name = str(service.get("service_name", "")).lower()
            if port not in WELL_KNOWN_TLS_PORTS and not _explicit_tls_name(name):
                continue
            key = (address, hostname, port)
            if key not in seen:
                seen.add(key)
                endpoints.append(
                    TlsEndpoint(target=address, hostname=hostname, port=port)
                )
    LOGGER.info("Selected %d Nmap-discovered TLS endpoints", len(endpoints))
    return endpoints


def detect_tls_findings(
    assessments: Sequence[TlsEvidence],
    *,
    expiry_warning_days: int = 30,
) -> list[dict[str, Any]]:
    """Generate serialisable TLS findings from collected evidence."""
    if expiry_warning_days < 0:
        raise ValueError("TLS expiry warning threshold must not be negative.")
    findings: list[Finding] = []
    for assessment in assessments:
        days = assessment.certificate_days_remaining
        if days is not None and days < 0:
            findings.append(_expired_certificate(assessment))
        if assessment.certificate_trusted is False:
            findings.append(_untrusted_certificate(assessment))
        if assessment.hostname_matches is False:
            findings.append(_hostname_mismatch(assessment))
        if "TLSv1.0" in assessment.supported_tls_versions:
            findings.append(_legacy_protocol(assessment, "TLSv1.0"))
        if "TLSv1.1" in assessment.supported_tls_versions:
            findings.append(_legacy_protocol(assessment, "TLSv1.1"))
        weak_ciphers = sorted(
            cipher
            for cipher in assessment.supported_ciphers
            if _is_weak_cipher(cipher)
        )
        if weak_ciphers:
            findings.append(_weak_cipher(assessment, weak_ciphers))
        if days is not None and 0 <= days <= expiry_warning_days:
            findings.append(_expiring_certificate(assessment, expiry_warning_days))
        findings.extend(_v2_tls_findings(assessment))
    findings.extend(_identity_inconsistency_findings(assessments))
    LOGGER.info("Generated %d TLS findings", len(findings))
    return [finding.to_dict() for finding in findings]


def _explicit_tls_name(service_name: str) -> bool:
    """Recognise explicit Nmap SSL, TLS, and HTTPS service names."""
    return any(token in service_name for token in ("ssl", "tls", "https"))


def _expired_certificate(evidence: TlsEvidence) -> Finding:
    return _finding(
        evidence,
        finding_id="GDV-TLS-001",
        title="Expired TLS certificate",
        description="The presented TLS certificate is past its recorded expiry date.",
        severity="high",
        confidence="high",
        evidence_text=(
            f"Certificate expired {abs(evidence.certificate_days_remaining or 0)} "
            f"day(s) ago; not after: {evidence.certificate_not_after}."
        ),
        recommendation="Replace the certificate with a valid certificate and verify automated renewal.",
    )


def _untrusted_certificate(evidence: TlsEvidence) -> Finding:
    self_signed = evidence.certificate_self_signed is True
    return _finding(
        evidence,
        finding_id="GDV-TLS-002",
        title=(
            "Self-signed TLS certificate"
            if self_signed
            else "TLS certificate is not trusted"
        ),
        description=(
            "OpenSSL identified the leaf certificate as self-signed."
            if self_signed
            else "Certificate-chain validation failed, but the certificate was not proven to be self-signed."
        ),
        severity="medium",
        confidence="high",
        evidence_text=evidence.error or "Certificate trust validation failed.",
        recommendation=(
            "Use a certificate issued by a trusted authority and provide the complete certificate chain."
        ),
    )


def _hostname_mismatch(evidence: TlsEvidence) -> Finding:
    return _finding(
        evidence,
        finding_id="GDV-TLS-003",
        title="Certificate hostname mismatch",
        description="The certificate identity does not match the assessed hostname.",
        severity="high",
        confidence="high",
        evidence_text=f"Certificate does not match hostname {evidence.hostname}.",
        recommendation="Deploy a certificate whose subject alternative names include the service hostname.",
    )


def _legacy_protocol(evidence: TlsEvidence, version: str) -> Finding:
    is_tls_10 = version == "TLSv1.0"
    return _finding(
        evidence,
        finding_id="GDV-TLS-004" if is_tls_10 else "GDV-TLS-005",
        title=f"{version.replace('v', ' ')} supported",
        description=(
            f"The service successfully negotiated deprecated {version.replace('v', ' ')}."
        ),
        severity="high" if is_tls_10 else "medium",
        confidence="high",
        evidence_text=f"Version-specific handshake succeeded for {version}.",
        recommendation=f"Disable {version.replace('v', ' ')} and require TLS 1.2 or TLS 1.3.",
    )


def _weak_cipher(evidence: TlsEvidence, weak_ciphers: list[str]) -> Finding:
    return _finding(
        evidence,
        finding_id="GDV-TLS-006",
        title="Weak cipher suite supported",
        description=(
            "The service negotiated a cipher from Gandiva's conservative weak-cipher set."
        ),
        severity="high",
        confidence="high",
        evidence_text=f"Weak cipher(s): {', '.join(weak_ciphers)}.",
        recommendation="Disable NULL, anonymous, EXPORT, RC4, DES/3DES, IDEA, and MD5-based cipher suites.",
    )


def _expiring_certificate(evidence: TlsEvidence, threshold: int) -> Finding:
    return _finding(
        evidence,
        finding_id="GDV-TLS-007",
        title="TLS certificate expires soon",
        description=f"The TLS certificate expires within the configured {threshold}-day warning period.",
        severity="medium",
        confidence="high",
        evidence_text=(
            f"Certificate has {evidence.certificate_days_remaining} day(s) remaining; "
            f"not after: {evidence.certificate_not_after}."
        ),
        recommendation="Renew and deploy the replacement certificate before expiry.",
    )


def _finding(
    evidence: TlsEvidence,
    *,
    finding_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence_text: str,
    recommendation: str,
) -> Finding:
    """Build a finding populated from TLS evidence."""
    return Finding(
        finding_id=finding_id,
        title=title,
        description=description,
        target=evidence.target,
        port=evidence.port,
        protocol="tcp",
        severity=severity,
        confidence=confidence,
        source="tls",
        evidence=evidence_text,
        recommendation=recommendation,
    )


def _is_weak_cipher(cipher: str) -> bool:
    """Apply the deliberately narrow legacy-cipher name rule set."""
    return _WEAK_CIPHER.search(cipher) is not None


def _v2_tls_findings(item: TlsEvidence) -> list[Finding]:
    result = []
    algorithm = item.public_key_algorithm.strip().lower()
    signature = item.signature_algorithm.strip().lower().replace("_", "-")
    if algorithm == "rsa" and item.public_key_bits is not None and item.public_key_bits < 2048:
        result.append(_finding(item, finding_id="GDV-TLS-008", title="RSA certificate key below 2048 bits",
            description="The certificate uses an RSA public key below the configured 2048-bit minimum.", severity="high", confidence="high",
            evidence_text=f"RSA public key size: {item.public_key_bits} bits.", recommendation="Replace the certificate with one using an RSA key of at least 2048 bits or an appropriate modern EC key."))
    if "sha1" in signature or "sha-1" in signature:
        result.append(_finding(item, finding_id="GDV-TLS-009", title="SHA-1 certificate signature",
            description="The certificate signature algorithm uses SHA-1.", severity="high", confidence="high", evidence_text=f"Signature algorithm: {item.signature_algorithm}.",
            recommendation="Replace the certificate with one signed using SHA-256 or stronger."))
    elif "md5" in signature:
        result.append(_finding(item, finding_id="GDV-TLS-010", title="MD5 certificate signature",
            description="The certificate signature algorithm uses MD5.", severity="critical", confidence="high", evidence_text=f"Signature algorithm: {item.signature_algorithm}.",
            recommendation="Immediately replace the certificate with one using a modern signature algorithm."))
    elif any(token in signature for token in ("md2", "md4")):
        result.append(_finding(item, finding_id="GDV-TLS-011", title="Other weak certificate signature algorithm",
            description="The certificate uses an algorithm from Gandiva's conservative weak-signature list.", severity="high", confidence="high", evidence_text=f"Signature algorithm: {item.signature_algorithm}.",
            recommendation="Replace the certificate with one using SHA-256 or a stronger approved signature algorithm."))
    if item.chain_complete is False:
        result.append(_finding(item, finding_id="GDV-TLS-012", title="Incomplete TLS certificate chain",
            description="Certificate-chain evidence indicates that required intermediate certificates were not supplied.", severity="medium", confidence="high", evidence_text=f"Observed chain length: {item.chain_length if item.chain_length is not None else 'unknown'}; chain marked incomplete.",
            recommendation="Configure the service to present the complete leaf and intermediate certificate chain."))
    if item.tls_compression is True:
        result.append(_finding(item, finding_id="GDV-TLS-013", title="TLS compression enabled",
            description="TLS-level compression was negotiated; this is distinct from HTTP content compression.", severity="high", confidence="high", evidence_text="TLS socket reported negotiated protocol compression.",
            recommendation="Disable TLS-level compression."))
    if item.forward_secrecy is False:
        result.append(_finding(item, finding_id="GDV-TLS-014", title="Forward secrecy unavailable",
            description="Negotiated cipher evidence indicates a non-ephemeral key exchange without forward secrecy.", severity="medium", confidence="high", evidence_text=f"Negotiated cipher: {item.negotiated_cipher}.",
            recommendation="Prefer TLS 1.3 or ECDHE/DHE cipher suites that provide forward secrecy."))
    if item.ocsp_stapled is False and item.certificate_trusted is True:
        result.append(_finding(item, finding_id="GDV-TLS-015", title="OCSP stapling absent",
            description="The trusted certificate service did not provide an OCSP staple; this is an informational revocation-checking hardening observation.", severity="low", confidence="high", evidence_text="No stapled OCSP response was observed during the TLS handshake.",
            recommendation="Consider enabling OCSP stapling where supported and operationally appropriate."))
    return result


def _identity_inconsistency_findings(assessments: Sequence[TlsEvidence]) -> list[Finding]:
    groups: dict[tuple[str, str], list[TlsEvidence]] = {}
    for item in assessments:
        if item.certificate_subject or item.certificate_identities:
            groups.setdefault((item.target, item.hostname), []).append(item)
    result = []
    for items in groups.values():
        identities = {
            item.certificate_identities
            if item.certificate_identities
            else (item.certificate_subject,)
            for item in items
        }
        if len(items) < 2 or len(identities) < 2:
            continue
        first = items[0]
        ports = sorted(item.port for item in items)
        result.append(_finding(first, finding_id="GDV-TLS-016", title="Certificate identity inconsistent across endpoints",
            description="Comparable TLS endpoints for the same target and hostname presented different certificate subject or SAN identities.", severity="medium", confidence="medium",
            evidence_text=f"Different certificate identities observed across ports: {', '.join(map(str, ports))}.",
            recommendation="Review certificate deployment across the host and confirm that each endpoint presents the intended identity."))
    return result


def _port_number(value: object) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
