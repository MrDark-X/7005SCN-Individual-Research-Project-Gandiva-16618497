"""Declarative metadata for Gandiva correlation rules."""

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class CorrelationRule:
    """Stable presentation and remediation metadata for a correlation."""

    correlation_id: str
    title: str
    description: str
    recommendation: str


RULES: Final[dict[str, CorrelationRule]] = {
    "GDV-COR-001": CorrelationRule("GDV-COR-001", "Plaintext HTTP authentication exposure", "An exposed HTTP service was observed carrying Basic authentication material without TLS.", "Require HTTPS before authentication and retire plaintext HTTP authentication."),
    "GDV-COR-002": CorrelationRule("GDV-COR-002", "Plaintext FTP authentication confirmed", "An exposed FTP service was observed carrying a plaintext USER or PASS exchange; credential values were redacted.", "Disable plaintext FTP, migrate to an encrypted alternative, and rotate potentially exposed credentials."),
    "GDV-COR-003": CorrelationRule("GDV-COR-003", "Insecure Telnet service actively used", "An exposed Telnet service was observed in active use on the network.", "Disable Telnet, migrate administration to SSH, and review potentially exposed sessions."),
    "GDV-COR-004": CorrelationRule("GDV-COR-004", "Deprecated TLS protocol confirmed", "A deprecated TLS version supported by the endpoint was also observed in actual traffic.", "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or later."),
    "GDV-COR-005": CorrelationRule("GDV-COR-005", "Web transport and hardening weaknesses", "Multiple related transport or browser-security hardening weaknesses coexist on one web endpoint.", "Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies."),
    "GDV-COR-006": CorrelationRule("GDV-COR-006", "Untrusted TLS certificate with hostname mismatch", "The same TLS certificate is explicitly untrusted and does not match the assessed hostname.", "Install a certificate issued by a trusted authority whose SAN identities match the service hostname."),
    "GDV-COR-007": CorrelationRule("GDV-COR-007", "SMBv1 service exposure confirmed in traffic", "An exposed SMB service was observed actively using deprecated SMBv1.", "Disable SMBv1, require a supported SMB version, and restrict SMB to trusted networks."),
    "GDV-COR-008": CorrelationRule("GDV-COR-008", "Exposed service with repeated connection failures", "An exposed service received repeated reset or failed-connection activity; this is operationally relevant but does not prove an attack.", "Review service, firewall, and connection logs to identify the cause and validate whether the source is authorised."),
}
