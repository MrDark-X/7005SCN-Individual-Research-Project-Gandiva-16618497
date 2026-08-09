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
    "GDV-COR-009": CorrelationRule("GDV-COR-009", "Administrative service with exposed management page", "An administrative service and a product-specific management interface were identified on the same endpoint.", "Restrict the management interface to trusted networks and enforce strong authentication."),
    "GDV-COR-010": CorrelationRule("GDV-COR-010", "Authentication endpoint with weak transport protection", "An authentication-related endpoint is exposed through a transport configuration that provides inadequate protection.", "Require HTTPS with modern TLS for every authentication and session endpoint."),
    "GDV-COR-011": CorrelationRule("GDV-COR-011", "SMTP service with open relay confirmation", "The assessed SMTP endpoint accepted an unauthenticated external-to-external relay envelope before Gandiva safely aborted delivery.", "Reject unauthorised relay recipients and require authentication or trusted-source controls."),
    "GDV-COR-012": CorrelationRule("GDV-COR-012", "SMBv1 with SMB signing weakness", "The same SMB endpoint supports SMBv1 and does not require adequate SMB signing.", "Disable SMBv1 and require SMB signing on supported SMB versions."),
    "GDV-COR-013": CorrelationRule("GDV-COR-013", "Redis exposure with unauthenticated access", "An exposed Redis service accepted a bounded unauthenticated metadata command.", "Require Redis authentication, bind it to trusted interfaces, and restrict network access."),
    "GDV-COR-014": CorrelationRule("GDV-COR-014", "MongoDB exposure with unauthenticated access", "An exposed MongoDB service accepted a bounded unauthenticated metadata handshake.", "Enable MongoDB access control and restrict the service to trusted networks."),
    "GDV-COR-015": CorrelationRule("GDV-COR-015", "Docker API unauthenticated management exposure", "Docker service evidence and an explicitly confirmed unauthenticated management capability align on one endpoint.", "Require authenticated TLS and restrict the Docker API to trusted management networks."),
    "GDV-COR-016": CorrelationRule("GDV-COR-016", "Kubernetes API anonymous capability exposure", "A Kubernetes API endpoint permits an explicitly confirmed anonymous capability beyond public version metadata.", "Disable unnecessary anonymous API access and enforce Kubernetes authentication and authorisation."),
    "GDV-COR-017": CorrelationRule("GDV-COR-017", "Elasticsearch API unrestricted exposure", "An Elasticsearch endpoint permits an explicitly confirmed unrestricted API capability beyond root metadata.", "Require authentication and network restrictions for Elasticsearch APIs."),
    "GDV-COR-018": CorrelationRule("GDV-COR-018", "Authentication endpoint with session-cookie weakness", "An authentication-related endpoint sets a session cookie with a relevant security-attribute weakness.", "Apply Secure, HttpOnly, and an application-appropriate SameSite policy to session cookies."),
    "GDV-COR-019": CorrelationRule("GDV-COR-019", "Technology fingerprint with high-confidence offline intelligence match", "A normalized technology fingerprint has an exact, high-confidence match in the configured offline intelligence data.", "Review the referenced intelligence advisory and validate applicability before remediation."),
    "GDV-COR-020": CorrelationRule("GDV-COR-020", "Passive credential evidence aligned with active service exposure", "Redacted passive authentication evidence aligns with the same actively discovered service endpoint.", "Require protected authentication transport and rotate any credentials that may have been exposed."),
}
