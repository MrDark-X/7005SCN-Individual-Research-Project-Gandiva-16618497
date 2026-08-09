"""Structured evidence and endpoint models for TLS assessment."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class TlsEndpoint:
    """A TLS endpoint inferred from an open Nmap service."""

    target: str
    hostname: str
    port: int


@dataclass(frozen=True, slots=True)
class TlsEvidence:
    """Certificate, negotiation, and capability evidence for one endpoint."""

    target: str
    hostname: str
    port: int
    certificate_subject: str = ""
    certificate_issuer: str = ""
    certificate_serial_number: str = ""
    certificate_identities: tuple[str, ...] = ()
    certificate_not_before: str = ""
    certificate_not_after: str = ""
    certificate_days_remaining: int | None = None
    certificate_self_signed: bool | None = None
    certificate_trusted: bool | None = None
    hostname_matches: bool | None = None
    negotiated_tls_version: str = ""
    negotiated_cipher: str = ""
    supported_tls_versions: tuple[str, ...] = ()
    supported_ciphers: tuple[str, ...] = ()
    certificate_verify_code: int | None = None
    certificate_verify_message: str = ""
    certificate_verification_error: str = ""
    public_key_algorithm: str = ""
    public_key_bits: int | None = None
    signature_algorithm: str = ""
    chain_length: int | None = None
    chain_complete: bool | None = None
    tls_compression: bool | None = None
    ocsp_stapled: bool | None = None
    forward_secrecy: bool | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable evidence dictionary."""
        result = asdict(self)
        result["supported_tls_versions"] = list(self.supported_tls_versions)
        result["supported_ciphers"] = list(self.supported_ciphers)
        result["certificate_identities"] = list(self.certificate_identities)
        return result
