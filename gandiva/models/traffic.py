"""Structured passive traffic evidence."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class TrafficEvidence:
    """Metadata extracted from one captured packet without sensitive values."""

    source_file: str
    capture_interface: str
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    transport_protocol: str
    application_protocol: str
    protocol_version: str
    info: str
    evidence_type: str
    username_present: bool = False
    password_present: bool = False
    smtp_auth_present: bool = False
    ntlm_auth_present: bool = False
    digest_auth_present: bool = False
    negotiate_auth_present: bool = False
    bearer_token_present: bool = False
    jwt_present: bool = False
    api_key_present: bool = False
    private_key_material_present: bool = False
    payment_card_like_material_present: bool = False
    tls_active: bool = False
    tls_version: str = ""
    tls_handshake_protocol: str = ""
    tls_cipher: str = ""
    dns_query: str = ""
    tcp_flags: str = ""
    tcp_syn: bool = False
    tcp_ack: bool = False
    tcp_reset: bool = False
    frame_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serialisable packet evidence."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TrafficSource:
    """Metadata and diagnostics for the selected traffic source."""

    mode: str
    source_file: str
    capture_interface: str = ""
    capture_seconds: int | None = None
    capture_started_at: str | None = None
    capture_stopped_at: str | None = None
    capture_duration_seconds: float | None = None
    packets_captured: int | None = None
    packets_analyzed: int | None = None
    observed_protocols: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()  # Backward-compatible alias.
    capture_tool: str | None = None
    capture_status: str = "not_applicable"
    analysis_status: str = "unknown"
    capture_error: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serialisable source metadata."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TsharkOutput:
    """Selected TShark output streams needed by the parser."""

    packet_fields: str
    sensitive_frame_markers: str
