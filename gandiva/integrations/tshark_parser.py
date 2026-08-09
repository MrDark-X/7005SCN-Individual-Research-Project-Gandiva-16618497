"""Parse allowlisted TShark field output into traffic evidence."""

import csv
from io import StringIO
import logging
from pathlib import Path
from typing import Final

from gandiva.integrations.tshark_runner import TSHARK_FIELDS
from gandiva.models.traffic import TrafficEvidence, TsharkOutput

LOGGER = logging.getLogger(__name__)

_TLS_VERSIONS: Final[dict[str, str]] = {
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


class TsharkParseError(ValueError):
    """Raised when non-empty TShark output contains no parseable packets."""


def parse_tshark_output(
    output: TsharkOutput,
    *,
    source_file: Path,
    capture_interface: str = "",
) -> list[TrafficEvidence]:
    """Parse TShark rows while skipping individual malformed packets."""
    markers = _parse_markers(output.sensitive_frame_markers)
    evidence: list[TrafficEvidence] = []
    malformed_rows = 0
    reader = csv.reader(StringIO(output.packet_fields), delimiter="\t", quotechar='"')
    for row in reader:
        if not row or not any(row):
            continue
        if len(row) != len(TSHARK_FIELDS):
            malformed_rows += 1
            LOGGER.warning("Skipping malformed TShark packet row")
            continue
        values = dict(zip(TSHARK_FIELDS, row, strict=True))
        try:
            packet = _parse_packet(
                values,
                markers,
                source_file=source_file,
                capture_interface=capture_interface,
            )
        except (TypeError, ValueError) as exc:
            malformed_rows += 1
            LOGGER.warning("Skipping malformed TShark packet metadata: %s", exc)
            continue
        evidence.append(packet)

    if output.packet_fields.strip() and not evidence and malformed_rows:
        raise TsharkParseError("TShark output contained no parseable packet rows.")
    return evidence


def _parse_packet(
    values: dict[str, str],
    markers: dict[str, set[int]],
    *,
    source_file: Path,
    capture_interface: str,
) -> TrafficEvidence:
    """Convert one selected-field row without retaining payload values."""
    frame_number = _optional_int(values["frame.number"])
    protocols = [
        item.lower()
        for item in values["frame.protocols"].split(":")
        if item
    ]
    application = _application_protocol(
        protocols, values["_ws.col.Protocol"].lower()
    )
    ftp_command = values["ftp.request.command"].strip().upper()
    http_basic = frame_number in markers["http_basic"]
    telnet_data = frame_number in markers["telnet_data"]
    smtp_auth = frame_number in markers["smtp_auth"]
    username_present = ftp_command == "USER" or http_basic
    password_present = ftp_command == "PASS" or http_basic
    evidence_type = _evidence_type(
        application,
        ftp_command=ftp_command,
        http_basic=http_basic,
        telnet_data=telnet_data,
        smtp_auth=smtp_auth,
        tls_active="tls" in protocols or "ssl" in protocols,
    )
    tcp_port = (
        _optional_int(values["tcp.srcport"]),
        _optional_int(values["tcp.dstport"]),
    )
    udp_port = (
        _optional_int(values["udp.srcport"]),
        _optional_int(values["udp.dstport"]),
    )
    is_tcp = "tcp" in protocols or any(port is not None for port in tcp_port)
    tls_version = _tls_version(
        values["tls.handshake.version"] or values["tls.record.version"]
    )
    tls_active = "tls" in protocols or "ssl" in protocols
    return TrafficEvidence(
        source_file=str(source_file),
        capture_interface=capture_interface,
        timestamp=values["frame.time_epoch"],
        src_ip=values["ip.src"] or values["ipv6.src"],
        dst_ip=values["ip.dst"] or values["ipv6.dst"],
        src_port=tcp_port[0] if is_tcp else udp_port[0],
        dst_port=tcp_port[1] if is_tcp else udp_port[1],
        transport_protocol="tcp" if is_tcp else ("udp" if "udp" in protocols else ""),
        application_protocol=application,
        protocol_version=tls_version,
        info=_safe_info(
            application,
            values["http.request.method"],
            ftp_command,
            values["pop.request.command"],
            http_basic,
            telnet_data,
            smtp_auth,
            tls_active,
        ),
        evidence_type=evidence_type,
        username_present=username_present,
        password_present=password_present,
        smtp_auth_present=smtp_auth,
        ntlm_auth_present=frame_number in markers["ntlm_auth"],
        digest_auth_present=frame_number in markers["digest_auth"],
        negotiate_auth_present=frame_number in markers["negotiate_auth"],
        bearer_token_present=frame_number in markers["bearer_token"],
        jwt_present=frame_number in markers["jwt"],
        api_key_present=frame_number in markers["api_key"],
        private_key_material_present=frame_number in markers["private_key"],
        payment_card_like_material_present=frame_number in markers["payment_card"],
        tls_active=tls_active,
        tls_version=tls_version,
        tls_handshake_protocol=values["tls.handshake.version"],
        tls_cipher=values["tls.handshake.ciphersuite"],
        dns_query=values["dns.qry.name"],
        tcp_flags=values["tcp.flags"],
        tcp_syn=_boolean(values["tcp.flags.syn"]),
        tcp_ack=_boolean(values["tcp.flags.ack"]),
        tcp_reset=_boolean(values["tcp.flags.reset"]),
        frame_number=frame_number,
    )


def _parse_markers(value: str) -> dict[str, set[int]]:
    """Parse safe marker names and frame numbers."""
    markers = {name: set() for name in ("http_basic", "telnet_data", "smtp_auth", "ntlm_auth",
        "digest_auth", "negotiate_auth", "bearer_token", "jwt", "api_key", "private_key", "payment_card")}
    for line in value.splitlines():
        marker, separator, frame = line.partition("\t")
        if separator and marker in markers and frame.isdigit():
            markers[marker].add(int(frame))
    return markers


def _application_protocol(protocols: list[str], column: str) -> str:
    if "tls" in protocols or "ssl" in protocols:
        return "tls"
    if "http" in protocols:
        return "http"
    if "ftp" in protocols:
        return "ftp"
    if "telnet" in protocols:
        return "telnet"
    if "pop" in protocols or "pop3" in protocols:
        return "pop3"
    if "smb" in protocols and "smb2" not in protocols:
        return "smb1"
    if "dns" in protocols:
        return "dns"
    if "smtp" in protocols:
        return "smtp"
    protocol_aliases = {
        "ldap": "ldap", "rdp": "rdp", "tpkt": "rdp", "rfb": "vnc", "vnc": "vnc",
        "tftp": "tftp", "sip": "sip", "rtsp": "rtsp", "mqtt": "mqtt",
        "amqp": "amqp", "imap": "imap",
    }
    for token, normalized in protocol_aliases.items():
        if token in protocols:
            return normalized
    for candidate in ("http", "ftp", "telnet", "pop3", "smb", "dns", "smtp", "tls", "ldap", "rdp", "rfb", "vnc", "tftp", "sip", "rtsp", "mqtt", "amqp", "imap"):
        if candidate in column:
            return {"smb": "smb1", "rfb": "vnc"}.get(candidate, candidate)
    return ""


def _evidence_type(
    application: str,
    *,
    ftp_command: str,
    http_basic: bool,
    telnet_data: bool,
    smtp_auth: bool = False,
    tls_active: bool = False,
) -> str:
    if http_basic:
        return "http_basic_auth"
    if application == "ftp" and ftp_command in {"USER", "PASS"}:
        return "ftp_credentials"
    if application == "telnet" and telnet_data:
        return "telnet_command_or_auth"
    if application == "smtp" and smtp_auth and not tls_active:
        return "smtp_auth_plaintext"
    return f"{application}_traffic" if application else "packet_metadata"


def _safe_info(
    application: str,
    http_method: str,
    ftp_command: str,
    pop_command: str,
    http_basic: bool,
    telnet_data: bool,
    smtp_auth: bool = False,
    tls_active: bool = False,
) -> str:
    if http_basic:
        return "HTTP Basic authentication material observed; value redacted."
    if application == "ftp" and ftp_command in {"USER", "PASS"}:
        return f"FTP {ftp_command} command observed; argument redacted."
    if application == "telnet" and telnet_data:
        return "Telnet command or authentication data observed; content redacted."
    if application == "smtp" and smtp_auth and not tls_active:
        return "SMTP AUTH exchange observed without TLS; authentication material redacted."
    if application == "http" and http_method:
        return f"HTTP {http_method} request observed."
    if application == "pop3" and pop_command:
        return "POP3 request command observed; arguments not retained."
    return f"{application.upper()} traffic observed." if application else "Packet metadata observed."


def _tls_version(value: str) -> str:
    value = value.strip()
    return _TLS_VERSIONS.get(value.lower(), value)


def _optional_int(value: str) -> int | None:
    return int(value) if value.strip() else None


def _boolean(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "set"}
