"""Bounded DNS AXFR configuration check."""

import secrets
import socket
import struct

from gandiva.models.network_checks import NetworkCheckEvidence

MAX_AXFR_BYTES = 256 * 1024
MAX_AXFR_MESSAGES = 32


class DnsAxfrCheck:
    """Attempt one AXFR for the explicitly assessed DNS name."""

    def run(self, target: str, port: int, zone: str, timeout: float) -> NetworkCheckEvidence:
        query_id = secrets.randbelow(65536)
        query = _query(query_id, zone)
        total_bytes = records = soa = 0
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(query)) + query)
            for _ in range(MAX_AXFR_MESSAGES):
                size = struct.unpack("!H", _recv_exact(sock, 2))[0]
                if size <= 0 or total_bytes + size > MAX_AXFR_BYTES:
                    break
                message = _recv_exact(sock, size)
                total_bytes += size
                answer_count, soa_count, rcode = _answer_summary(message, query_id)
                if rcode != 0:
                    break
                records += answer_count
                soa += soa_count
                if soa >= 2:
                    break
        confirmed = soa >= 2 and records >= 2
        return NetworkCheckEvidence(target, port, "tcp", "dns_axfr", True,
            capability_confirmed=confirmed,
            response_summary=(f"Bounded AXFR completed with {records} record(s); record content was not retained." if confirmed else "DNS zone transfer was refused, incomplete, or inconclusive."),
            confidence="confirmed" if confirmed else "high", metadata={"zone": zone, "record_count": records if confirmed else 0})


def _query(query_id: int, zone: str) -> bytes:
    labels = zone.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("idna")) > 63 for label in labels):
        raise ValueError("A valid assessed DNS zone is required for AXFR.")
    qname = b"".join(bytes((len(encoded),)) + encoded for encoded in (label.encode("idna") for label in labels)) + b"\0"
    return struct.pack("!HHHHHH", query_id, 0, 1, 0, 0, 0) + qname + struct.pack("!HH", 252, 1)


def _answer_summary(message: bytes, query_id: int) -> tuple[int, int, int]:
    if len(message) < 12:
        raise ValueError("Malformed DNS response.")
    response_id, flags, questions, answers, _authority, _additional = struct.unpack_from("!HHHHHH", message)
    if response_id != query_id or not flags & 0x8000:
        raise ValueError("DNS response did not match AXFR request.")
    offset = 12
    for _ in range(questions):
        offset = _skip_name(message, offset) + 4
    soa = 0
    for _ in range(answers):
        offset = _skip_name(message, offset)
        if offset + 10 > len(message):
            raise ValueError("Malformed DNS answer.")
        rr_type, _class, _ttl, rdlength = struct.unpack_from("!HHIH", message, offset)
        offset += 10 + rdlength
        if offset > len(message):
            raise ValueError("Malformed DNS answer data.")
        soa += rr_type == 6
    return answers, soa, flags & 0x000F


def _skip_name(message: bytes, offset: int) -> int:
    while offset < len(message):
        length = message[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length
    raise ValueError("Malformed DNS name.")


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    value = bytearray()
    while len(value) < length:
        chunk = sock.recv(length - len(value))
        if not chunk:
            raise ConnectionError("DNS connection closed during bounded AXFR.")
        value.extend(chunk)
    return bytes(value)
