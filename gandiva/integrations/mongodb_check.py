"""Bounded MongoDB server-metadata capability check."""

import socket
import struct

from gandiva.models.network_checks import NetworkCheckEvidence

MAX_MONGO_RESPONSE = 64 * 1024


class MongoDbCheck:
    """Request serverStatus metadata only; never enumerate databases or records."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        message = _op_msg(_document({"serverStatus": 1, "$db": "admin"}))
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(message)
            header = _recv_exact(sock, 16)
            length, _request, _response, opcode = struct.unpack("<iiii", header)
            if length < 21 or length > MAX_MONGO_RESPONSE or opcode != 2013:
                raise ValueError("MongoDB returned an invalid bounded response header.")
            body = _recv_exact(sock, length - 16)
        confirmed = _bson_ok(body)
        return NetworkCheckEvidence(target, port, "tcp", "mongodb_no_auth", True,
            authenticated=False if confirmed else None, anonymous_access=confirmed,
            capability_confirmed=confirmed,
            response_summary=("Unauthenticated MongoDB serverStatus metadata command succeeded; response content was discarded." if confirmed else "MongoDB metadata capability was rejected or inconclusive."),
            confidence="confirmed" if confirmed else "unknown")


def _op_msg(document: bytes) -> bytes:
    body = struct.pack("<iB", 0, 0) + document
    return struct.pack("<iiii", 16 + len(body), 0x474456, 0, 2013) + body


def _document(values: dict[str, int | str]) -> bytes:
    elements = bytearray()
    for key, value in values.items():
        encoded_key = key.encode("utf-8") + b"\0"
        if isinstance(value, int):
            elements.extend(b"\x10" + encoded_key + struct.pack("<i", value))
        else:
            encoded = value.encode("utf-8") + b"\0"
            elements.extend(b"\x02" + encoded_key + struct.pack("<i", len(encoded)) + encoded)
    return struct.pack("<i", len(elements) + 5) + elements + b"\0"


def _bson_ok(body: bytes) -> bool:
    for marker, expected in ((b"\x01ok\0", struct.pack("<d", 1.0)), (b"\x10ok\0", struct.pack("<i", 1))):
        index = body.find(marker)
        if index >= 0 and body[index + len(marker):index + len(marker) + len(expected)] == expected:
            return True
    return False


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    result = bytearray()
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise ConnectionError("Connection closed before bounded response completed.")
        result.extend(chunk)
    return bytes(result)
