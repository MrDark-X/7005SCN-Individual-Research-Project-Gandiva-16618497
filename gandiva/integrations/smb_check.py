"""Negotiation-only SMB security configuration checks."""

import socket
import struct

from gandiva.models.network_checks import NetworkCheckEvidence

MAX_SMB_RESPONSE = 64 * 1024

# Fixed negotiate/session packets contain no path, share, file, or write request.
_SMB2_NEGOTIATE = bytes.fromhex(
    "fe534d4240000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "2400050001000000000000000000000078563412785634127856341278563412"
    "000000000000000002021002000302031103"
)
_SMB2_ANONYMOUS_SESSION = bytes.fromhex(
    "fe534d4240000000000000000000000001000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "190000010000000000000000000000000000000000000000"
)
_SMB1_NEGOTIATE = (
    b"\xffSMB\x72\x00\x00\x00\x00\x18\x01\x28\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x0c\x00\x02NT LM 0.12\x00"
)


class SmbCheck:
    """Collect signing, SMBv1, and guest metadata without share access."""

    def run(self, target: str, port: int, timeout: float) -> list[NetworkCheckEvidence]:
        negotiate = self._conversation(target, port, [_SMB2_NEGOTIATE], timeout)[0]
        signing = _smb2_signing(negotiate)
        smb1_response = self._conversation(target, port, [_SMB1_NEGOTIATE], timeout)[0]
        smb1 = _smb1_accepted(smb1_response)
        session_responses = self._conversation(target, port, [_SMB2_NEGOTIATE, _SMB2_ANONYMOUS_SESSION], timeout)
        guest = _smb2_guest(session_responses[-1])
        return [
            NetworkCheckEvidence(target, port, "tcp", "smb_signing", True,
                capability_confirmed=signing is not None,
                response_summary=("SMB signing is disabled or not required." if signing is False else "SMB signing is required." if signing is True else "SMB signing metadata was inconclusive."),
                confidence="high" if signing is not None else "unknown", metadata={"signing_required": signing}),
            NetworkCheckEvidence(target, port, "tcp", "smb1_enabled", True,
                capability_confirmed=smb1, response_summary=("SMBv1 dialect negotiation was accepted." if smb1 else "SMBv1 was not accepted."),
                confidence="confirmed" if smb1 else "high", metadata={"smb1_enabled": smb1}),
            NetworkCheckEvidence(target, port, "tcp", "smb_guest", True,
                authenticated=False if guest else None, anonymous_access=guest,
                capability_confirmed=guest, response_summary=("Anonymous SMB session setup was accepted as guest/null; no share or file request was sent." if guest else "Anonymous SMB guest session was not confirmed."),
                confidence="confirmed" if guest else "unknown", metadata={"guest_session": guest}),
        ]

    def _conversation(self, target: str, port: int, payloads: list[bytes], timeout: float) -> list[bytes]:
        responses = []
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            for payload in payloads:
                sock.sendall(b"\x00" + len(payload).to_bytes(3, "big") + payload)
                header = _recv_exact(sock, 4)
                length = int.from_bytes(header[1:4], "big")
                if length <= 0 or length > MAX_SMB_RESPONSE:
                    raise ValueError("SMB response exceeded its safe bound.")
                responses.append(_recv_exact(sock, length))
        return responses


def _smb2_signing(response: bytes) -> bool | None:
    if not response.startswith(b"\xfeSMB") or len(response) < 68:
        return None
    security_mode = struct.unpack_from("<H", response, 66)[0]
    if not security_mode & 0x01:
        return False
    return bool(security_mode & 0x02)


def _smb1_accepted(response: bytes) -> bool:
    return response.startswith(b"\xffSMB") and len(response) > 35 and response[5:9] == b"\x00\x00\x00\x00"


def _smb2_guest(response: bytes) -> bool:
    if not response.startswith(b"\xfeSMB") or len(response) < 68:
        return False
    status = struct.unpack_from("<I", response, 8)[0]
    session_flags = struct.unpack_from("<H", response, 66)[0]
    return status == 0 and bool(session_flags & 0x0003)


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    result = bytearray()
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise ConnectionError("SMB connection closed during bounded response.")
        result.extend(chunk)
    return bytes(result)
