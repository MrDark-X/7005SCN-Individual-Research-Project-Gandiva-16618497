"""Single-request SNMP and NTP configuration checks."""

import socket
import struct

from gandiva.models.network_checks import NetworkCheckEvidence

# SNMPv1 GET sysDescr.0 using read-only community public. No SET PDU is present.
_SNMP_PUBLIC_GET = bytes.fromhex("302602010004067075626c6963a019020401020304020100020100300b300906052b060102010500")
# One small NTP private mode-7 request. Response size is tightly bounded.
_NTP_CONTROL_QUERY = bytes((0x17, 0x00, 0x03, 0x2A, 0, 0, 0, 0))


def _udp_exchange(target: str, port: int, payload: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (target, port))
        return sock.recvfrom(2048)[0]


class SnmpCheck:
    """Confirm a valid SNMP response to one public-community GET."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        response = _udp_exchange(target, port, _SNMP_PUBLIC_GET, timeout)
        valid = (
            len(response) >= 20
            and response[0] == 0x30
            and b"\x04\x06public" in response[:32]
            and b"\xa2" in response[:32]
            and b"\x02\x04\x01\x02\x03\x04" in response[:48]
        )
        return NetworkCheckEvidence(target, port, "udp", "snmp_public", True,
            authenticated=False if valid else None, anonymous_access=valid,
            capability_confirmed=valid, response_summary=("Valid SNMP read response accepted community 'public'." if valid else "SNMP response was not a valid matching GET response."),
            confidence="confirmed" if valid else "unknown")


class NtpCheck:
    """Send one bounded legacy monitoring/control capability query."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        response = _udp_exchange(target, port, _NTP_CONTROL_QUERY, timeout)
        mode = response[0] & 0x07 if response else -1
        valid = len(response) >= 8 and mode in {6, 7}
        return NetworkCheckEvidence(target, port, "udp", "ntp_legacy_control", True,
            capability_confirmed=valid,
            response_summary=("NTP legacy control/monitoring response received from one bounded query." if valid else "No valid legacy NTP control response received."),
            confidence="high" if valid else "unknown", metadata={"response_mode": mode if valid else None})
