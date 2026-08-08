"""Read-only Redis authentication requirement check."""

import socket

from gandiva.models.network_checks import NetworkCheckEvidence


class RedisCheck:
    """Send only Redis PING and classify the bounded response."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            response = sock.recv(512)
        if response.startswith(b"+PONG"):
            return NetworkCheckEvidence(target, port, "tcp", "redis_no_auth", True,
                authenticated=False, anonymous_access=True, capability_confirmed=True,
                response_summary="Unauthenticated Redis PING returned PONG.", confidence="confirmed")
        if response.startswith(b"-NOAUTH") or b"authentication" in response.lower():
            return NetworkCheckEvidence(target, port, "tcp", "redis_no_auth", True,
                authenticated=None, anonymous_access=False, capability_confirmed=False,
                response_summary="Redis requires authentication.", confidence="high")
        return NetworkCheckEvidence(target, port, "tcp", "redis_no_auth", True,
            capability_confirmed=False, response_summary="Redis PING did not return a conclusive response.", confidence="unknown")
