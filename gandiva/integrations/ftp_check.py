"""Bounded anonymous FTP authentication check."""

import ftplib

from gandiva.models.network_checks import NetworkCheckEvidence


class FtpCheck:
    """Confirm anonymous login without listing or transferring files."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        client = ftplib.FTP(timeout=timeout)
        try:
            client.connect(target, port, timeout=timeout)
            client.login("anonymous", "gandiva@gandiva.invalid")
            return NetworkCheckEvidence(target, port, "tcp", "anonymous_ftp", True,
                authenticated=True, anonymous_access=True, capability_confirmed=True,
                response_summary="Anonymous FTP login accepted; no directory or file operation performed.", confidence="confirmed")
        except ftplib.error_perm as exc:
            return NetworkCheckEvidence(target, port, "tcp", "anonymous_ftp", True,
                authenticated=False, anonymous_access=False, capability_confirmed=False,
                response_summary="Anonymous FTP login was rejected.", error=_safe_error(exc), confidence="high")
        finally:
            try:
                client.quit()
            except Exception:
                client.close()


def _safe_error(exc: Exception) -> str:
    """Retain only an FTP status code, never server-controlled response text."""
    text = str(exc).strip()
    code = text[:3] if len(text) >= 3 and text[:3].isdigit() else ""
    return f"FTP permission response {code}." if code else "FTP permission response."
