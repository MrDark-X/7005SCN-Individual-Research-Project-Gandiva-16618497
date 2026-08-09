"""Bounded TLS probing using Python socket and ssl APIs."""

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import logging
import re
from pathlib import Path
import socket
import ssl
import tempfile
from typing import Any, Final
import warnings

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

from gandiva.models.tls import TlsEndpoint, TlsEvidence

LOGGER = logging.getLogger(__name__)

_TLS_VERSIONS: Final[tuple[tuple[str, ssl.TLSVersion], ...]] = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)
_WEAK_CIPHER_PROBES: Final[tuple[str, ...]] = (
    "NULL-SHA",
    "ADH-AES128-SHA",
    "EXP-RC4-MD5",
    "RC4-SHA",
    "DES-CBC-SHA",
    "DES-CBC3-SHA",
    "IDEA-CBC-SHA",
)


@dataclass(frozen=True, slots=True)
class TlsClientConfig:
    """Runtime controls for TLS assessment."""

    timeout: float = 5.0

    def validate(self) -> None:
        """Validate configuration before socket activity."""
        if self.timeout <= 0:
            raise ValueError("TLS timeout must be greater than zero.")


@dataclass(frozen=True, slots=True)
class _Handshake:
    """Internal handshake values used to build public evidence."""

    certificate: dict[str, Any]
    certificate_der: bytes
    version: str
    cipher: str
    compression: bool | None = None
    ocsp_stapled: bool | None = None
    chain_length: int | None = None


class TlsClient:
    """Assess certificate trust and selected TLS capabilities."""

    def __init__(self, config: TlsClientConfig | None = None) -> None:
        self.config = config or TlsClientConfig()
        self.config.validate()

    def assess(self, endpoint: TlsEndpoint) -> TlsEvidence:
        """Collect TLS evidence without allowing failures to abort assessment."""
        trusted: bool | None = None
        self_signed: bool | None = None
        hostname_matches: bool | None = None
        validation_error: str | None = None
        verify_code: int | None = None
        verify_message = ""
        verification_exception = ""
        try:
            handshake = self._verified_handshake(endpoint)
            trusted = True
            # The verified context establishes both trust and identity matching.
            hostname_matches = True
        except ssl.SSLCertVerificationError as exc:
            trusted = False
            verify_code = getattr(exc, "verify_code", None)
            verify_message = str(getattr(exc, "verify_message", "") or "")
            verification_exception = str(exc)
            validation_error = (
                "TLS certificate verification failed: "
                f"{verification_exception}"
            )
            self_signed = (
                True if verify_code == 18 else None
            )
            hostname_matches = (
                False
                if _verification_is_hostname_mismatch(
                    verify_code, verify_message, verification_exception
                )
                else None
            )
            LOGGER.warning("%s:%d: %s", endpoint.target, endpoint.port, validation_error)
            try:
                handshake = self._unverified_handshake(endpoint)
            except (OSError, ssl.SSLError, ValueError) as fallback_exc:
                return self._error_evidence(
                    endpoint,
                    f"{validation_error}; certificate collection failed: {fallback_exc}",
                    trusted=False,
                    self_signed=self_signed,
                    hostname_matches=hostname_matches,
                    verify_code=verify_code,
                    verify_message=verify_message,
                    verification_exception=verification_exception,
                )
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError, ValueError) as exc:
            LOGGER.warning("TLS connection failed for %s:%d: %s", endpoint.target, endpoint.port, exc)
            return self._error_evidence(endpoint, f"TLS connection failed: {exc}")

        try:
            certificate = handshake.certificate or self._decode_certificate(
                handshake.certificate_der
            )
            fields = _certificate_fields(certificate, handshake.certificate_der)
        except (OSError, ValueError, ssl.SSLError) as exc:
            LOGGER.warning("Malformed TLS certificate from %s:%d: %s", endpoint.target, endpoint.port, exc)
            return self._error_evidence(
                endpoint,
                f"Malformed TLS certificate: {exc}",
                trusted=trusted,
                self_signed=self_signed,
                hostname_matches=hostname_matches,
                handshake=handshake,
                verify_code=verify_code,
                verify_message=verify_message,
                verification_exception=verification_exception,
            )

        if hostname_matches is None and certificate:
            try:
                hostname_matches = _certificate_identity_matches(
                    certificate, endpoint.hostname
                )
            except Exception as exc:
                diagnostic = f"TLS hostname assessment failed: {exc}"
                LOGGER.warning(
                    "%s:%d: %s", endpoint.target, endpoint.port, diagnostic
                )
                validation_error = _append_diagnostic(validation_error, diagnostic)

        versions = tuple(
            name
            for name, version in _TLS_VERSIONS
            if self._probe_version(endpoint, version)
        )
        ciphers = {handshake.cipher} if handshake.cipher else set()
        for cipher_name in _WEAK_CIPHER_PROBES:
            negotiated = self._probe_cipher(endpoint, cipher_name)
            if negotiated:
                ciphers.add(negotiated)

        return TlsEvidence(
            target=endpoint.target,
            hostname=endpoint.hostname,
            port=endpoint.port,
            certificate_self_signed=self_signed,
            certificate_trusted=trusted,
            hostname_matches=hostname_matches,
            negotiated_tls_version=handshake.version,
            negotiated_cipher=handshake.cipher,
            supported_tls_versions=versions,
            supported_ciphers=tuple(sorted(ciphers)),
            certificate_verify_code=verify_code,
            certificate_verify_message=verify_message,
            certificate_verification_error=verification_exception,
            chain_length=handshake.chain_length,
            chain_complete=True if trusted is True else _chain_incomplete(verify_message, handshake.chain_length),
            tls_compression=handshake.compression,
            ocsp_stapled=handshake.ocsp_stapled,
            forward_secrecy=_forward_secrecy(handshake.version, handshake.cipher),
            error=validation_error,
            **fields,
        )

    def _verified_handshake(self, endpoint: TlsEndpoint) -> _Handshake:
        """Perform a normal certificate- and hostname-verifying handshake."""
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return self._handshake(endpoint, context)

    def _unverified_handshake(self, endpoint: TlsEndpoint) -> _Handshake:
        """Collect peer evidence after preserving a validation failure."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return self._handshake(endpoint, context)

    def _handshake(
        self, endpoint: TlsEndpoint, context: ssl.SSLContext
    ) -> _Handshake:
        """Open one bounded TLS connection and collect peer values."""
        with socket.create_connection(
            (endpoint.target, endpoint.port), timeout=self.config.timeout
        ) as raw_socket:
            raw_socket.settimeout(self.config.timeout)
            with context.wrap_socket(
                raw_socket, server_hostname=endpoint.hostname
            ) as tls_socket:
                cipher = tls_socket.cipher()
                ssl_object = getattr(tls_socket, "_sslobj", None)
                chain_getter = getattr(ssl_object, "get_unverified_chain", None)
                try:
                    chain = chain_getter() if callable(chain_getter) else None
                    chain_length = len(chain) if chain is not None else None
                except Exception:
                    chain_length = None
                ocsp_available = hasattr(tls_socket, "ocsp_response")
                return _Handshake(
                    certificate=tls_socket.getpeercert(),
                    certificate_der=tls_socket.getpeercert(binary_form=True) or b"",
                    version=tls_socket.version() or "",
                    cipher=cipher[0] if cipher else "",
                    compression=bool(tls_socket.compression()) if hasattr(tls_socket, "compression") else None,
                    ocsp_stapled=bool(getattr(tls_socket, "ocsp_response", None)) if ocsp_available else None,
                    chain_length=chain_length,
                )

    def _probe_version(
        self, endpoint: TlsEndpoint, version: ssl.TLSVersion
    ) -> bool:
        """Return whether a version-specific handshake succeeds."""
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = version
                context.maximum_version = version
            context.set_ciphers("ALL:@SECLEVEL=0")
            self._handshake(endpoint, context)
        except (OSError, ssl.SSLError, ValueError):
            return False
        return True

    def _probe_cipher(self, endpoint: TlsEndpoint, cipher_name: str) -> str:
        """Return a negotiated weak cipher name, or an empty string."""
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers(f"{cipher_name}:@SECLEVEL=0")
            return self._handshake(endpoint, context).cipher
        except (OSError, ssl.SSLError, ValueError):
            return ""

    @staticmethod
    def _decode_certificate(certificate_der: bytes) -> dict[str, Any]:
        """Decode DER certificate metadata via CPython's ssl test decoder."""
        if not certificate_der:
            raise ValueError("peer did not provide a certificate")
        pem = ssl.DER_cert_to_PEM_cert(certificate_der)
        temporary_path = ""
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="ascii", suffix=".pem", delete=False
            ) as temporary:
                temporary.write(pem)
                temporary_path = temporary.name
            return ssl._ssl._test_decode_cert(temporary_path)  # type: ignore[attr-defined]
        finally:
            if temporary_path:
                Path(temporary_path).unlink(missing_ok=True)

    @staticmethod
    def _error_evidence(
        endpoint: TlsEndpoint,
        error: str,
        *,
        trusted: bool | None = None,
        self_signed: bool | None = None,
        hostname_matches: bool | None = None,
        handshake: _Handshake | None = None,
        verify_code: int | None = None,
        verify_message: str = "",
        verification_exception: str = "",
    ) -> TlsEvidence:
        """Create serialisable evidence for a failed probe."""
        return TlsEvidence(
            target=endpoint.target,
            hostname=endpoint.hostname,
            port=endpoint.port,
            certificate_trusted=trusted,
            certificate_self_signed=self_signed,
            hostname_matches=hostname_matches,
            negotiated_tls_version=handshake.version if handshake else "",
            negotiated_cipher=handshake.cipher if handshake else "",
            certificate_verify_code=verify_code,
            certificate_verify_message=verify_message,
            certificate_verification_error=verification_exception,
            error=error,
        )


def _certificate_fields(
    certificate: dict[str, Any], certificate_der: bytes = b""
) -> dict[str, Any]:
    """Extract serialisable certificate identity and validity fields."""
    not_before = _certificate_datetime(certificate.get("notBefore"))
    not_after = _certificate_datetime(certificate.get("notAfter"))
    days_remaining = None
    if not_after is not None:
        days_remaining = (not_after - datetime.now(timezone.utc)).days
    public_key_algorithm = ""
    public_key_bits: int | None = None
    signature_algorithm = ""
    if certificate_der:
        try:
            parsed = x509.load_der_x509_certificate(certificate_der)
            public_key = parsed.public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                public_key_algorithm = "RSA"
                public_key_bits = public_key.key_size
            else:
                public_key_algorithm = public_key.__class__.__name__.removesuffix(
                    "PublicKey"
                )
                public_key_bits = getattr(public_key, "key_size", None)
            signature_oid = parsed.signature_algorithm_oid.dotted_string
            signature_algorithm = {
                "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
                "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
                "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
                "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
            }.get(signature_oid, signature_oid)
            try:
                hash_algorithm = parsed.signature_hash_algorithm
                hash_name = hash_algorithm.name if hash_algorithm is not None else ""
            except UnsupportedAlgorithm:
                hash_name = ""
            if hash_name and signature_algorithm == signature_oid:
                signature_algorithm = hash_name
        except (ValueError, TypeError):
            LOGGER.warning("Could not parse certificate key/signature metadata")
    return {
        "certificate_subject": _format_name(certificate.get("subject", ())),
        "certificate_issuer": _format_name(certificate.get("issuer", ())),
        "certificate_serial_number": str(certificate.get("serialNumber", "")),
        "certificate_identities": _certificate_identities(certificate),
        "certificate_not_before": not_before.isoformat() if not_before else "",
        "certificate_not_after": not_after.isoformat() if not_after else "",
        "certificate_days_remaining": days_remaining,
        "public_key_algorithm": public_key_algorithm,
        "public_key_bits": public_key_bits,
        "signature_algorithm": signature_algorithm,
    }


def _certificate_identities(certificate: dict[str, Any]) -> tuple[str, ...]:
    """Return normalized DNS/IP SAN identities without inventing parse results."""
    identities: list[str] = []
    subject_alt_name = certificate.get("subjectAltName", ())
    if not isinstance(subject_alt_name, (tuple, list)):
        return ()
    for item in subject_alt_name:
        if (
            isinstance(item, (tuple, list))
            and len(item) == 2
            and str(item[0]).lower() in {"dns", "ip", "ip address"}
            and isinstance(item[1], str)
        ):
            normalized = item[1].rstrip(".").lower()
            if normalized and normalized not in identities:
                identities.append(normalized)
    return tuple(identities)


def _optional_int(value: object) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _chain_incomplete(message: str, length: int | None) -> bool | None:
    lowered = message.lower()
    if length == 1 and any(marker in lowered for marker in ("unable to get local issuer", "unable to verify the first certificate")):
        return False
    return None


def _forward_secrecy(version: str, cipher: str) -> bool | None:
    if version == "TLSv1.3":
        return True
    upper = cipher.upper()
    if "ECDHE" in upper or re.search(r"(?:^|_)DHE(?:_|$)", upper):
        return True
    if upper.startswith(("AES", "CAMELLIA", "ARIA")) or "RSA_WITH" in upper:
        return False
    return None


def _certificate_datetime(value: object) -> datetime | None:
    """Parse OpenSSL's certificate time representation as UTC."""
    if not value:
        return None
    try:
        return datetime.fromtimestamp(
            ssl.cert_time_to_seconds(str(value)), tz=timezone.utc
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"invalid certificate date {value!r}") from exc


def _format_name(name: object) -> str:
    """Flatten an ssl certificate distinguished name."""
    if not isinstance(name, tuple):
        return ""
    parts: list[str] = []
    for relative_name in name:
        if not isinstance(relative_name, tuple):
            continue
        for attribute in relative_name:
            if isinstance(attribute, tuple) and len(attribute) == 2:
                parts.append(f"{attribute[0]}={attribute[1]}")
    return ", ".join(parts)


def _certificate_identity_matches(
    certificate: dict[str, Any], identity: str
) -> bool | None:
    """Match a DNS hostname or IP address using parsed SAN/CN identities.

    DNS and IP SANs are authoritative for their respective identity types.
    Common Name fallback is used only for DNS names when no DNS SAN exists.
    Malformed or absent identity data returns an unknown result.
    """
    try:
        requested_ip = ipaddress.ip_address(identity)
    except ValueError:
        requested_ip = None

    subject_alt_name = certificate.get("subjectAltName")
    if subject_alt_name is not None and not isinstance(
        subject_alt_name, (tuple, list)
    ):
        return None

    dns_names: list[str] = []
    ip_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    malformed_relevant_san = False
    for item in subject_alt_name or ():
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            malformed_relevant_san = True
            continue
        kind, raw_value = item
        if not isinstance(kind, str) or not isinstance(raw_value, str):
            malformed_relevant_san = True
            continue
        if kind.lower() == "dns":
            dns_names.append(raw_value)
        elif kind.lower() in {"ip address", "ip"}:
            try:
                ip_addresses.append(ipaddress.ip_address(raw_value))
            except ValueError:
                malformed_relevant_san = True

    if requested_ip is not None:
        if ip_addresses:
            return requested_ip in ip_addresses
        if subject_alt_name:
            return None if malformed_relevant_san else False
        return None

    if dns_names:
        results = [_dns_identity_matches(pattern, identity) for pattern in dns_names]
        if any(result is True for result in results):
            return True
        if any(result is not None for result in results):
            return False
        return None

    if malformed_relevant_san and subject_alt_name:
        return None
    common_names = _common_names(certificate.get("subject"))
    if common_names:
        results = [_dns_identity_matches(pattern, identity) for pattern in common_names]
        if any(result is True for result in results):
            return True
        if any(result is not None for result in results):
            return False
    return None


def _dns_identity_matches(pattern: str, hostname: str) -> bool | None:
    """Apply exact or complete-left-label wildcard DNS matching."""
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()
    if not pattern or not hostname:
        return None
    if "*" not in pattern:
        return pattern == hostname
    labels = pattern.split(".")
    host_labels = hostname.split(".")
    if labels[0] != "*" or any("*" in label for label in labels[1:]):
        return None
    if len(labels) < 3 or len(labels) != len(host_labels):
        return False
    return labels[1:] == host_labels[1:]


def _common_names(subject: object) -> list[str]:
    """Extract parseable Common Name values from an ssl subject tuple."""
    if not isinstance(subject, (tuple, list)):
        return []
    names: list[str] = []
    for relative_name in subject:
        if not isinstance(relative_name, (tuple, list)):
            continue
        for attribute in relative_name:
            if (
                isinstance(attribute, (tuple, list))
                and len(attribute) == 2
                and str(attribute[0]).lower() == "commonname"
                and isinstance(attribute[1], str)
            ):
                names.append(attribute[1])
    return names


def _verification_is_hostname_mismatch(
    verify_code: int | None, verify_message: str, exception_text: str
) -> bool:
    """Recognise OpenSSL's explicit DNS/IP identity mismatch errors."""
    if verify_code == 62:
        return True
    combined = f"{verify_message} {exception_text}".lower()
    indicators = (
        "hostname mismatch",
        "ip address mismatch",
        "certificate is not valid for",
        "doesn't match",
        "does not match",
    )
    return any(indicator in combined for indicator in indicators)


def _append_diagnostic(existing: str | None, diagnostic: str) -> str:
    """Append a non-fatal diagnostic without losing validation evidence."""
    return f"{existing}; {diagnostic}" if existing else diagnostic
