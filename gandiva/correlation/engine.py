"""Defensive correlation of active and passive Gandiva evidence."""

from collections import defaultdict
import logging
from typing import Any, Callable, Iterable, Mapping

from gandiva.correlation.rules import RULES
from gandiva.models.correlation import CorrelatedFinding, CorrelationConfidence, CorrelationEvidence
from gandiva.utils.redaction import redact_sensitive

LOGGER = logging.getLogger(__name__)
WEB_WEAKNESSES = {"GDV-WEB-001", "GDV-WEB-002", "GDV-WEB-003", "GDV-WEB-004", "GDV-WEB-005"}
DEPRECATED_TLS = {"TLSv1": "GDV-TLS-004", "TLSv1.1": "GDV-TLS-005"}


def correlate_assessment(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Evaluate all rules and return safe, deduplicated correlations."""
    try:
        context = _Context(report)
    except Exception as exc:
        LOGGER.warning("Could not initialise correlation context: %s", exc)
        return []
    correlations: list[CorrelatedFinding] = []
    evaluators: tuple[Callable[[_Context], list[CorrelatedFinding]], ...] = (
        _plaintext_http, _ftp, _telnet, _deprecated_tls, _web_hardening,
        _tls_identity, _smb1, _resets, _admin_page, _auth_weak_transport,
        _smtp_relay, _smb_active_weaknesses, _unauthenticated_services,
        _management_capabilities, _auth_cookie, _intelligence, _active_passive_credentials,
    )
    for evaluator in evaluators:
        try:
            correlations.extend(evaluator(context))
        except Exception as exc:
            LOGGER.warning("Correlation evaluator %s failed: %s", evaluator.__name__, exc)
    unique: dict[tuple[str, str, int | None], CorrelatedFinding] = {}
    for item in correlations:
        unique.setdefault((item.correlation_id, item.target, item.port), item)
    return redact_sensitive([item.to_dict() for item in unique.values()])


class _Context:
    """Normalised indexes over a completed unified report."""

    def __init__(self, report: Mapping[str, Any]) -> None:
        self.report = report
        self.aliases: dict[str, str] = {}
        self.services: dict[tuple[str, int], str] = {}
        self._index_hosts()
        self.findings = self._records("findings")
        self.traffic = self._records("traffic_assessments")
        self.http = self._records("http_assessments")
        self.tls = self._records("tls_assessments")
        self.network_checks = self._records("network_checks")
        self.technologies = self._records("technology_fingerprints")
        self.intelligence = self._records("intelligence_matches")

    def _records(self, name: str) -> list[Mapping[str, Any]]:
        value = self.report.get(name, [])
        if not isinstance(value, list):
            LOGGER.warning("Skipping malformed correlation input %s", name)
            return []
        records = [item for item in value if isinstance(item, Mapping)]
        if len(records) != len(value):
            LOGGER.warning("Skipped malformed record(s) in %s", name)
        return records

    def _index_hosts(self) -> None:
        hosts = self.report.get("hosts", [])
        if not isinstance(hosts, list):
            return
        scan_target = _text(self.report.get("scan_target"))
        alias_targets: dict[str, set[str]] = defaultdict(set)
        valid_hosts = [host for host in hosts if isinstance(host, Mapping)]
        for host in valid_hosts:
            address = _text(host.get("target_address"))
            hostname = _text(host.get("hostname"))
            canonical = address or hostname or scan_target
            if not canonical:
                continue
            scan_alias = scan_target if len(valid_hosts) == 1 else ""
            for alias in (address, hostname, scan_alias):
                if alias:
                    alias_targets[alias.lower()].add(canonical)
            services = host.get("services", [])
            if not isinstance(services, list):
                continue
            for service in services:
                if not isinstance(service, Mapping) or service.get("port_state") != "open":
                    continue
                port = _port(service.get("port_number"))
                if port is not None:
                    self.services[(canonical, port)] = _text(service.get("service_name")).lower()
        self.aliases = {
            alias: next(iter(targets))
            for alias, targets in alias_targets.items()
            if len(targets) == 1
        }

    def target(self, value: Any) -> str:
        value_text = _text(value)
        return self.aliases.get(value_text.lower(), value_text)

    def matching_findings(self, finding_id: str, target: str, port: int | None) -> list[Mapping[str, Any]]:
        matches = []
        for item in self.findings:
            try:
                if (_text(item.get("finding_id")) == finding_id
                        and self.target(item.get("target")) == target
                        and _port(item.get("port")) == port):
                    matches.append(item)
            except Exception as exc:
                LOGGER.warning("Skipping malformed finding during correlation: %s", exc)
        return matches

    def service_is(self, target: str, port: int, names: set[str], defaults: set[int]) -> bool:
        name = self.services.get((target, port))
        if name is None:
            return False
        if name in {"", "unknown", "unrecognized", "tcpwrapped"}:
            return port in defaults
        return any(token in name for token in names)


def _plaintext_http(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for auth in _findings(c, "GDV-TRF-002"):
        target, port = c.target(auth.get("target")), _port(auth.get("port"))
        if port is None or not c.service_is(target, port, {"http"}, {80, 8000, 8080}):
            continue
        if c.matching_findings("GDV-TRF-001", target, port):
            results.append(_build("GDV-COR-001", target, port, "tcp", "high", "confirmed",
                [("nmap", "GDV-NET-004", f"HTTP service identified on TCP port {port}"),
                 ("tshark", "GDV-TRF-001", "Plaintext HTTP traffic observed"),
                 ("tshark", "GDV-TRF-002", "Basic authentication material observed and redacted")],
                "Nmap service identification and direct passive authentication evidence agree.",
                1 + _traffic_count(c, target, port, {"http", "http_basic_auth"})))
    return results


def _ftp(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for auth in _findings(c, "GDV-TRF-004"):
        target, port = c.target(auth.get("target")), _port(auth.get("port"))
        if port is None or not c.service_is(target, port, {"ftp"}, {21}):
            continue
        if c.matching_findings("GDV-TRF-003", target, port):
            results.append(_build("GDV-COR-002", target, port, "tcp", "critical", "confirmed",
                [("nmap", "GDV-NET-004", f"FTP service exposed on TCP port {port}"),
                 ("tshark", "GDV-TRF-003", "FTP traffic observed"),
                 ("tshark", "GDV-TRF-004", "FTP authentication exchange observed; credentials redacted")],
                "The exposed FTP service and direct passive USER/PASS evidence refer to the same endpoint.",
                1 + _traffic_count(c, target, port, {"ftp_credentials"})))
    return results


def _telnet(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for traffic in _findings(c, "GDV-TRF-005"):
        target, port = c.target(traffic.get("target")), _port(traffic.get("port"))
        if port is None or not c.service_is(target, port, {"telnet"}, {23}):
            continue
        direct = bool(c.matching_findings("GDV-TRF-006", target, port))
        evidence = [("nmap", "GDV-NET-004", f"Telnet service exposed on TCP port {port}"),
                    ("tshark", "GDV-TRF-005", "Telnet traffic observed")]
        if direct:
            evidence.append(("tshark", "GDV-TRF-006", "Telnet command or authentication data observed; content not retained"))
        results.append(_build("GDV-COR-003", target, port, "tcp", "critical" if direct else "high",
            "confirmed" if direct else "high", evidence,
            "Passive traffic confirms use of the Nmap-discovered Telnet endpoint.",
            1 + _traffic_count(c, target, port, {"telnet", "telnet_command_or_auth"})))
    return results


def _deprecated_tls(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for tls in c.tls:
        target, port = c.target(tls.get("target")), _port(tls.get("port"))
        supported = tls.get("supported_tls_versions", [])
        if port is None or not isinstance(supported, (list, tuple)):
            continue
        for version in supported:
            normal = _tls_version(version)
            finding_id = DEPRECATED_TLS.get(normal)
            if not finding_id:
                continue
            observed = [item for item in c.traffic if c.target(item.get("dst_ip")) == target
                        and _port(item.get("dst_port")) == port
                        and _tls_version(item.get("tls_version")) == normal]
            if observed:
                results.append(_build("GDV-COR-004", target, port, "tls", "high", "confirmed",
                    [("tls", finding_id, f"Active probe found {normal} supported"),
                     ("tshark", "passive-tls", f"Traffic using {normal} was observed")],
                    "Passive traffic confirms actual use of a deprecated version found by active TLS probing.", 1 + len(observed)))
    return results


def _web_hardening(c: _Context) -> list[CorrelatedFinding]:
    grouped: dict[tuple[str, int], dict[str, Mapping[str, Any]]] = defaultdict(dict)
    for finding in c.findings:
        finding_id, port = _text(finding.get("finding_id")), _port(finding.get("port"))
        if finding_id in WEB_WEAKNESSES and port is not None:
            grouped[(c.target(finding.get("target")), port)][finding_id] = finding
    results = []
    for (target, port), items in grouped.items():
        if len(items) < 2 or not c.service_is(target, port, {"http"}, {80, 443, 8000, 8080, 8443}):
            continue
        high = "GDV-WEB-001" in items and len(items) >= 3
        evidence = [("http", finding_id, _text(item.get("title")) or "HTTP hardening weakness")
                    for finding_id, item in sorted(items.items())]
        evidence.insert(0, ("nmap", "GDV-NET-004", f"Web service identified on TCP port {port}"))
        results.append(_build("GDV-COR-005", target, port, "http", "high" if high else "medium", "high",
            evidence, f"{len(items)} related web weaknesses coexist on the same endpoint.", len(items) + 1))
    return results


def _tls_identity(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for tls in c.tls:
        if tls.get("certificate_trusted") is not False or tls.get("hostname_matches") is not False:
            continue
        target, port = c.target(tls.get("target")), _port(tls.get("port"))
        if target and port is not None:
            results.append(_build("GDV-COR-006", target, port, "tls", "high", "high",
                [("tls", "GDV-TLS-002", "Certificate trust validation failed"),
                 ("tls", "GDV-TLS-003", "Certificate identity explicitly mismatched the hostname")],
                "Two distinct certificate properties—trust and hostname identity—both failed explicitly.", 2))
    return results


def _smb1(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for traffic in _findings(c, "GDV-TRF-009"):
        target, port = c.target(traffic.get("target")), _port(traffic.get("port"))
        if port is not None and c.service_is(target, port, {"smb", "microsoft-ds", "netbios"}, {139, 445}):
            results.append(_build("GDV-COR-007", target, port, "tcp", "critical", "confirmed",
                [("nmap", "GDV-NET-004", f"SMB service exposed on TCP port {port}"),
                 ("tshark", "GDV-TRF-009", "SMBv1 traffic observed")],
                "Passive SMBv1 traffic confirms use of the exposed SMB endpoint.",
                1 + _traffic_count(c, target, port, {"smb1"})))
    return results


def _resets(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for reset in _findings(c, "GDV-TRF-011"):
        target, port = c.target(reset.get("target")), _port(reset.get("port"))
        if port is not None and (target, port) in c.services:
            results.append(_build("GDV-COR-008", target, port, "tcp", "medium", "medium",
                [("nmap", "GDV-NET-002", f"TCP port {port} is open"),
                 ("tshark", "GDV-TRF-011", "Repeated TCP reset/failure threshold reached")],
                "Failure activity maps to the same exposed endpoint; it does not prove malicious activity.",
                1 + _traffic_count(c, target, port, {"tcp_reset"})))
    return results


def _admin_page(c: _Context) -> list[CorrelatedFinding]:
    """Correlate explicit administrative-service and product-page evidence."""
    results = []
    for page in _findings(c, "GDV-WEB-036"):
        target, port = c.target(page.get("target")), _port(page.get("port"))
        if port is None or not c.matching_findings("GDV-NET-008", target, port):
            continue
        results.append(_build("GDV-COR-009", target, port, "tcp", "high", "high",
            [("nmap", "GDV-NET-008", "Administrative service exposed on the assessed interface"),
             ("http", "GDV-WEB-036", "Product-specific management platform identified")],
            "Independent service and product-specific web evidence align on the same endpoint.", 2))
    return results


def _auth_weak_transport(c: _Context) -> list[CorrelatedFinding]:
    results = []
    weak_ids = {"GDV-WEB-001", "GDV-TLS-004", "GDV-TLS-005", "GDV-TLS-006", "GDV-TLS-014"}
    for endpoint in c.http:
        target, port = c.target(endpoint.get("target")), _port(endpoint.get("port"))
        if port is None or not _auth_context(endpoint):
            continue
        weak = [item for item in c.findings if _text(item.get("finding_id")) in weak_ids
                and c.target(item.get("target")) == target and _port(item.get("port")) == port]
        if not weak:
            continue
        item = weak[0]
        results.append(_build("GDV-COR-010", target, port, _text(endpoint.get("scheme")) or "http",
            "high", "high", [("http", "authentication-endpoint", "Authentication-related endpoint identified"),
                              (_text(item.get("source")) or "assessment", _text(item.get("finding_id")),
                               _text(item.get("title")) or "Weak transport protection")],
            "Authentication context and weak transport evidence align on the same endpoint.", 2))
    return results


def _smtp_relay(c: _Context) -> list[CorrelatedFinding]:
    return _paired_findings(c, "GDV-COR-011", "GDV-NET-007", "GDV-NET-020", "smtp", "critical",
        "A risky SMTP exposure and safely confirmed relay envelope acceptance align.")


def _smb_active_weaknesses(c: _Context) -> list[CorrelatedFinding]:
    return _paired_findings(c, "GDV-COR-012", "GDV-NET-010", "GDV-NET-011", "smb", "critical",
        "Two independently assessed SMB configuration weaknesses affect the same endpoint.")


def _unauthenticated_services(c: _Context) -> list[CorrelatedFinding]:
    results = []
    specs = (("GDV-COR-013", "GDV-NET-007", "GDV-NET-014", "redis"),
             ("GDV-COR-014", "GDV-NET-007", "GDV-NET-015", "mongodb"))
    for correlation_id, exposure_id, check_id, protocol in specs:
        results.extend(_paired_findings(c, correlation_id, exposure_id, check_id, protocol, "critical",
            "Service exposure and confirmed unauthenticated metadata capability align on one endpoint."))
    return results


def _management_capabilities(c: _Context) -> list[CorrelatedFinding]:
    results = []
    specs = {
        "docker_api": ("GDV-COR-015", "GDV-NET-017", "management_capability_confirmed", "critical"),
        "kubernetes_api": ("GDV-COR-016", "GDV-NET-018", "anonymous_capability_confirmed", "high"),
        "elasticsearch_api": ("GDV-COR-017", "GDV-NET-016", "unrestricted_api_confirmed", "high"),
    }
    for check in c.network_checks:
        spec = specs.get(_text(check.get("check_type")))
        metadata = check.get("metadata")
        if spec is None or not isinstance(metadata, Mapping) or metadata.get(spec[2]) is not True:
            continue
        target, port = c.target(check.get("target")), _port(check.get("port"))
        if port is None or not c.matching_findings(spec[1], target, port):
            continue
        results.append(_build(spec[0], target, port, "tcp", spec[3], "confirmed",
            [("nmap", spec[1], "Service API exposure identified"),
             ("safe-check", spec[2], "Non-mutating capability check explicitly confirmed access")],
            "The service finding and explicit bounded capability result refer to the same endpoint.", 2))
    return results


def _auth_cookie(c: _Context) -> list[CorrelatedFinding]:
    results = []
    cookie_ids = {"GDV-WEB-010", "GDV-WEB-011", "GDV-WEB-018", "GDV-WEB-019"}
    for endpoint in c.http:
        target, port = c.target(endpoint.get("target")), _port(endpoint.get("port"))
        if port is None or not _auth_context(endpoint):
            continue
        weaknesses = [item for item in c.findings if _text(item.get("finding_id")) in cookie_ids
                      and c.target(item.get("target")) == target and _port(item.get("port")) == port]
        if weaknesses:
            severe = any(_text(item.get("finding_id")) == "GDV-WEB-019" for item in weaknesses)
            unique_weaknesses: dict[str, Mapping[str, Any]] = {}
            for item in weaknesses:
                unique_weaknesses.setdefault(_text(item.get("finding_id")), item)
            results.append(_build("GDV-COR-018", target, port, _text(endpoint.get("scheme")) or "http",
                "high" if severe else "medium", "high",
                [("http", "authentication-endpoint", "Authentication or session endpoint context identified")]
                + [("http", finding_id, _text(item.get("title")))
                   for finding_id, item in unique_weaknesses.items()],
                "Session-cookie weakness evidence applies to the same authentication endpoint.",
                1 + len(weaknesses)))
    return results


def _intelligence(c: _Context) -> list[CorrelatedFinding]:
    results = []
    for match in c.intelligence:
        fingerprint = match.get("fingerprint")
        if (_text(match.get("status")) != "exact_match" or _text(match.get("confidence")) != "high"
                or not isinstance(fingerprint, Mapping) or not _text(match.get("reference_id"))):
            continue
        target, port = c.target(fingerprint.get("target")), _port(fingerprint.get("port"))
        if port is None:
            continue
        product, version = _text(fingerprint.get("product")), _text(fingerprint.get("version"))
        if not product or not version:
            continue
        results.append(_build("GDV-COR-019", target, port, "tcp", _text(match.get("severity")) or "medium",
            "high", [("fingerprint", "technology", f"{product} {version} identified"),
                     ("offline-intelligence", _text(match.get("reference_id")), "Exact offline intelligence match")],
            "An exact normalized product/version match was found in the offline provider.", 2))
    return results


def _active_passive_credentials(c: _Context) -> list[CorrelatedFinding]:
    results = []
    # HTTP Basic, FTP and Telnet already have richer dedicated correlations.
    credential_ids = {"GDV-TRF-008", "GDV-TRF-021", "GDV-TRF-022",
                      "GDV-TRF-023", "GDV-TRF-024"}
    service_rules = {
        "GDV-TRF-008": ({"smtp"}, {25, 465, 587}),
        "GDV-TRF-021": ({"imap"}, {143, 993}),
        "GDV-TRF-022": ({"http", "smb", "microsoft-ds", "ldap"}, {80, 443, 139, 445, 389, 636}),
        "GDV-TRF-023": ({"http"}, {80, 443, 8000, 8080, 8443}),
        "GDV-TRF-024": ({"http"}, {80, 443, 8000, 8080, 8443}),
    }
    for passive in c.findings:
        finding_id = _text(passive.get("finding_id"))
        target, port = c.target(passive.get("target")), _port(passive.get("port"))
        if finding_id not in credential_ids or port is None:
            continue
        names, defaults = service_rules[finding_id]
        if not c.service_is(target, port, names, defaults):
            continue
        results.append(_build("GDV-COR-020", target, port, "tcp", "critical", "confirmed",
            [("nmap", "GDV-NET-002", f"Active scan identified open service port {port}"),
             ("tshark", finding_id, "Authentication material presence observed; value redacted")],
            "Direct passive credential evidence maps to the same actively exposed endpoint.",
            1 + _traffic_count(c, target, port, set())))
    return results


def _paired_findings(c: _Context, correlation_id: str, first_id: str, second_id: str,
                     protocol: str, severity: str, reason: str) -> list[CorrelatedFinding]:
    results = []
    for second in _findings(c, second_id):
        target, port = c.target(second.get("target")), _port(second.get("port"))
        if port is not None and c.matching_findings(first_id, target, port):
            results.append(_build(correlation_id, target, port, protocol, severity, "confirmed",
                [("network", first_id, "Active service exposure identified"),
                 ("safe-check", second_id, "Bounded configuration check confirmed the condition")],
                reason, 2))
    return results


def _auth_context(endpoint: Mapping[str, Any]) -> bool:
    url = _text(endpoint.get("final_url")) or _text(endpoint.get("url"))
    path = url.lower().split("?", 1)[0]
    if any(token in path for token in ("/login", "/signin", "/sign-in", "/auth", "/session")):
        return True
    cookies = endpoint.get("cookies", [])
    return isinstance(cookies, list) and any(
        isinstance(item, Mapping) and item.get("likely_session") is True for item in cookies)


def _findings(c: _Context, finding_id: str) -> Iterable[Mapping[str, Any]]:
    for item in c.findings:
        try:
            if _text(item.get("finding_id")) == finding_id:
                yield item
        except Exception as exc:
            LOGGER.warning("Skipping malformed finding: %s", exc)


def _traffic_count(c: _Context, target: str, port: int, types: set[str]) -> int:
    return sum(1 for item in c.traffic if c.target(item.get("dst_ip")) == target
               and _port(item.get("dst_port")) == port and _text(item.get("evidence_type")) in types)


def _build(rule_id: str, target: str, port: int | None, protocol: str, severity: str,
           confidence: CorrelationConfidence, evidence: list[tuple[str, str, str]], reason: str,
           evidence_count: int) -> CorrelatedFinding:
    rule = RULES[rule_id]
    return CorrelatedFinding(rule_id, rule.title, rule.description, target, port, protocol,
        severity, confidence, tuple(dict.fromkeys(item[0] for item in evidence)),
        tuple(CorrelationEvidence(*item) for item in evidence),
        tuple(dict.fromkeys(item[1] for item in evidence)), rule.recommendation, reason,
        evidence_count=evidence_count)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _port(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        result = int(value)
        return result if 0 < result <= 65535 else None
    except (TypeError, ValueError):
        return None


def _tls_version(value: Any) -> str:
    text = _text(value)
    return {"TLS 1": "TLSv1", "TLS 1.0": "TLSv1", "TLSv1.0": "TLSv1", "TLS 1.1": "TLSv1.1"}.get(text, text)
