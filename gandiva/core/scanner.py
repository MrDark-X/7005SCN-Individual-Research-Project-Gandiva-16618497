"""Nmap discovery and network-detection orchestration."""

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any, Sequence

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.correlation.engine import correlate_assessment
from gandiva.core.target import validate_target
from gandiva.core.scope import assessment_scope
from gandiva.core.network_checks import run_network_checks
from gandiva.core.traffic import assess_traffic
from gandiva.detections.network import detect_network_findings, summarise_findings
from gandiva.detections.policy import enrich_finding
from gandiva.detections.tls import detect_tls_findings, discover_tls_endpoints
from gandiva.detections.web import detect_web_findings, discover_web_endpoints, fingerprint_web_technologies
from gandiva.integrations.http_client import HttpClient, HttpClientConfig
from gandiva.integrations.http_probe_planner import HttpProbePlanner, ProbePlannerConfig
from gandiva.integrations.nmap_parser import parse_nmap_xml
from gandiva.integrations.nmap_runner import NmapRunner
from gandiva.integrations.tls_client import TlsClient, TlsClientConfig
from gandiva.intelligence.matcher import IntelligenceMatcher
from gandiva.intelligence.models import IntelligenceRecord
from gandiva.intelligence.provider import FixtureIntelligenceProvider
from gandiva.intelligence.engine import VulnerabilityIntelligenceEngine
from gandiva.utils.redaction import redact_sensitive

LOGGER = logging.getLogger(__name__)


def discover_target(
    target: str,
    *,
    timeout: float = 300.0,
    output_dir: Path = Path("outputs/nmap"),
    http_connection_timeout: float = 5.0,
    http_read_timeout: float = 10.0,
    http_follow_redirects: bool = True,
    http_user_agent: str = "Project-Gandiva/0.3",
    allow_untrusted_tls: bool = False,
    tls_timeout: float = 5.0,
    tls_expiry_warning_days: int = 30,
    pcap: Path | None = None,
    capture_interface: str | None = None,
    capture_seconds: int = 30,
    traffic_output_dir: Path = Path("outputs/traffic"),
    traffic_reset_threshold: int = 5,
    traffic_syn_port_threshold: int = 20,
    network_check_timeout: float = 3.0,
    http_probe_max_requests: int = 40,
    http_probe_max_response_bytes: int = 64 * 1024,
    intelligence_records: Sequence[IntelligenceRecord] = (),
    enable_vulnerability_intelligence: bool = True,
    enable_nvd: bool = True,
    enable_searchsploit: bool = True,
    enable_kev: bool = True,
    enable_epss: bool = False,
    vulnerability_engine: VulnerabilityIntelligenceEngine | None = None,
) -> dict[str, Any]:
    """Run Nmap, HTTP, and TLS assessment and persist the unified report."""
    validated = validate_target(target)
    xml_text = NmapRunner(timeout=timeout).run(validated.hostname)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", validated.hostname)
    xml_path = output_dir / f"{safe_target}_{timestamp}.xml"
    json_path = output_dir / f"{safe_target}_{timestamp}.json"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        xml_path.write_text(xml_text, encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied while saving scan output in {output_dir}."
        ) from exc
    except OSError as exc:
        raise OSError(f"Could not save scan output in {output_dir}: {exc}") from exc

    parsed = parse_nmap_xml(xml_text)
    result: dict[str, Any] = {
        # Persist only the validated host. URL paths and queries are outside the
        # scan scope and may contain sensitive application data.
        "input_target": validated.hostname,
        "scan_target": validated.hostname,
        "target_type": validated.target_type,
        "scanned_at": timestamp,
        "detection_matrix_version": DETECTION_MATRIX_VERSION,
        **parsed,
        "output_files": {"xml": str(xml_path), "json": str(json_path)},
    }
    result["network_checks"] = run_network_checks(result, timeout=network_check_timeout)
    network_findings = detect_network_findings(result)
    http_client = HttpClient(
        HttpClientConfig(
            connection_timeout=http_connection_timeout,
            read_timeout=http_read_timeout,
            follow_redirects=http_follow_redirects,
            user_agent=http_user_agent,
            allow_untrusted_tls=allow_untrusted_tls,
        )
    )
    web_endpoints = discover_web_endpoints(result)
    http_evidence = [http_client.assess(endpoint.target, endpoint.port, endpoint.scheme) for endpoint in web_endpoints]
    probe_planner = HttpProbePlanner(ProbePlannerConfig(
        connection_timeout=http_connection_timeout, read_timeout=http_read_timeout,
        max_probes=http_probe_max_requests, max_response_bytes=http_probe_max_response_bytes,
        user_agent=http_user_agent, allow_untrusted_tls=allow_untrusted_tls,
    ))
    endpoint_probes = []
    for endpoint, assessment in zip(web_endpoints, http_evidence):
        if not assessment.available:
            continue
        try:
            endpoint_probes.extend(probe_planner.assess(endpoint))
        except Exception as exc:
            LOGGER.warning("HTTP endpoint probe plan failed for %s:%s (%s)", endpoint.target, endpoint.port, exc.__class__.__name__)
    web_findings = detect_web_findings(http_evidence, endpoint_probes)
    tls_client = TlsClient(TlsClientConfig(timeout=tls_timeout))
    tls_evidence = [
        tls_client.assess(endpoint) for endpoint in discover_tls_endpoints(result)
    ]
    tls_findings = detect_tls_findings(
        tls_evidence, expiry_warning_days=tls_expiry_warning_days
    )
    traffic = assess_traffic(
        pcap=pcap,
        capture_interface=capture_interface,
        capture_seconds=capture_seconds,
        output_dir=traffic_output_dir,
        reset_threshold=traffic_reset_threshold,
        syn_port_threshold=traffic_syn_port_threshold,
    )
    raw_findings = [
        *network_findings,
        *web_findings,
        *tls_findings,
        *redact_sensitive(traffic.findings),
    ]
    result["http_assessments"] = [
        assessment.to_dict() for assessment in http_evidence
    ]
    result["http_endpoint_probes"] = [probe.to_dict() for probe in endpoint_probes]
    fingerprints = fingerprint_web_technologies(http_evidence, endpoint_probes)
    result["technology_fingerprints"] = [item.to_dict() for item in fingerprints]
    matcher = IntelligenceMatcher(FixtureIntelligenceProvider(intelligence_records))
    result["intelligence_matches"] = [
        match.to_dict() for match in (matcher.match(item) for item in fingerprints)
        if match.status != "unknown"
    ]
    scope = assessment_scope(result)
    result["target_scope"] = scope
    result["internet_exposure"] = "not_confirmed" if scope in {"private", "loopback", "link_local"} else "unknown"
    findings = [enrich_finding(item, scope) for item in raw_findings]
    severity_counts = summarise_findings(findings)
    if enable_vulnerability_intelligence:
        engine = vulnerability_engine or VulnerabilityIntelligenceEngine(
            enable_nvd=enable_nvd, enable_searchsploit=enable_searchsploit,
            enable_kev=enable_kev, enable_epss=enable_epss,
        )
        try:
            inventory, vulnerabilities, provider_status = engine.assess(result)
        except Exception as exc:
            LOGGER.warning("Vulnerability intelligence failed non-fatally: %s", exc.__class__.__name__)
            inventory, vulnerabilities = [], []
            provider_status = {"engine": {"provider": "engine", "status": "error",
                                           "detail": f"{exc.__class__.__name__}: enrichment unavailable"}}
    else:
        inventory, vulnerabilities = [], []
        provider_status = {name: {"provider": name, "status": "disabled", "detail": ""}
                           for name in ("nvd", "searchsploit", "cisa_kev", "epss")}
    result["product_inventory"] = inventory
    result["vulnerabilities"] = vulnerabilities
    result["intelligence_status"] = provider_status
    result["tls_assessments"] = [
        assessment.to_dict() for assessment in tls_evidence
    ]
    result["traffic_assessments"] = redact_sensitive(traffic.assessments)
    result["traffic_source"] = redact_sensitive(traffic.source)
    result["findings"] = findings
    try:
        correlations = [enrich_finding(item, scope) for item in correlate_assessment(result)]
    except Exception as exc:  # correlation cannot invalidate completed assessment data
        LOGGER.warning("Correlation engine failed: %s", exc)
        correlations = []
    result["correlations"] = correlations
    result["summary"] = {
        "total_findings": len(findings),
        "total_vulnerabilities": len(vulnerabilities),
        "total_correlations": len(correlations),
        "by_severity": severity_counts,
        "correlations_by_severity": summarise_findings(correlations),
        "vulnerabilities_by_severity": _summarise_vulnerabilities(vulnerabilities),
    }
    # Apply the same final safety boundary to JSON, API callers, reports, and UI.
    result = redact_sensitive(result)
    try:
        json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied while saving scan output in {output_dir}."
        ) from exc
    except OSError as exc:
        raise OSError(f"Could not save scan output in {output_dir}: {exc}") from exc
    LOGGER.info("Saved raw XML to %s and parsed JSON to %s", xml_path, json_path)
    return result


def _summarise_vulnerabilities(vulnerabilities: list[dict[str, Any]]) -> dict[str, int]:
    """Count intrinsic CVSS severity independently from static finding severity."""
    counts = {name: 0 for name in ("critical", "high", "medium", "low", "informational")}
    for item in vulnerabilities:
        severity = str(item.get("cvss_severity", "")).lower()
        if severity in counts:
            counts[severity] += 1
    return counts
