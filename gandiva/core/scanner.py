"""Nmap discovery and network-detection orchestration."""

from datetime import datetime, timezone
import json
import logging
from functools import wraps
from pathlib import Path
import re
import time
from typing import Any, Callable, Sequence
from uuid import uuid4

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION, WEB_UI_VERSION
from gandiva.correlation.engine import correlate_assessment
from gandiva.core.target import validate_target
from gandiva.core.scope import assessment_scope
from gandiva.core.network_checks import run_network_checks
from gandiva.core.traffic import TrafficAssessmentResult, assess_traffic
from gandiva.detections.network import detect_network_findings, summarise_findings
from gandiva.detections.policy import enrich_finding
from gandiva.detections.tls import detect_tls_findings, discover_tls_endpoints
from gandiva.detections.web import detect_web_findings, discover_web_endpoints, fingerprint_web_technologies
from gandiva.integrations.http_client import HttpClient, HttpClientConfig
from gandiva.integrations.http_probe_planner import HttpProbePlanner, ProbePlannerConfig
from gandiva.integrations.nmap_parser import parse_nmap_xml
from gandiva.integrations.nmap_runner import NmapRunner
from gandiva.integrations.tls_client import TlsClient, TlsClientConfig
from gandiva.integrations.tshark_runner import LiveCaptureSession
from gandiva.intelligence.matcher import IntelligenceMatcher
from gandiva.intelligence.models import IntelligenceRecord
from gandiva.intelligence.provider import FixtureIntelligenceProvider
from gandiva.intelligence.engine import VulnerabilityIntelligenceEngine
from gandiva.models.traffic_status import build_traffic_status
from gandiva.utils.redaction import redact_sensitive

LOGGER = logging.getLogger(__name__)


def _capture_spanning_assessment(function):
    """Start optional capture before Nmap and always stop/delete it afterward."""
    @wraps(function)
    def wrapped(target: str, *args, **kwargs):
        callback = kwargs.get("progress_callback")
        _emit(callback, "validating_target", "Validating target")
        interface = kwargs.get("capture_interface")
        if not interface or kwargs.get("pcap") is not None:
            return function(target, *args, **kwargs)
        # Target validation remains the first operation, before packet capture.
        validate_target(target)
        _emit(callback, "resolving_target", "Resolving target")
        _emit(callback, "starting_traffic_capture", "Starting bounded traffic capture")
        session = LiveCaptureSession(
            str(interface), int(kwargs.get("capture_seconds", 30)),
            Path(kwargs.get("traffic_output_dir", Path("outputs/traffic"))),
        )
        started = session.start()
        kwargs["_live_capture"] = session if started else None
        kwargs["_live_capture_error"] = None if started else session.error
        kwargs["_live_capture_interface"] = str(interface)
        kwargs["_prevalidated_progress"] = True
        if not started:
            _emit(callback, "starting_traffic_capture",
                  "Traffic capture unavailable — continuing active assessment")
        # Prevent the original traffic phase from starting a second capture.
        kwargs["capture_interface"] = None
        try:
            return function(target, *args, **kwargs)
        finally:
            session.cleanup()
    return wrapped


@_capture_spanning_assessment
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
    assessment_uuid: str | None = None,
    progress_callback: Callable[[str, str], None] | None = None,
    _live_capture: LiveCaptureSession | None = None,
    _live_capture_error: str | None = None,
    _live_capture_interface: str | None = None,
    _prevalidated_progress: bool = False,
) -> dict[str, Any]:
    """Run Nmap, HTTP, and TLS assessment and persist the unified report."""
    started_monotonic = time.monotonic()
    started_at = datetime.now(timezone.utc)
    if not _prevalidated_progress:
        _emit(progress_callback, "validating_target", "Validating target")
    validated = validate_target(target)
    if not _prevalidated_progress:
        _emit(progress_callback, "resolving_target", "Resolving target")
    _emit(progress_callback, "nmap_discovery", "Nmap discovery")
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
        "assessment_uuid": assessment_uuid or str(uuid4()),
        "assessment_started_at": started_at.isoformat(),
        "detection_matrix_version": DETECTION_MATRIX_VERSION,
        "application_metadata": {
            "project": "Project Gandiva",
            "version": PROJECT_VERSION,
            "developed_by": AUTHOR,
            "web_ui_version": WEB_UI_VERSION,
        },
        **parsed,
        "output_files": {"xml": str(xml_path), "json": str(json_path)},
    }
    _emit(progress_callback, "network_checks", "Network configuration checks")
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
    _emit(progress_callback, "http_assessment", "HTTP assessment")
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
    _emit(progress_callback, "web_fingerprinting", "Web fingerprinting")
    web_findings = detect_web_findings(http_evidence, endpoint_probes)
    _emit(progress_callback, "tls_assessment", "TLS assessment")
    tls_client = TlsClient(TlsClientConfig(timeout=tls_timeout))
    tls_evidence = [
        tls_client.assess(endpoint) for endpoint in discover_tls_endpoints(result)
    ]
    tls_findings = detect_tls_findings(
        tls_evidence, expiry_warning_days=tls_expiry_warning_days
    )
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
    if enable_vulnerability_intelligence:
        _emit(progress_callback, "vulnerability_intelligence", "Vulnerability intelligence")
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
    # Stop a requested live capture only after active assessment/enrichment has
    # completed, then feed the file through exactly the offline traffic path.
    if _live_capture is not None:
        _emit(progress_callback, "traffic_analysis", "Traffic analysis")
        capture_file = _live_capture.stop()
        if capture_file is not None:
            traffic = assess_traffic(
                pcap=capture_file, capture_interface=None,
                capture_seconds=capture_seconds, output_dir=traffic_output_dir,
                reset_threshold=traffic_reset_threshold,
                syn_port_threshold=traffic_syn_port_threshold,
            )
            if traffic.source is not None:
                traffic.source.update(
                    mode="live", capture_interface=_live_capture.interface,
                    capture_seconds=capture_seconds,
                    capture_duration_seconds=_live_capture.duration,
                    capture_started_at=getattr(_live_capture, "capture_started_at", None),
                    capture_stopped_at=getattr(_live_capture, "capture_stopped_at", None),
                    capture_tool=getattr(_live_capture, "capture_tool", None),
                    capture_status="completed",
                )
        else:
            traffic = TrafficAssessmentResult([], [], {
                "mode": "live", "capture_interface": _live_capture.interface,
                "capture_seconds": capture_seconds,
                "capture_duration_seconds": _live_capture.duration,
                "capture_started_at": getattr(_live_capture, "capture_started_at", None),
                "capture_stopped_at": getattr(_live_capture, "capture_stopped_at", None),
                "capture_tool": getattr(_live_capture, "capture_tool", None),
                "capture_status": "failed", "analysis_status": "not_started",
                "capture_error": _safe_traffic_error(_live_capture.error or "Traffic capture unavailable"),
                "error": _safe_traffic_error(_live_capture.error or "Traffic capture unavailable"),
            })
    elif _live_capture_error:
        _emit(progress_callback, "traffic_analysis", "Traffic capture unavailable — continuing")
        traffic = TrafficAssessmentResult([], [], {
            "mode": "live", "capture_interface": _live_capture_interface or "",
            "capture_seconds": capture_seconds, "capture_status": "unavailable",
            "analysis_status": "not_started", "capture_error": _safe_traffic_error(_live_capture_error),
            "error": _safe_traffic_error(_live_capture_error),
        })
    else:
        if pcap is not None or capture_interface is not None:
            _emit(progress_callback, "traffic_analysis", "Traffic analysis")
        traffic = assess_traffic(
            pcap=pcap, capture_interface=capture_interface,
            capture_seconds=capture_seconds, output_dir=traffic_output_dir,
            reset_threshold=traffic_reset_threshold,
            syn_port_threshold=traffic_syn_port_threshold,
        )
    raw_findings = [*network_findings, *web_findings, *tls_findings,
                    *redact_sensitive(traffic.findings)]
    findings = [enrich_finding(item, scope) for item in raw_findings]
    severity_counts = summarise_findings(findings)
    result["product_inventory"] = inventory
    result["vulnerabilities"] = vulnerabilities
    result["intelligence_status"] = provider_status
    result["tls_assessments"] = [
        assessment.to_dict() for assessment in tls_evidence
    ]
    result["traffic_assessments"] = redact_sensitive(traffic.assessments)
    result["traffic_source"] = redact_sensitive(traffic.source)
    result["findings"] = findings
    _emit(progress_callback, "correlation", "Evidence correlation")
    try:
        correlations = [enrich_finding(item, scope) for item in correlate_assessment(result)]
    except Exception as exc:  # correlation cannot invalidate completed assessment data
        LOGGER.warning("Correlation engine failed: %s", exc)
        correlations = []
    result["correlations"] = correlations
    result["traffic_status"] = build_traffic_status(
        result.get("traffic_source"), result["traffic_assessments"], findings, correlations
    ).to_dict()
    result["summary"] = {
        "total_findings": len(findings),
        "total_vulnerabilities": len(vulnerabilities),
        "total_correlations": len(correlations),
        "by_severity": severity_counts,
        "correlations_by_severity": summarise_findings(correlations),
        "vulnerabilities_by_severity": _summarise_vulnerabilities(vulnerabilities),
    }
    completed_at = datetime.now(timezone.utc)
    result["assessment_completed_at"] = completed_at.isoformat()
    result["assessment_elapsed_seconds"] = round(time.monotonic() - started_monotonic, 3)
    result["started_at"] = result["assessment_started_at"]
    result["completed_at"] = result["assessment_completed_at"]
    result["elapsed_seconds"] = result["assessment_elapsed_seconds"]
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


def _emit(callback: Callable[[str, str], None] | None, stage: str, message: str) -> None:
    if callback is not None:
        callback(stage, message)


def _safe_traffic_error(value: Any) -> str:
    return " ".join(str(redact_sensitive({"error": value})["error"]).split())[:300]


def _summarise_vulnerabilities(vulnerabilities: list[dict[str, Any]]) -> dict[str, int]:
    """Count intrinsic CVSS severity independently from static finding severity."""
    counts = {name: 0 for name in ("critical", "high", "medium", "low", "informational")}
    for item in vulnerabilities:
        severity = str(item.get("cvss_severity", "")).lower()
        if severity in counts:
            counts[severity] += 1
    return counts
