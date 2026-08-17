"""Optional passive traffic-analysis orchestration."""

from dataclasses import dataclass
import logging
from pathlib import Path
from typing import Any

from gandiva.detections.traffic import detect_traffic_findings
from gandiva.integrations.tshark_parser import TsharkParseError, parse_tshark_output
from gandiva.integrations.tshark_runner import TsharkError, TsharkRunner
from gandiva.models.traffic import TrafficSource
from gandiva.utils.redaction import redact_sensitive

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class TrafficAssessmentResult:
    """Evidence, findings, and source metadata from optional analysis."""

    assessments: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    source: dict[str, Any] | None


def assess_traffic(
    *,
    pcap: Path | None,
    capture_interface: str | None,
    capture_seconds: int,
    output_dir: Path,
    reset_threshold: int,
    syn_port_threshold: int,
    runner: TsharkRunner | None = None,
) -> TrafficAssessmentResult:
    """Analyse an offline capture or perform one bounded live capture."""
    if pcap is None and capture_interface is None:
        return TrafficAssessmentResult([], [], None)

    tshark = runner or TsharkRunner()
    mode = "offline" if pcap is not None else "live"
    source_file = pcap or Path("")
    interface = capture_interface or ""
    try:
        if mode == "live":
            source_file = tshark.capture(interface, capture_seconds, output_dir)
        output = tshark.analyse_file(source_file)
        evidence = parse_tshark_output(
            output,
            source_file=source_file,
            capture_interface=interface,
        )
        findings = detect_traffic_findings(
            evidence,
            reset_threshold=reset_threshold,
            syn_port_threshold=syn_port_threshold,
        )
        protocols = tuple(sorted({
            item.application_protocol or item.transport_protocol
            for item in evidence
            if item.application_protocol or item.transport_protocol
        }))
        packets_captured = sum(1 for line in output.packet_fields.splitlines() if line.strip())
        packets_analyzed = len({item.frame_number for item in evidence if item.frame_number is not None})
        source = TrafficSource(
            mode=mode,
            source_file=str(source_file),
            capture_interface=interface,
            capture_seconds=capture_seconds if mode == "live" else None,
            packets_captured=packets_captured,
            packets_analyzed=packets_analyzed,
            observed_protocols=protocols,
            protocols=protocols,
            capture_status="completed" if mode == "live" else "not_applicable",
            analysis_status="completed",
        )
        return TrafficAssessmentResult(
            assessments=redact_sensitive(
                [item.to_dict() for item in evidence]
            ),
            findings=redact_sensitive(findings),
            source=redact_sensitive(source.to_dict()),
        )
    except (TsharkError, TsharkParseError, ValueError) as exc:
        diagnostic = " ".join(str(redact_sensitive({"error": str(exc)})["error"]).split())[:300]
        LOGGER.warning("Passive traffic analysis failed: %s", diagnostic)
        source = TrafficSource(
            mode=mode,
            source_file=str(source_file),
            capture_interface=interface,
            capture_seconds=capture_seconds if mode == "live" else None,
            capture_status="failed" if mode == "live" else "not_applicable",
            analysis_status="failed",
            capture_error=diagnostic if mode == "live" else None,
            error=diagnostic,
        )
        return TrafficAssessmentResult(
            assessments=[],
            findings=[],
            source=redact_sensitive(source.to_dict()),
        )
