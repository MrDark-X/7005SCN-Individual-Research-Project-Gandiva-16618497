"""Canonical presentation-safe passive traffic assessment status."""

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Mapping, Sequence


class TrafficState(str, Enum):
    NOT_REQUESTED = "not_requested"
    CAPTURE_UNAVAILABLE = "capture_unavailable"
    CAPTURE_FAILED = "capture_failed"
    CAPTURED_NO_PACKETS = "captured_no_packets"
    ANALYZED_NO_FINDINGS = "analyzed_no_findings"
    ANALYZED_WITH_FINDINGS = "analyzed_with_findings"
    OFFLINE_PCAP_ANALYZED = "offline_pcap_analyzed"
    ANALYSIS_FAILED = "analysis_failed"


@dataclass(frozen=True, slots=True)
class TrafficStatus:
    traffic_requested: bool
    state: str
    status_label: str
    traffic_source: str
    capture_status: str
    analysis_status: str
    capture_started_at: str | None
    capture_stopped_at: str | None
    capture_duration_seconds: float | None
    packets_captured: int | None
    packets_analyzed: int | None
    observed_protocols: tuple[str, ...]
    traffic_finding_count: int
    traffic_correlation_count: int
    capture_tool: str | None
    capture_interface: str | None
    capture_error: str | None
    result: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_traffic_status(source: Mapping[str, Any] | None,
                         assessments: Sequence[Mapping[str, Any]],
                         findings: Sequence[Mapping[str, Any]],
                         correlations: Sequence[Mapping[str, Any]]) -> TrafficStatus:
    """Build the single status consumed by JSON, reports, and Web UI."""
    traffic_findings = [item for item in findings
                        if str(item.get("finding_id", "")).startswith("GDV-TRF-")]
    traffic_correlations = [item for item in correlations if _traffic_correlation(item)]
    if not source:
        return TrafficStatus(False, TrafficState.NOT_REQUESTED.value, "Not requested",
                             "None", "not_applicable", "not_requested", None, None,
                             None, None, None, (), 0, 0, None, None, None,
                             "Traffic analysis was not requested.")
    mode = str(source.get("mode") or "unknown").lower()
    capture_status = str(source.get("capture_status") or "unknown").lower()
    analysis_status = str(source.get("analysis_status") or "unknown").lower()
    error = _safe_error(source.get("capture_error") or source.get("error"))
    captured = _integer_or_none(source.get("packets_captured"))
    analyzed = _integer_or_none(source.get("packets_analyzed"))
    protocols = tuple(sorted({str(value).upper() for value in
                              (source.get("observed_protocols") or source.get("protocols") or ())
                              if str(value).strip()}))
    if capture_status == "unavailable":
        state, label, result = TrafficState.CAPTURE_UNAVAILABLE, "Unavailable", error or "Traffic capture unavailable."
    elif capture_status == "failed":
        state, label, result = TrafficState.CAPTURE_FAILED, "Failed", error or "Traffic capture failed."
    elif analysis_status == "failed":
        state, label, result = TrafficState.ANALYSIS_FAILED, "Failed", error or "Traffic analysis failed."
    elif mode == "offline" and analysis_status == "completed":
        state, label = TrafficState.OFFLINE_PCAP_ANALYZED, "Completed"
        result = ("Passive security findings identified." if traffic_findings
                  else "No passive security findings identified.")
    elif captured == 0:
        state, label, result = TrafficState.CAPTURED_NO_PACKETS, "Completed", "No target traffic observed."
    elif traffic_findings:
        state, label, result = TrafficState.ANALYZED_WITH_FINDINGS, "Completed", "Passive security findings identified."
    else:
        state, label, result = TrafficState.ANALYZED_NO_FINDINGS, "Completed", "No passive security findings identified."
    return TrafficStatus(
        True, state.value, label, "Live" if mode == "live" else "Offline PCAP",
        capture_status, analysis_status,
        _text_or_none(source.get("capture_started_at")),
        _text_or_none(source.get("capture_stopped_at")),
        _float_or_none(source.get("capture_duration_seconds")), captured, analyzed,
        protocols, len(traffic_findings), len(traffic_correlations),
        _text_or_none(source.get("capture_tool")),
        _text_or_none(source.get("capture_interface")), error, result,
    )


def _traffic_correlation(item: Mapping[str, Any]) -> bool:
    sources = item.get("sources", ())
    return isinstance(sources, (list, tuple)) and any(
        str(value).lower() in {"traffic", "tshark"} for value in sources
    )


def _safe_error(value: Any) -> str | None:
    text = " ".join(str(value or "").split())[:300]
    return text or None


def _integer_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _float_or_none(value: Any) -> float | None:
    return round(float(value), 3) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _text_or_none(value: Any) -> str | None:
    text = str(value or "").strip()
    return text[:200] or None
