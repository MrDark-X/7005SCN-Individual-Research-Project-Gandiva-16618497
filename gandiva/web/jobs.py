"""Small process-local progress model for serialized Web UI scan jobs."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


STAGE_LABELS = {
    "initializing": "Initializing",
    "validating_target": "Validating target",
    "resolving_target": "Resolving target",
    "starting_traffic_capture": "Starting traffic capture",
    "nmap_discovery": "Nmap discovery",
    "network_checks": "Network configuration checks",
    "http_assessment": "HTTP assessment",
    "web_fingerprinting": "Web fingerprinting",
    "tls_assessment": "TLS assessment",
    "vulnerability_intelligence": "Vulnerability intelligence",
    "traffic_analysis": "Traffic analysis",
    "correlation": "Correlation",
    "report_preparation": "Report preparation",
    "finalizing": "Finalizing",
    "complete": "Complete",
}


@dataclass(slots=True)
class ScanJob:
    scan_uuid: str
    target: str
    status: str
    current_stage: str
    stage_index: int
    stages_total: int
    progress_percent: int
    started_at: str
    updated_at: str
    message: str
    error: str | None = None
    completed: bool = False
    result_available: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def stages_for(*, capture: bool, intelligence: bool) -> tuple[str, ...]:
    stages = ["initializing", "validating_target", "resolving_target"]
    if capture:
        stages.append("starting_traffic_capture")
    stages.extend(("nmap_discovery", "network_checks", "http_assessment",
                   "web_fingerprinting", "tls_assessment"))
    if intelligence:
        stages.append("vulnerability_intelligence")
    if capture:
        stages.append("traffic_analysis")
    stages.extend(("correlation", "report_preparation", "finalizing", "complete"))
    return tuple(stages)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
