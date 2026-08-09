"""Reusable security finding model."""

from dataclasses import asdict, dataclass
from typing import Any, Literal

FindingClass = Literal["observation", "exposure", "hardening", "misconfiguration", "vulnerability", "passive_evidence", "correlation"]
ValidationState = Literal["observed", "indicated", "confirmed", "unknown"]
TargetScope = Literal["loopback", "private", "public", "link_local", "unknown"]
InternetExposure = Literal["confirmed", "not_confirmed", "unknown"]
ExploitabilityStatus = Literal["not_applicable", "not_tested", "public_exploit_available", "no_public_exploit_found", "known_exploited", "unknown"]


@dataclass(frozen=True, slots=True)
class Finding:
    """A detection produced from assessment evidence."""

    finding_id: str
    title: str
    description: str
    target: str
    port: int | None
    protocol: str
    severity: str
    confidence: str
    source: str
    evidence: str
    recommendation: str
    finding_class: FindingClass = "observation"
    validation_state: ValidationState = "observed"
    target_scope: TargetScope = "unknown"
    internet_exposure: InternetExposure = "unknown"
    exploitability_status: ExploitabilityStatus = "not_applicable"
    priority: Literal["routine", "moderate", "high", "urgent"] = "routine"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation of the finding."""
        from gandiva.detections.policy import enrich_finding
        return enrich_finding(asdict(self), self.target_scope)
