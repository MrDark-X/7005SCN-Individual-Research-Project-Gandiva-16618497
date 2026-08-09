"""Structured model for evidence-backed correlated security findings."""

from dataclasses import asdict, dataclass
from typing import Any, Literal

CorrelationConfidence = Literal["low", "medium", "high", "confirmed"]


@dataclass(frozen=True, slots=True)
class CorrelationEvidence:
    """A concise reference to one supporting piece of evidence."""

    source: str
    finding_id: str
    summary: str


@dataclass(frozen=True, slots=True)
class CorrelatedFinding:
    """A security conclusion supported by multiple related observations."""

    correlation_id: str
    title: str
    description: str
    target: str
    port: int | None
    protocol: str
    severity: str
    confidence: CorrelationConfidence
    sources: tuple[str, ...]
    evidence: tuple[CorrelationEvidence, ...]
    related_finding_ids: tuple[str, ...]
    recommendation: str
    correlation_reason: str
    first_seen: str | None = None
    last_seen: str | None = None
    evidence_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        result = asdict(self)
        result["sources"] = list(self.sources)
        result["evidence"] = [asdict(item) for item in self.evidence]
        result["related_finding_ids"] = list(self.related_finding_ids)
        from gandiva.detections.policy import enrich_finding
        return enrich_finding(result, "unknown")
