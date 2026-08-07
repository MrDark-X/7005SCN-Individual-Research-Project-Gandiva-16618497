"""Reusable security finding model."""

from dataclasses import asdict, dataclass
from typing import Any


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

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation of the finding."""
        return asdict(self)
