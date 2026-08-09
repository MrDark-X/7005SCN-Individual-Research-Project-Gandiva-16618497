"""Normalized technology and offline intelligence models."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class TechnologyFingerprint:
    product: str
    version: str = ""
    cpe: str = ""
    confidence: str = "medium"
    evidence_sources: tuple[str, ...] = ()
    category: str = ""
    target: str = ""
    port: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class IntelligenceRecord:
    reference_id: str
    product: str
    version: str
    severity: str
    cpe: str = ""
    summary: str = ""


@dataclass(frozen=True, slots=True)
class IntelligenceMatch:
    status: str
    confidence: str
    fingerprint: TechnologyFingerprint
    reference_id: str = ""
    severity: str = "informational"
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        return result
