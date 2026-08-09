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


@dataclass(frozen=True, slots=True)
class ProductInventoryItem:
    """One deduplicated product/version observation eligible for enrichment."""

    target: str
    port: int | None
    protocol: str
    product: str
    version: str = ""
    cpe: str = ""
    confidence: str = "medium"
    evidence_sources: tuple[str, ...] = ()

    def key(self) -> tuple[str, int | None, str, str, str]:
        return (self.target.lower(), self.port, self.product.lower(), self.version.lower(), self.cpe.lower())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class VulnerabilityMatch:
    """Normalized dynamic vulnerability intelligence; never an exploit result."""

    cve_id: str
    title: str
    description: str
    target: str
    port: int | None
    protocol: str
    vendor: str
    product: str
    detected_version: str
    normalized_version: str = ""
    cpe: str = ""
    affected_version_expression: str = ""
    match_status: str = "unknown"
    match_confidence: str = "low"
    cvss_version: str = ""
    cvss_score: float | None = None
    cvss_severity: str = "unknown"
    cvss_vector: str = ""
    cwe_ids: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    public_exploit_available: bool | None = None
    exploitdb_ids: tuple[str, ...] = ()
    exploit_titles: tuple[str, ...] = ()
    cisa_kev: bool | None = None
    kev_date_added: str = ""
    known_ransomware_use: bool | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    exploitability_status: str = "not_tested"
    priority: str = "routine"
    remediation: str = "Review the vendor advisory and apply the supported security update where applicable."
    fixed_version: str = ""
    source_metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ProviderStatus:
    """Transparent availability state for one optional intelligence provider."""

    provider: str
    status: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)
