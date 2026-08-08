"""Structured evidence from bounded service-configuration checks."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class NetworkCheckEvidence:
    """Non-sensitive result of one safe, non-destructive network check."""

    target: str
    port: int
    protocol: str
    check_type: str
    reachable: bool | None = None
    authenticated: bool | None = None
    anonymous_access: bool | None = None
    capability_confirmed: bool | None = None
    response_summary: str = ""
    error: str | None = None
    confidence: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serialisable, non-sensitive evidence."""
        return asdict(self)
