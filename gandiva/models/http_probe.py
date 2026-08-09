"""Safe, signature-only evidence from curated HTTP endpoint probes."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class EndpointProbeEvidence:
    """Describe one bounded endpoint result without retaining its response body."""

    target: str
    url: str
    path: str
    port: int
    scheme: str
    status_code: int | None
    content_type: str
    content_length: int | None
    probe_type: str
    signature: str
    exposure_category: str
    sensitive_content_present: bool
    truncated: bool
    error: str | None = None
    severity_hint: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serialisable, body-free evidence."""
        return asdict(self)
