"""Data models for services discovered by Nmap."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class DiscoveredService:
    """A network service reported by an Nmap service/version scan."""

    target_address: str
    hostname: str
    host_status: str
    protocol: str
    port_number: int
    port_state: str
    service_name: str
    product: str
    version: str
    extra_information: str
    cpe: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation of this service."""
        result = asdict(self)
        if not self.cpe:
            result.pop("cpe")
        return result
