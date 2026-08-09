"""Build a single deduplicated product inventory from scan evidence."""

from typing import Any, Mapping

from gandiva.intelligence.models import ProductInventoryItem


def build_product_inventory(result: Mapping[str, Any]) -> list[ProductInventoryItem]:
    """Normalize service and HTTP fingerprint evidence without repeated lookups."""
    items: dict[tuple[str, int | None, str, str, str], ProductInventoryItem] = {}
    services = result.get("services", [])
    for service in services if isinstance(services, list) else []:
        if not isinstance(service, Mapping) or not str(service.get("product", "")).strip():
            continue
        item = ProductInventoryItem(
            target=str(service.get("target_address") or service.get("hostname") or result.get("scan_target") or ""),
            port=_port(service.get("port_number")), protocol=str(service.get("protocol") or "tcp"),
            product=str(service.get("product", "")).strip(), version=str(service.get("version", "")).strip(),
            cpe=str(service.get("cpe", "")).strip(), confidence="high", evidence_sources=("nmap",),
        )
        items[item.key()] = item
    fingerprints = result.get("technology_fingerprints", [])
    for fingerprint in fingerprints if isinstance(fingerprints, list) else []:
        if not isinstance(fingerprint, Mapping) or not str(fingerprint.get("product", "")).strip():
            continue
        item = ProductInventoryItem(
            target=str(fingerprint.get("target") or result.get("scan_target") or ""),
            port=_port(fingerprint.get("port")), protocol="http",
            product=str(fingerprint.get("product", "")).strip(), version=str(fingerprint.get("version", "")).strip(),
            cpe=str(fingerprint.get("cpe", "")).strip(), confidence=str(fingerprint.get("confidence") or "medium"),
            evidence_sources=tuple(str(value) for value in fingerprint.get("evidence_sources", ()) if value),
        )
        items.setdefault(item.key(), item)
    return list(items.values())


def _port(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
