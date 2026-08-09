"""Parsing of Nmap XML output using the Python standard library."""

import xml.etree.ElementTree as ET
from typing import Any

from gandiva.models.service import DiscoveredService


class NmapParseError(ValueError):
    """Raised when Nmap XML cannot be parsed."""


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Parse Nmap XML into a JSON-serialisable discovery result."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapParseError(f"Invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"Expected an 'nmaprun' root element, found {root.tag!r}.")

    hosts: list[dict[str, Any]] = []
    all_services: list[dict[str, Any]] = []
    for host_element in root.findall("host"):
        status_element = host_element.find("status")
        host_status = (
            status_element.get("state", "unknown")
            if status_element is not None
            else "unknown"
        )
        address = _host_address(host_element)
        hostname_element = host_element.find("./hostnames/hostname")
        hostname = (
            hostname_element.get("name", "") if hostname_element is not None else ""
        )

        services: list[DiscoveredService] = []
        for port_element in host_element.findall("./ports/port"):
            state_element = port_element.find("state")
            service_element = port_element.find("service")
            try:
                port_number = int(port_element.get("portid", "0"))
            except ValueError as exc:
                raise NmapParseError(
                    "Nmap XML contains a non-numeric port number."
                ) from exc
            services.append(
                DiscoveredService(
                    target_address=address,
                    hostname=hostname,
                    host_status=host_status,
                    protocol=port_element.get("protocol", ""),
                    port_number=port_number,
                    port_state=(
                        state_element.get("state", "unknown")
                        if state_element is not None
                        else "unknown"
                    ),
                    service_name=(
                        service_element.get("name", "unknown")
                        if service_element is not None
                        else "unknown"
                    ),
                    product=(
                        service_element.get("product", "")
                        if service_element is not None
                        else ""
                    ),
                    version=(
                        service_element.get("version", "")
                        if service_element is not None
                        else ""
                    ),
                    extra_information=(
                        service_element.get("extrainfo", "")
                        if service_element is not None
                        else ""
                    ),
                    cpe=_service_cpe(service_element),
                )
            )

        service_dicts = [service.to_dict() for service in services]
        hosts.append(
            {
                "target_address": address,
                "hostname": hostname,
                "host_status": host_status,
                "services": service_dicts,
                "os_fingerprint": _os_fingerprint(host_element),
            }
        )
        all_services.extend(service_dicts)

    return {"hosts": hosts, "services": all_services}


def _os_fingerprint(host_element: ET.Element) -> dict[str, Any] | None:
    """Return Nmap's best OS candidate without presenting it as definitive."""
    candidates = host_element.findall("./os/osmatch")
    if not candidates:
        return None
    best = max(candidates, key=lambda item: _accuracy(item.get("accuracy")))
    os_class = best.find("osclass")
    cpe_element = os_class.find("cpe") if os_class is not None else None
    return {
        "name": best.get("name", ""),
        "vendor": os_class.get("vendor", "") if os_class is not None else "",
        "family": os_class.get("osfamily", "") if os_class is not None else "",
        "generation": os_class.get("osgen", "") if os_class is not None else "",
        "accuracy": _accuracy(best.get("accuracy") or (os_class.get("accuracy") if os_class is not None else None)),
        "cpe": (cpe_element.text or "").strip() if cpe_element is not None else "",
    }


def _accuracy(value: str | None) -> int:
    try:
        return max(0, min(100, int(value or 0)))
    except ValueError:
        return 0


def _host_address(host_element: ET.Element) -> str:
    """Select the IPv4 address, falling back to Nmap's first address."""
    addresses = host_element.findall("address")
    for address in addresses:
        if address.get("addrtype") == "ipv4":
            return address.get("addr", "")
    return addresses[0].get("addr", "") if addresses else ""


def _service_cpe(service_element: ET.Element | None) -> str:
    """Return the first service CPE emitted by Nmap, if present."""
    if service_element is None:
        return ""
    cpe = service_element.find("cpe")
    return (cpe.text or "").strip() if cpe is not None else ""
