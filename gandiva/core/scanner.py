"""Milestone 1 Nmap discovery orchestration."""

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any

from gandiva.core.target import validate_target
from gandiva.integrations.nmap_parser import parse_nmap_xml
from gandiva.integrations.nmap_runner import NmapRunner

LOGGER = logging.getLogger(__name__)


def discover_target(
    target: str,
    *,
    timeout: float = 300.0,
    output_dir: Path = Path("outputs/nmap"),
) -> dict[str, Any]:
    """Run Nmap discovery, persist raw/parsed results, and return parsed data."""
    validated = validate_target(target)
    xml_text = NmapRunner(timeout=timeout).run(validated.hostname)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", validated.hostname)
    xml_path = output_dir / f"{safe_target}_{timestamp}.xml"
    json_path = output_dir / f"{safe_target}_{timestamp}.json"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        xml_path.write_text(xml_text, encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied while saving scan output in {output_dir}."
        ) from exc
    except OSError as exc:
        raise OSError(f"Could not save scan output in {output_dir}: {exc}") from exc

    parsed = parse_nmap_xml(xml_text)
    result: dict[str, Any] = {
        "input_target": validated.original,
        "scan_target": validated.hostname,
        "target_type": validated.target_type,
        "scanned_at": timestamp,
        **parsed,
        "output_files": {"xml": str(xml_path), "json": str(json_path)},
    }
    try:
        json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied while saving scan output in {output_dir}."
        ) from exc
    except OSError as exc:
        raise OSError(f"Could not save scan output in {output_dir}: {exc}") from exc
    LOGGER.info("Saved raw XML to %s and parsed JSON to %s", xml_path, json_path)
    return result
