"""Normalised CSV export for findings and correlations."""

import csv
from io import StringIO
import json
from typing import Any, Mapping

from gandiva.reporting.common import records, text

COLUMNS = ("record_type", "id", "title", "target", "port", "protocol", "severity", "confidence", "source_or_sources", "description", "evidence", "recommendation")


def render_csv(result: Mapping[str, Any]) -> str:
    """Render findings and correlations as safely quoted tabular records."""
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for item in records(result, "findings"):
        writer.writerow(_row("finding", item))
    for item in records(result, "correlations"):
        writer.writerow(_row("correlation", item))
    return output.getvalue()


def _row(record_type: str, item: Mapping[str, Any]) -> dict[str, str]:
    is_correlation = record_type == "correlation"
    source = item.get("sources") if is_correlation else item.get("source")
    return {
        "record_type": record_type,
        "id": text(item.get("correlation_id" if is_correlation else "finding_id")),
        "title": text(item.get("title")), "target": text(item.get("target")),
        "port": text(item.get("port")), "protocol": text(item.get("protocol")),
        "severity": text(item.get("severity")), "confidence": text(item.get("confidence")),
        "source_or_sources": _flatten(source), "description": text(item.get("description")),
        "evidence": _flatten(item.get("evidence")), "recommendation": text(item.get("recommendation")),
    }


def _flatten(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            if isinstance(item, Mapping):
                parts.append(" / ".join(filter(None, (text(item.get("source")), text(item.get("finding_id")), text(item.get("summary"))))))
            else:
                parts.append(text(item))
        return "; ".join(filter(None, parts))
    if isinstance(value, Mapping):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text(value)
