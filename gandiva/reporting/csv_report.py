"""Normalised CSV export for findings and correlations."""

import csv
from io import StringIO
import json
from typing import Any, Mapping

from gandiva.reporting.common import records, text
from gandiva.utils.redaction import redact_sensitive

COLUMNS = ("record_type", "id", "title", "target", "port", "protocol", "severity", "confidence", "source_or_sources", "description", "evidence", "recommendation", "finding_class", "validation_state", "target_scope", "priority", "cvss_score", "cvss_vector", "match_status", "exploitability_status", "cwe_ids", "public_exploit_available", "exploitdb_ids", "cisa_kev", "epss_score", "epss_percentile", "references")


def render_csv(result: Mapping[str, Any]) -> str:
    """Render findings and correlations as safely quoted tabular records."""
    result = redact_sensitive(result)
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for item in records(result, "findings"):
        writer.writerow(_row("finding", item))
    for item in records(result, "vulnerabilities"):
        writer.writerow(_row("vulnerability", item))
    for item in records(result, "correlations"):
        writer.writerow(_row("correlation", item))
    return output.getvalue()


def _row(record_type: str, item: Mapping[str, Any]) -> dict[str, str]:
    is_correlation = record_type == "correlation"
    is_vulnerability = record_type == "vulnerability"
    source = item.get("sources") if is_correlation else item.get("source")
    return {
        "record_type": record_type,
        "id": text(item.get("correlation_id" if is_correlation else "cve_id" if is_vulnerability else "finding_id")),
        "title": text(item.get("title")), "target": text(item.get("target")),
        "port": text(item.get("port")), "protocol": text(item.get("protocol")),
        "severity": text(item.get("cvss_severity") if is_vulnerability else item.get("severity")),
        "confidence": text(item.get("match_confidence") if is_vulnerability else item.get("confidence")),
        "source_or_sources": _flatten(source), "description": text(item.get("description")),
        "evidence": _flatten(item.get("evidence")), "recommendation": text(item.get("remediation") if is_vulnerability else item.get("recommendation")),
        "finding_class": text(item.get("finding_class")), "validation_state": text(item.get("validation_state")),
        "target_scope": text(item.get("target_scope")), "priority": text(item.get("priority")),
        "cvss_score": text(item.get("cvss_score")), "match_status": text(item.get("match_status")),
        "exploitability_status": text(item.get("exploitability_status")),
        "cvss_vector": text(item.get("cvss_vector")), "cwe_ids": _flatten(item.get("cwe_ids")),
        "public_exploit_available": text(item.get("public_exploit_available")),
        "exploitdb_ids": _flatten(item.get("exploitdb_ids")), "cisa_kev": text(item.get("cisa_kev")),
        "epss_score": text(item.get("epss_score")), "epss_percentile": text(item.get("epss_percentile")),
        "references": _flatten(item.get("references")),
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
