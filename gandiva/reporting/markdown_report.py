"""Portable Markdown assessment report renderer."""

from typing import Any, Mapping

from gandiva.reporting.common import SEVERITY_ORDER, integer, ordered_findings, recommendations, records, severity_counts, text


def render_markdown(result: Mapping[str, Any]) -> str:
    """Render a GitHub- and appendix-friendly Markdown report."""
    findings, correlations = ordered_findings(result), records(result, "correlations")
    total_f = _count(result, "total_findings", len(findings))
    total_c = _count(result, "total_correlations", len(correlations))
    lines = ["# Project Gandiva", "", "## Integrated Vulnerability Assessment Report", "",
             f"- Target: {_md(result.get('scan_target') or result.get('input_target') or 'Unknown')}",
             f"- Scan timestamp: {_md(result.get('scanned_at') or 'Unavailable')}",
             f"- Report generation timestamp: {_md(result.get('report_generated_at'))}", "",
             "## Executive Summary", "",
             f"The assessment identified {total_f} findings and {total_c} correlated security issues. The highest observed severity was {_highest(result).title()}.", "",
             "## Assessment Scope", "", f"- Services discovered: {len(records(result, 'services'))}",
             f"- HTTP assessment ran: {'Yes' if records(result, 'http_assessments') else 'No'}",
             f"- TLS assessment ran: {'Yes' if records(result, 'tls_assessments') else 'No'}",
             f"- Traffic analysis ran: {'Yes' if records(result, 'traffic_assessments') else 'No'}", "",
             "## Severity Breakdown", "", "| Severity | Count |", "|---|---:|"]
    counts = severity_counts(result)
    lines.extend(f"| {level.title()} | {counts[level]} |" for level in SEVERITY_ORDER)
    lines.extend(["", "## Discovered Services", "", "| Host | Port | Protocol | Service | Product | Version | State |", "|---|---:|---|---|---|---|---|"])
    services = records(result, "services")
    if services:
        for item in services:
            lines.append(_row([item.get("target_address") or item.get("hostname"), item.get("port_number"), item.get("protocol"), item.get("service_name"), item.get("product"), item.get("version"), item.get("port_state")]))
    else:
        lines.append("| No services recorded |  |  |  |  |  |  |")
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.extend(["No findings were recorded.", ""])
    for item in findings:
        lines.extend([f"### {_md(item.get('finding_id'))} — {_md(item.get('title'))}", "",
                      f"- Severity: {_md(item.get('severity'))}", f"- Confidence: {_md(item.get('confidence'))}",
                      f"- Source: {_md(item.get('source'))}", f"- Endpoint: {_md(item.get('target'))}:{_md(item.get('port'))}",
                      f"- Protocol: {_md(item.get('protocol'))}", "", f"Description: {_md(item.get('description'))}", "",
                      f"Evidence: {_md(item.get('evidence'))}", "", f"Recommendation: {_md(item.get('recommendation'))}", ""])
    lines.extend(["## Correlated Findings", "", "Correlations combine multiple pieces of evidence and remain distinct from raw findings.", ""])
    if not correlations:
        lines.extend(["No correlations were produced.", ""])
    for item in correlations:
        lines.extend([f"### {_md(item.get('correlation_id'))} — {_md(item.get('title'))}", "",
                      f"- Severity: {_md(item.get('severity'))}", f"- Confidence: {_md(item.get('confidence'))}",
                      f"- Endpoint: {_md(item.get('target'))}:{_md(item.get('port'))}", f"- Sources: {_md(_join(item.get('sources')))}",
                      f"- Related findings: {_md(_join(item.get('related_finding_ids')))}", "",
                      f"Correlation reason: {_md(item.get('correlation_reason'))}", "", "Evidence:"])
        evidence = item.get("evidence", [])
        if isinstance(evidence, list):
            for entry in evidence:
                if isinstance(entry, Mapping):
                    lines.append(f"- {_md(entry.get('source'))} / {_md(entry.get('finding_id'))}: {_md(entry.get('summary'))}")
        lines.extend(["", f"Recommendation: {_md(item.get('recommendation'))}", ""])
    lines.extend(_assessment_tables(result))
    lines.extend(["## Recommendations Summary", ""])
    recs = recommendations(result)
    lines.extend([*(f"- {_md(item)}" for item in recs)] if recs else ["No recommendations were recorded."])
    lines.extend(["", "## Methodology and Limitations", "",
                  "Gandiva combines active service discovery, HTTP/TLS assessment, passive traffic analysis, and evidence correlation.", "",
                  "- Results represent the observed assessment state.", "- Version detection does not by itself prove vulnerability.",
                  "- Passive findings depend on captured traffic.", "- Correlation reduces manual interpretation but does not eliminate false positives.",
                  "- No exploitation was performed.", ""])
    return "\n".join(lines)


def _assessment_tables(result: Mapping[str, Any]) -> list[str]:
    lines = ["## TLS Assessment", "", "| Host | Port | Trusted | Hostname Match | TLS Version | Cipher | Expiry |", "|---|---:|---|---|---|---|---|"]
    tls = records(result, "tls_assessments")
    lines.extend(_row([i.get("hostname") or i.get("target"), i.get("port"), i.get("certificate_trusted"), i.get("hostname_matches"), i.get("negotiated_tls_version"), i.get("negotiated_cipher"), i.get("certificate_not_after")]) for i in tls)
    if not tls:
        lines.append("| No TLS data recorded |  |  |  |  |  |  |")
    lines.extend(["", "## Passive Traffic Assessment", "", "| Protocol | Source | Destination | Evidence Type | TLS Version |", "|---|---|---|---|---|"])
    traffic = records(result, "traffic_assessments")
    lines.extend(_row([i.get("application_protocol") or i.get("transport_protocol"), f"{text(i.get('src_ip'))}:{text(i.get('src_port'))}", f"{text(i.get('dst_ip'))}:{text(i.get('dst_port'))}", i.get("evidence_type"), i.get("tls_version")]) for i in traffic)
    if not traffic:
        lines.append("| No traffic data recorded |  |  |  |  |")
    lines.append("")
    return lines


def _md(value: Any) -> str:
    return text(value).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("\r", " ").replace("\n", " ")


def _row(values: list[Any]) -> str:
    return "| " + " | ".join(_md(value) for value in values) + " |"


def _join(value: Any) -> str:
    return ", ".join(text(item) for item in value) if isinstance(value, (list, tuple)) else text(value)


def _count(result: Mapping[str, Any], key: str, fallback: int) -> int:
    summary = result.get("summary", {})
    return integer(summary.get(key)) if isinstance(summary, Mapping) and key in summary else fallback


def _highest(result: Mapping[str, Any]) -> str:
    first, second = severity_counts(result), severity_counts(result, True)
    return next((level for level in SEVERITY_ORDER if first[level] or second[level]), "informational")
