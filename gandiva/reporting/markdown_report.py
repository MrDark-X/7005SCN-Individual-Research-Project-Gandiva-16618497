"""Portable Markdown assessment report renderer."""

from typing import Any, Mapping

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION
from gandiva.reporting.common import SEVERITY_ORDER, integer, ordered_findings, recommendations, records, severity_counts, text
from gandiva.utils.redaction import redact_sensitive


def render_markdown(result: Mapping[str, Any]) -> str:
    """Render a GitHub- and appendix-friendly Markdown report."""
    result = redact_sensitive(result)
    findings, vulnerabilities, correlations = ordered_findings(result), records(result, "vulnerabilities"), records(result, "correlations")
    total_f = _count(result, "total_findings", len(findings))
    total_c = _count(result, "total_correlations", len(correlations))
    total_v = _count(result, "total_vulnerabilities", len(vulnerabilities))
    lines = ["# Project Gandiva", "", f"Developed by {AUTHOR}", "",
             "## Integrated Vulnerability Assessment Report", "",
             f"- Target: {_md(result.get('scan_target') or result.get('input_target') or 'Unknown')}",
             f"- Assessment UUID: {_md(result.get('assessment_uuid') or 'Unavailable')}",
             f"- Started: {_md(result.get('started_at') or result.get('scanned_at') or 'Unavailable')}",
             f"- Completed: {_md(result.get('completed_at') or 'Unavailable')}",
             f"- Elapsed: {_md(result.get('elapsed_seconds') if result.get('elapsed_seconds') is not None else 'Unknown')} seconds",
             f"- Scan timestamp: {_md(result.get('scanned_at') or 'Unavailable')}",
             f"- Report generation timestamp: {_md(result.get('report_generated_at'))}", "",
             "## Executive Summary", "",
             f"The assessment identified {total_f} detection findings, {total_v} known-vulnerability matches, and {total_c} correlated security issues. The highest observed severity was {_highest(result).title()}.", "",
             "## Assessment Scope", "", f"- Services discovered: {len(records(result, 'services'))}",
             f"- HTTP assessment ran: {'Yes' if records(result, 'http_assessments') else 'No'}",
             f"- TLS assessment ran: {'Yes' if records(result, 'tls_assessments') else 'No'}",
             f"- Traffic analysis: {_md((result.get('traffic_status') or {}).get('status_label') or 'Not requested')}",
             f"- Traffic source: {_md((result.get('traffic_status') or {}).get('traffic_source') or 'None')}", "",
             "## Exposure Context", "", f"- Target scope: {_md(result.get('target_scope') or 'unknown')}",
             f"- Internet exposure: {_md(result.get('internet_exposure') or 'unknown')}",
             "- Address scope does not prove Internet exposure.", "",
             "## Vulnerability Intelligence Providers", "",
             *_provider_lines(result), "",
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
    lines.extend(["", "## Detection Findings", ""])
    if not findings:
        lines.extend(["No findings were recorded.", ""])
    for item in findings:
        lines.extend([f"### {_md(item.get('finding_id'))} — {_md(item.get('title'))}", "",
                      f"- Severity: {_md(item.get('severity'))}", f"- Class: {_md(item.get('finding_class'))}",
                      f"- Validation: {_md(item.get('validation_state'))}", f"- Scope: {_md(item.get('target_scope'))}",
                      f"- Internet exposure: {_md(item.get('internet_exposure'))}", f"- Confidence: {_md(item.get('confidence'))}",
                      f"- Source: {_md(item.get('source'))}", f"- Endpoint: {_md(item.get('target'))}:{_md(item.get('port'))}",
                      f"- Protocol: {_md(item.get('protocol'))}", "", f"Description: {_md(item.get('description'))}", "",
                      f"Evidence: {_md(item.get('evidence'))}", "", f"Recommendation: {_md(item.get('recommendation'))}", ""])
    lines.extend(["## Known Vulnerabilities", ""])
    if not vulnerabilities:
        lines.extend(["No known-vulnerability matches were recorded.", ""])
    for item in vulnerabilities:
        lines.extend([f"### {_md(item.get('cve_id'))} — {_md(item.get('title'))}", "",
                      f"- Affected service: {_md(item.get('target'))}:{_md(item.get('port'))}",
                      f"- Product / detected version: {_md(item.get('product'))} {_md(item.get('detected_version'))}",
                      f"- Version match: {_md(item.get('match_status'))} ({_md(item.get('match_confidence'))})",
                      f"- CVSS: {_md(item.get('cvss_score'))} {_md(item.get('cvss_severity'))}",
                      f"- CVSS vector: {_md(item.get('cvss_vector'))}", f"- Priority: {_md(item.get('priority'))}",
                      f"- Public exploit: {_md(item.get('public_exploit_available'))}", f"- CISA KEV: {_md(item.get('cisa_kev'))}",
                      f"- Exploit-DB references: {_md(_join(item.get('exploitdb_ids')))}",
                      f"- EPSS score / percentile: {_md(item.get('epss_score'))} / {_md(item.get('epss_percentile'))}",
                      f"- Exploitability: {_md(item.get('exploitability_status'))}", f"- CWE: {_md(_join(item.get('cwe_ids')))}",
                      f"- Affected range: {_md(item.get('affected_version_expression'))}",
                      f"- References: {_md(_join(item.get('references')))}", "",
                      f"Description: {_md(item.get('description'))}", "", f"Recommendation: {_md(item.get('remediation'))}", ""])
    lines.extend(["## Correlated Findings", "", "Correlations combine multiple pieces of evidence and remain distinct from raw findings.", ""])
    if not correlations:
        lines.extend(["No correlations were produced.", ""])
    for item in correlations:
        lines.extend([f"### {_md(item.get('correlation_id'))} — {_md(item.get('title'))}", "",
                      f"- Severity: {_md(item.get('severity'))}", f"- Priority: {_md(item.get('priority'))}", f"- Confidence: {_md(item.get('confidence'))}",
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
                  "- No exploitation was performed.", "", "---", "",
                  f"Project Gandiva {PROJECT_VERSION} · Developed by {AUTHOR} · Detection Matrix v{DETECTION_MATRIX_VERSION}", ""])
    return "\n".join(lines)


def _assessment_tables(result: Mapping[str, Any]) -> list[str]:
    lines = ["## TLS Assessment", "", "| Host | Port | Trusted | Hostname Match | TLS Version | Cipher | Expiry |", "|---|---:|---|---|---|---|---|"]
    tls = records(result, "tls_assessments")
    lines.extend(_row([i.get("hostname") or i.get("target"), i.get("port"), i.get("certificate_trusted"), i.get("hostname_matches"), i.get("negotiated_tls_version"), i.get("negotiated_cipher"), i.get("certificate_not_after")]) for i in tls)
    if not tls:
        lines.append("| No TLS data recorded |  |  |  |  |  |  |")
    lines.extend(["", "## Passive Traffic Assessment", ""])
    status = result.get("traffic_status", {})
    def value(key: str, fallback: Any = "Unknown") -> Any:
        item = status.get(key) if isinstance(status, Mapping) else None
        return fallback if item is None or item == "" else item
    duration = value("capture_duration_seconds", "Not applicable")
    duration = f"{duration:.1f} s" if isinstance(duration, (int, float)) else duration
    protocols = _join(value("observed_protocols", [])) or "None observed"
    lines.extend([
        f"- Status: {_md(value('status_label', 'Not requested'))}",
        f"- Source: {_md(value('traffic_source', 'None'))}",
        f"- Interface: {_md(value('capture_interface', 'Not applicable'))}",
        f"- Capture duration: {_md(duration)}", f"- Packets captured: {_md(value('packets_captured'))}",
        f"- Packets analyzed: {_md(value('packets_analyzed'))}", f"- Observed protocols: {_md(protocols)}",
        f"- Traffic findings: {_md(value('traffic_finding_count', 0))}",
        f"- Traffic correlations: {_md(value('traffic_correlation_count', 0))}",
        f"- Result: {_md(value('result'))}", "",
        "| Protocol | Source | Destination | Evidence Type | TLS Version |", "|---|---|---|---|---|",
    ])
    traffic = records(result, "traffic_assessments")
    lines.extend(_row([i.get("application_protocol") or i.get("transport_protocol"), f"{text(i.get('src_ip'))}:{text(i.get('src_port'))}", f"{text(i.get('dst_ip'))}:{text(i.get('dst_port'))}", i.get("evidence_type"), i.get("tls_version")]) for i in traffic)
    if not traffic:
        lines.append("| No packet evidence retained |  |  |  |  |")
    traffic_findings = [item for item in records(result, "findings")
                        if str(item.get("finding_id", "")).startswith("GDV-TRF-")]
    traffic_correlations = [item for item in records(result, "correlations")
                            if any(str(value).lower() in {"tshark", "traffic"}
                                   for value in item.get("sources", []) if value is not None)]
    lines.extend(["", "### Traffic Findings and Correlations", "", "| Type | ID | Title | Severity |", "|---|---|---|---|"])
    lines.extend(_row(["Traffic finding", item.get("finding_id"), item.get("title"), item.get("severity")]) for item in traffic_findings)
    lines.extend(_row(["Traffic correlation", item.get("correlation_id"), item.get("title"), item.get("severity")]) for item in traffic_correlations)
    if not traffic_findings and not traffic_correlations:
        lines.append("| No passive security findings were produced |  |  |  |")
    lines.append("")
    return lines


def _provider_lines(result: Mapping[str, Any]) -> list[str]:
    statuses = result.get("intelligence_status", {})
    statuses = statuses if isinstance(statuses, Mapping) else {}
    lines = []
    for key, label in (("nvd", "NVD"), ("cisa_kev", "CISA KEV"),
                       ("searchsploit", "SearchSploit"), ("epss", "EPSS")):
        item = statuses.get(key, {})
        state = text(item.get("status")) if isinstance(item, Mapping) else "unknown"
        display = {"available": "Queried / available" if key == "nvd" else "Available",
                   "disabled": "Disabled", "not_assessed": "Not queried",
                   "unavailable": "Unavailable", "error": "Unavailable",
                   "rate_limited": "Unavailable (rate limited)"}.get(
                       state, state.replace("_", " ").title() or "Unknown")
        lines.append(f"- {label}: {_md(display)}")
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
    vulnerability = result.get("summary", {}).get("vulnerabilities_by_severity", {})
    return next((level for level in SEVERITY_ORDER if first[level] or second[level] or
                 (isinstance(vulnerability, Mapping) and vulnerability.get(level))), "informational")
