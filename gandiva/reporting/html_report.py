"""Standalone, escaped HTML report renderer."""

from html import escape
from pathlib import Path
from typing import Any, Mapping

from gandiva.reporting.common import SEVERITY_ORDER, integer, ordered_findings, recommendations, records, severity_counts, text

_TEMPLATE_DIR = Path(__file__).with_name("templates")


def render_html(result: Mapping[str, Any]) -> str:
    """Render an offline standalone report from structured assessment data."""
    template = (_TEMPLATE_DIR / "report.html").read_text(encoding="utf-8")
    css = (_TEMPLATE_DIR / "styles.css").read_text(encoding="utf-8")
    target = _e(result.get("scan_target") or result.get("input_target") or "Unknown")
    findings = ordered_findings(result)
    correlations = records(result, "correlations")
    total_findings = _summary_count(result, "total_findings", len(findings))
    total_correlations = _summary_count(result, "total_correlations", len(correlations))
    highest = _highest(result)
    narrative = (f"The assessment identified {total_findings} findings and {total_correlations} "
                 f"correlated security issues. The highest observed severity was {highest.title()}.")
    body = "".join((
        _cover(result, target),
        _section("Executive Summary", f"<p>{escape(narrative)}</p>"),
        _scope(result, target), _severity(result), _services(result),
        _findings(findings), _correlations(correlations), _http(result),
        _tls(result), _traffic(result), _recommendations(result), _methodology(),
    ))
    return template.replace("{{CSS}}", css).replace("{{TITLE}}", f"Gandiva report — {target}").replace("{{BODY}}", body)


def _cover(result: Mapping[str, Any], target: str) -> str:
    return ("<header class=\"cover\"><p class=\"eyebrow\">Project Gandiva</p>"
            "<h1>Integrated Vulnerability Assessment Report</h1>"
            f"<dl><dt>Target</dt><dd>{target}</dd><dt>Scan timestamp</dt><dd>{_e(result.get('scanned_at') or 'Unavailable')}</dd>"
            f"<dt>Report generated</dt><dd>{_e(result.get('report_generated_at'))}</dd>"
            f"<dt>Detection matrix</dt><dd>v{_e(result.get('detection_matrix_version') or '1.5')}</dd></dl></header>")


def _scope(result: Mapping[str, Any], target: str) -> str:
    hosts = records(result, "hosts")
    statuses = ", ".join(filter(None, (text(item.get("host_status")) for item in hosts))) or "Unavailable"
    traffic_source = result.get("traffic_source")
    source = "Not requested"
    if isinstance(traffic_source, Mapping):
        source = text(traffic_source.get("source_file") or traffic_source.get("capture_file") or traffic_source.get("mode")) or "Requested"
    rows = [("Target", target), ("Host status", statuses), ("Services discovered", str(len(records(result, "services")))),
            ("HTTP assessment", _ran(result, "http_assessments")), ("TLS assessment", _ran(result, "tls_assessments")),
            ("Traffic analysis", _ran(result, "traffic_assessments")), ("Traffic source", source)]
    return _section("Assessment Scope", "<dl class=\"scope\">" + "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in rows) + "</dl>")


def _severity(result: Mapping[str, Any]) -> str:
    counts = severity_counts(result)
    cards = "".join(f'<div class="severity-card severity-{level}"><span>{level.title()}</span><strong>{counts[level]}</strong></div>' for level in SEVERITY_ORDER)
    return _section("Severity Summary", f'<div class="severity-grid">{cards}</div>')


def _services(result: Mapping[str, Any]) -> str:
    rows = []
    services = records(result, "services")
    if not services:
        for host in records(result, "hosts"):
            nested = host.get("services", [])
            if isinstance(nested, list):
                services.extend(item for item in nested if isinstance(item, Mapping))
    for item in services:
        rows.append([item.get("target_address") or item.get("hostname"), item.get("port_number"), item.get("protocol"),
                     item.get("service_name"), item.get("product"), item.get("version"), item.get("port_state")])
    return _section("Discovered Services", _table(["Host", "Port", "Protocol", "Service", "Product", "Version", "State"], rows))


def _findings(items: list[Mapping[str, Any]]) -> str:
    if not items:
        return _section("Findings", "<p>No findings were recorded.</p>")
    chunks = []
    for severity in SEVERITY_ORDER:
        group = [item for item in items if text(item.get("severity")).lower() == severity]
        if group:
            chunks.append(f'<h3 class="severity-heading severity-{severity}">{severity.title()}</h3>')
            chunks.extend(_finding_card(item) for item in group)
    return _section("Findings", "".join(chunks))


def _finding_card(item: Mapping[str, Any]) -> str:
    severity = text(item.get("severity")).lower()
    details = [("Confidence", item.get("confidence")), ("Source", item.get("source")), ("Target", item.get("target")),
               ("Port", item.get("port")), ("Protocol", item.get("protocol"))]
    return (f'<article class="record"><h4>{_e(item.get("finding_id"))} — {_e(item.get("title"))} '
            f'<span class="badge severity-{_e(severity)}">{_e(severity)}</span></h4>'
            f'<dl>{"".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in details)}</dl>'
            f'<p><strong>Description:</strong> {_e(item.get("description"))}</p><p><strong>Evidence:</strong> {_e(item.get("evidence"))}</p>'
            f'<p><strong>Recommendation:</strong> {_e(item.get("recommendation"))}</p></article>')


def _correlations(items: list[Mapping[str, Any]]) -> str:
    intro = "<p>Correlations combine multiple related pieces of assessment evidence; they remain distinct from raw findings.</p>"
    if not items:
        return _section("Correlated Findings", intro + "<p>No correlations were produced.</p>", "correlation-section")
    cards = []
    for item in items:
        evidence = item.get("evidence", [])
        evidence_rows = []
        if isinstance(evidence, list):
            for entry in evidence:
                if isinstance(entry, Mapping):
                    evidence_rows.append(f"<li><strong>{_e(entry.get('source'))} / {_e(entry.get('finding_id'))}:</strong> {_e(entry.get('summary'))}</li>")
        sources = item.get("sources", [])
        related = item.get("related_finding_ids", [])
        cards.append(f'<article class="record correlation"><h4>{_e(item.get("correlation_id"))} — {_e(item.get("title"))}</h4>'
                     f'<p><span class="badge severity-{_e(item.get("severity"))}">{_e(item.get("severity"))}</span> '
                     f'Confidence: {_e(item.get("confidence"))}</p><p><strong>Endpoint:</strong> {_e(item.get("target"))}:{_e(item.get("port"))}</p>'
                     f'<p><strong>Sources:</strong> {_e(_join(sources))}</p><p><strong>Reason:</strong> {_e(item.get("correlation_reason"))}</p>'
                     f'<ul>{"".join(evidence_rows)}</ul><p><strong>Related findings:</strong> {_e(_join(related))}</p>'
                     f'<p><strong>Recommendation:</strong> {_e(item.get("recommendation"))}</p></article>')
    return _section("Correlated Findings", intro + "".join(cards), "correlation-section")


def _http(result: Mapping[str, Any]) -> str:
    rows = [[item.get("url"), item.get("status_code"), item.get("final_url"), item.get("content_type"),
             item.get("response_length"), item.get("tls_verification_bypassed")] for item in records(result, "http_assessments")]
    return _section("HTTP Assessment", _table(["URL", "Status", "Final URL", "Content Type", "Response Size", "TLS Bypassed"], rows))


def _tls(result: Mapping[str, Any]) -> str:
    rows = [[item.get("hostname") or item.get("target"), item.get("port"), item.get("certificate_trusted"),
             item.get("hostname_matches"), item.get("negotiated_tls_version"), item.get("negotiated_cipher"),
             item.get("certificate_subject"), item.get("certificate_issuer"), item.get("certificate_not_after"),
             item.get("certificate_days_remaining"), _join(item.get("supported_tls_versions"))] for item in records(result, "tls_assessments")]
    return _section("TLS Assessment", _table(["Host", "Port", "Trusted", "Hostname Match", "TLS Version", "Cipher", "Subject", "Issuer", "Expiry", "Days Remaining", "Supported Versions"], rows))


def _traffic(result: Mapping[str, Any]) -> str:
    rows = [[item.get("source_file"), item.get("application_protocol") or item.get("transport_protocol"),
             item.get("src_ip"), item.get("src_port"), item.get("dst_ip"), item.get("dst_port"),
             item.get("evidence_type"), item.get("tls_version"), item.get("username_present"), item.get("password_present")]
            for item in records(result, "traffic_assessments")]
    content = _table(["Source", "Protocol", "Source IP", "Source Port", "Destination IP", "Destination Port", "Evidence Type", "TLS Version", "Username Present", "Password Present"], rows)
    return _section("Passive Traffic Assessment", content)


def _recommendations(result: Mapping[str, Any]) -> str:
    items = recommendations(result)
    return _section("Recommendations Summary", "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in items) + "</ul>" if items else "<p>No recommendations were recorded.</p>")


def _methodology() -> str:
    return _section("Methodology and Limitations", "<p>Gandiva combines active service discovery, HTTP/TLS assessment, passive traffic analysis, and evidence correlation.</p><ul><li>Results represent the observed assessment state.</li><li>Version detection does not by itself prove vulnerability.</li><li>Passive findings depend on captured traffic.</li><li>Correlation reduces manual interpretation but does not eliminate false positives.</li><li>No exploitation was performed.</li></ul>")


def _section(title: str, content: str, class_name: str = "") -> str:
    return f'<section class="{class_name}"><h2>{escape(title)}</h2>{content}</section>'


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "<p>No data was recorded.</p>"
    head = "".join(f"<th scope=\"col\">{escape(item)}</th>" for item in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(value)}</td>" for value in row) + "</tr>" for row in rows)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _e(value: Any) -> str:
    return escape(text(value), quote=True)


def _join(value: Any) -> str:
    return ", ".join(text(item) for item in value) if isinstance(value, (list, tuple)) else text(value)


def _ran(result: Mapping[str, Any], key: str) -> str:
    return "Yes" if records(result, key) else "No"


def _summary_count(result: Mapping[str, Any], key: str, fallback: int) -> int:
    summary = result.get("summary", {})
    return integer(summary.get(key)) if isinstance(summary, Mapping) and key in summary else fallback


def _highest(result: Mapping[str, Any]) -> str:
    finding_counts, correlation_counts = severity_counts(result), severity_counts(result, True)
    for severity in SEVERITY_ORDER:
        if finding_counts[severity] or correlation_counts[severity]:
            return severity
    return "informational"
