"""Standalone, escaped HTML report renderer."""

from html import escape
from pathlib import Path
from typing import Any, Mapping

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION
from gandiva.reporting.common import SEVERITY_ORDER, integer, ordered_findings, recommendations, records, severity_counts, text
from gandiva.utils.redaction import redact_sensitive

_TEMPLATE_DIR = Path(__file__).with_name("templates")


def render_html(result: Mapping[str, Any]) -> str:
    """Render an offline standalone report from structured assessment data."""
    result = redact_sensitive(result)
    template = (_TEMPLATE_DIR / "report.html").read_text(encoding="utf-8")
    css = (_TEMPLATE_DIR / "styles.css").read_text(encoding="utf-8")
    target = _e(result.get("scan_target") or result.get("input_target") or "Unknown")
    findings = ordered_findings(result)
    correlations = records(result, "correlations")
    vulnerabilities = records(result, "vulnerabilities")
    total_findings = _summary_count(result, "total_findings", len(findings))
    total_correlations = _summary_count(result, "total_correlations", len(correlations))
    total_vulnerabilities = _summary_count(result, "total_vulnerabilities", len(vulnerabilities))
    highest = _highest(result)
    narrative = (f"The assessment identified {total_findings} detection findings, "
                 f"{total_vulnerabilities} known-vulnerability matches, and {total_correlations} "
                 f"correlated security issues. The highest observed severity was {highest.title()}.")
    body = "".join((
        _cover(result, target),
        _section("Executive Summary", f"<p>{escape(narrative)}</p>"),
        _scope(result, target), _exposure(result), _providers(result), _severity(result), _services(result),
        _findings(findings), _vulnerabilities(vulnerabilities), _correlations(correlations), _http(result),
        _tls(result), _traffic(result), _recommendations(result), _methodology(),
        (f'<footer class="report-footer"><strong>Project Gandiva {escape(PROJECT_VERSION)}</strong><br>'
         f'Developed by {escape(AUTHOR)}<br>Detection Matrix v{escape(DETECTION_MATRIX_VERSION)}</footer>'),
    ))
    return template.replace("{{CSS}}", css).replace("{{TITLE}}", f"Gandiva report — {target}").replace("{{BODY}}", body)


def _cover(result: Mapping[str, Any], target: str) -> str:
    return ("<header class=\"cover\"><p class=\"eyebrow\">Project Gandiva</p>"
            "<h1>Integrated Vulnerability Assessment Report</h1>"
            f"<dl><dt>Target</dt><dd>{target}</dd><dt>Scan timestamp</dt><dd>{_e(result.get('scanned_at') or 'Unavailable')}</dd>"
            f"<dt>Assessment UUID</dt><dd>{_e(result.get('assessment_uuid') or 'Unavailable')}</dd>"
            f"<dt>Started</dt><dd>{_e(result.get('started_at') or result.get('scanned_at') or 'Unavailable')}</dd>"
            f"<dt>Completed</dt><dd>{_e(result.get('completed_at') or 'Unavailable')}</dd>"
            f"<dt>Elapsed</dt><dd>{_e(result.get('elapsed_seconds') if result.get('elapsed_seconds') is not None else 'Unknown')} seconds</dd>"
            f"<dt>Report generated</dt><dd>{_e(result.get('report_generated_at'))}</dd>"
            f"<dt>Detection matrix</dt><dd>v{_e(result.get('detection_matrix_version') or '1.5')}</dd></dl></header>")


def _scope(result: Mapping[str, Any], target: str) -> str:
    hosts = records(result, "hosts")
    statuses = ", ".join(filter(None, (text(item.get("host_status")) for item in hosts))) or "Unavailable"
    traffic = result.get("traffic_status", {})
    source = text(traffic.get("traffic_source")) if isinstance(traffic, Mapping) else "None"
    status = text(traffic.get("status_label")) if isinstance(traffic, Mapping) else "Not requested"
    rows = [("Target", target), ("Host status", statuses), ("Services discovered", str(len(records(result, "services")))),
            ("HTTP assessment", _ran(result, "http_assessments")), ("TLS assessment", _ran(result, "tls_assessments")),
            ("Traffic analysis", status or "Not requested"), ("Traffic source", source or "None")]
    return _section("Assessment Scope", "<dl class=\"scope\">" + "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in rows) + "</dl>")


def _exposure(result: Mapping[str, Any]) -> str:
    rows = [("Target scope", result.get("target_scope") or "unknown"),
            ("Internet exposure", result.get("internet_exposure") or "unknown")]
    return _section("Exposure Context", "<dl class=\"scope\">" + "".join(
        f"<dt>{_e(key)}</dt><dd>{_e(value)}</dd>" for key, value in rows) + "</dl>"
        "<p>Address scope describes routing context; it does not prove Internet exposure.</p>")


def _providers(result: Mapping[str, Any]) -> str:
    statuses = result.get("intelligence_status", {})
    statuses = statuses if isinstance(statuses, Mapping) else {}
    rows = []
    for key, label in (("nvd", "NVD"), ("cisa_kev", "CISA KEV"),
                       ("searchsploit", "SearchSploit"), ("epss", "EPSS")):
        item = statuses.get(key, {})
        state = text(item.get("status")) if isinstance(item, Mapping) else "unknown"
        display = {
            "available": "Queried / available" if key == "nvd" else "Available",
            "disabled": "Disabled", "not_assessed": "Not queried",
            "unavailable": "Unavailable", "error": "Unavailable",
            "rate_limited": "Unavailable (rate limited)",
        }.get(state, state.replace("_", " ").title() or "Unknown")
        rows.append((label, display))
    return _section("Vulnerability Intelligence Providers", "<dl class=\"scope\">" + "".join(
        f"<dt>{_e(key)}</dt><dd>{_e(value)}</dd>" for key, value in rows) + "</dl>")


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
        return _section("Detection Findings", "<p>No detection findings were recorded.</p>")
    chunks = []
    for severity in SEVERITY_ORDER:
        group = [item for item in items if text(item.get("severity")).lower() == severity]
        if group:
            chunks.append(f'<h3 class="severity-heading severity-{severity}">{severity.title()}</h3>')
            chunks.extend(_finding_card(item) for item in group)
    return _section("Detection Findings", "".join(chunks))


def _finding_card(item: Mapping[str, Any]) -> str:
    severity = text(item.get("severity")).lower()
    details = [("Class", item.get("finding_class")), ("Validation", item.get("validation_state")),
               ("Scope", item.get("target_scope")), ("Internet exposure", item.get("internet_exposure")),
               ("Confidence", item.get("confidence")), ("Source", item.get("source")), ("Target", item.get("target")),
               ("Port", item.get("port")), ("Protocol", item.get("protocol"))]
    return (f'<article class="record"><h4>{_e(item.get("finding_id"))} — {_e(item.get("title"))} '
            f'<span class="badge severity-{_e(severity)}">{_e(severity)}</span></h4>'
            f'<dl>{"".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in details)}</dl>'
            f'<p><strong>Description:</strong> {_e(item.get("description"))}</p><p><strong>Evidence:</strong> {_e(item.get("evidence"))}</p>'
            f'<p><strong>Recommendation:</strong> {_e(item.get("recommendation"))}</p></article>')


def _vulnerabilities(items: list[Mapping[str, Any]]) -> str:
    if not items:
        return _section("Known Vulnerabilities", "<p>No known-vulnerability matches were recorded.</p>")
    cards = []
    for item in items:
        cards.append(f'<article class="record"><h4>{_e(item.get("cve_id"))} — {_e(item.get("title"))}</h4>'
                     f'<p><span class="badge severity-{_e(item.get("cvss_severity"))}">{_e(item.get("cvss_severity"))}</span> '
                     f'CVSS {_e(item.get("cvss_score"))} · Priority: {_e(item.get("priority"))}</p>'
                     f'<dl><dt>Service</dt><dd>{_e(item.get("target"))}:{_e(item.get("port"))}</dd>'
                     f'<dt>Product</dt><dd>{_e(item.get("product"))} {_e(item.get("detected_version"))}</dd>'
                     f'<dt>Version match</dt><dd>{_e(item.get("match_status"))} ({_e(item.get("match_confidence"))})</dd>'
                     f'<dt>Public exploit</dt><dd>{_e(item.get("public_exploit_available"))}</dd>'
                     f'<dt>Exploit-DB references</dt><dd>{_e(_join(item.get("exploitdb_ids")))}</dd>'
                     f'<dt>CISA KEV</dt><dd>{_e(item.get("cisa_kev"))}</dd>'
                     f'<dt>EPSS</dt><dd>{_e(item.get("epss_score"))} / {_e(item.get("epss_percentile"))}</dd>'
                     f'<dt>Exploitability</dt><dd>{_e(item.get("exploitability_status"))}</dd></dl>'
                     f'<p>{_e(item.get("description"))}</p><p><strong>CWE:</strong> {_e(_join(item.get("cwe_ids")))}</p>'
                     f'<p><strong>CVSS vector:</strong> {_e(item.get("cvss_vector"))}</p>'
                     f'<p><strong>Affected range:</strong> {_e(item.get("affected_version_expression"))}</p>'
                     f'<p><strong>References:</strong> {_e(_join(item.get("references")))}</p>'
                     f'<p><strong>Recommendation:</strong> {_e(item.get("remediation"))}</p></article>')
    return _section("Known Vulnerabilities", "".join(cards))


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
                     f'Confidence: {_e(item.get("confidence"))} · Priority: {_e(item.get("priority"))}</p><p><strong>Endpoint:</strong> {_e(item.get("target"))}:{_e(item.get("port"))}</p>'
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
    status = result.get("traffic_status", {})
    def val(key: str, fallback: str = "Unknown") -> Any:
        value = status.get(key) if isinstance(status, Mapping) else None
        return fallback if value is None or value == "" else value
    duration = val("capture_duration_seconds", "Not applicable")
    if isinstance(duration, (int, float)): duration = f"{duration:.1f} s"
    protocols = val("observed_protocols", [])
    protocols = _join(protocols) if protocols else "None observed"
    summary = "<dl class=\"scope\">" + "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in [
        ("Status", val("status_label", "Not requested")), ("Source", val("traffic_source", "None")),
        ("Interface", val("capture_interface", "Not applicable")), ("Capture Duration", duration),
        ("Packets Captured", val("packets_captured")), ("Packets Analyzed", val("packets_analyzed")),
        ("Observed Protocols", protocols), ("Traffic Findings", val("traffic_finding_count", "0")),
        ("Traffic Correlations", val("traffic_correlation_count", "0")), ("Result", val("result")),
    ]) + "</dl>"
    detail = _table(["Source", "Protocol", "Source IP", "Source Port", "Destination IP", "Destination Port", "Evidence Type", "TLS Version", "Username Present", "Password Present"], rows) if rows else ""
    content = summary + detail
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
        vulnerabilities = result.get("summary", {}).get("vulnerabilities_by_severity", {})
        if finding_counts[severity] or correlation_counts[severity] or (isinstance(vulnerabilities, Mapping) and vulnerabilities.get(severity)):
            return severity
    return "informational"
