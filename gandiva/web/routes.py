"""Flask routes for the presentation-only Gandiva Web UI."""

from pathlib import Path
from typing import Any, Mapping

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.core.target import InvalidTargetError
from gandiva.integrations.nmap_parser import NmapParseError
from gandiva.integrations.nmap_runner import NmapError
from gandiva.web.scan_manager import ScanManager
from gandiva.utils.redaction import redact_sensitive

web = Blueprint("web", __name__)
_SAFE_HTTP_HEADERS = {
    "content-security-policy", "strict-transport-security", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "cache-control", "pragma",
}


def manager() -> ScanManager:
    """Return the application-owned scan manager."""
    return current_app.extensions["gandiva_scan_manager"]


@web.get("/")
def dashboard():
    """Render process-local scan statistics and latest severity counts."""
    return render_template("dashboard.html", stats=manager().dashboard(),
                           matrix_version=DETECTION_MATRIX_VERSION, rule_count=120)


@web.route("/scans/new", methods=["GET", "POST"])
def new_scan():
    """Validate and synchronously execute a new assessment."""
    if request.method == "GET":
        return render_template("new_scan.html")
    target = request.form.get("target", "").strip()
    allow_untrusted = request.form.get("allow_untrusted_tls") == "on"
    intelligence = request.form.get("enable_vulnerability_intelligence") == "on"
    try:
        stored = manager().run(
            target, allow_untrusted_tls=allow_untrusted,
            enable_vulnerability_intelligence=intelligence,
            enable_nvd=request.form.get("enable_nvd") == "on",
            enable_searchsploit=request.form.get("enable_searchsploit") == "on",
            enable_kev=request.form.get("enable_kev") == "on",
            enable_epss=request.form.get("enable_epss") == "on",
        )
    except InvalidTargetError as exc:
        flash(str(exc), "danger")
        return render_template("new_scan.html", target=target), 400
    except (NmapError, NmapParseError, PermissionError, OSError) as exc:
        current_app.logger.warning("Assessment failed: %s", exc)
        flash(str(exc), "danger")
        return render_template("new_scan.html", target=target), 502
    return redirect(url_for("web.scan_result", scan_id=stored.scan_id))


@web.get("/scans/<uuid:scan_id>")
def scan_result(scan_id):
    """Render one stored unified result without rerunning assessment logic."""
    stored = manager().get(str(scan_id))
    if stored is None:
        abort(404)
    result = _normalise_result(redact_sensitive(stored.result))
    return render_template("result.html", scan=stored, result=result,
                           services=_services(result), http_rows=_http_rows(result))


@web.get("/scans/<uuid:scan_id>/reports/<report_format>")
def download_report(scan_id, report_format: str):
    """Download only a report path generated and recorded for this scan."""
    stored = manager().get(str(scan_id))
    if stored is None or report_format not in {"html", "markdown", "csv"}:
        abort(404)
    recorded = stored.reports.get(report_format)
    if not recorded:
        abort(404)
    candidate = Path(recorded).resolve()
    allowed_root = (manager().report_dir / stored.scan_id).resolve()
    if candidate.parent != allowed_root or not candidate.is_file():
        abort(404)
    return send_file(candidate, as_attachment=True, download_name=candidate.name)


def _services(result: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    services = result.get("services", [])
    if isinstance(services, list) and services:
        return [_service_context(item, result) for item in services if isinstance(item, Mapping)]
    rows = []
    for host in result.get("hosts", []) if isinstance(result.get("hosts"), list) else []:
        if isinstance(host, Mapping) and isinstance(host.get("services"), list):
            rows.extend(item for item in host["services"] if isinstance(item, Mapping))
    return [_service_context(item, result) for item in rows]


def _service_context(service: Mapping[str, Any], result: Mapping[str, Any]) -> dict[str, Any]:
    """Attach non-mutating vulnerability counts to a service presentation row."""
    row = dict(service)
    port = service.get("port_number")
    matches = [item for item in result.get("vulnerabilities", [])
               if isinstance(item, Mapping) and item.get("port") == port]
    scores = [float(item["cvss_score"]) for item in matches
              if isinstance(item.get("cvss_score"), (int, float))]
    row.update(vulnerability_count=len(matches), highest_cvss=max(scores) if scores else None,
               public_exploit_count=sum(item.get("public_exploit_available") is True for item in matches))
    return row


def _http_rows(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = []
    assessments = result.get("http_assessments", [])
    for item in assessments if isinstance(assessments, list) else []:
        if not isinstance(item, Mapping):
            continue
        headers = item.get("response_headers", {})
        safe_headers = ({str(key): value for key, value in headers.items()
                         if str(key).lower() in _SAFE_HTTP_HEADERS}
                        if isinstance(headers, Mapping) else {})
        rows.append({**item, "safe_headers": safe_headers})
    return rows


def _normalise_result(value: Any) -> dict[str, Any]:
    """Keep malformed optional records from breaking an otherwise valid result page."""
    result = dict(value) if isinstance(value, Mapping) else {}
    for key in ("hosts", "services", "findings", "vulnerabilities", "correlations",
                "http_assessments", "tls_assessments", "traffic_assessments",
                "technology_fingerprints"):
        collection = result.get(key, [])
        result[key] = ([item for item in collection if isinstance(item, Mapping)]
                       if isinstance(collection, list) else [])
    if not isinstance(result.get("summary"), Mapping):
        result["summary"] = {}
    if not isinstance(result.get("intelligence_status"), Mapping):
        result["intelligence_status"] = {}
    return result
