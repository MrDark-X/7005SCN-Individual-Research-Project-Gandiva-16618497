"""Flask routes for the presentation-only Gandiva Web UI."""

from pathlib import Path
from typing import Any, Mapping

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, send_file, url_for

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.core.target import InvalidTargetError
from gandiva.models.traffic_status import build_traffic_status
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
    """Clean expired scans and render reconstructed filesystem history."""
    manager().cleanup()
    stats = manager().dashboard()
    rows = [_scan_row(item) for item in stats["scans"]]
    rows.extend(_job_row(item) for item in stats["jobs"])
    return render_template("dashboard.html", stats=stats, scan_rows=rows,
                           matrix_version=DETECTION_MATRIX_VERSION, rule_count=120)


@web.route("/scans/new", methods=["GET", "POST"])
def new_scan():
    """Validate and enqueue a serialized background assessment."""
    if request.method == "GET":
        manager().cleanup()
        return render_template("new_scan.html")
    target = request.form.get("target", "").strip()
    allow_untrusted = request.form.get("allow_untrusted_tls") == "on"
    intelligence = request.form.get("enable_vulnerability_intelligence") == "on"
    capture_enabled = request.form.get("capture_live_traffic") == "on"
    capture_interface = (request.form.get("capture_interface", "").strip() or None
                         if capture_enabled else None)
    if capture_enabled and capture_interface is None:
        flash("Select a capture interface when live traffic capture is enabled.", "danger")
        return render_template("new_scan.html", target=target), 400
    try:
        capture_seconds = int(request.form.get("capture_seconds", "30"))
    except ValueError:
        flash("Capture duration must be an integer from 1 to 300 seconds.", "danger")
        return render_template("new_scan.html", target=target), 400
    try:
        job = manager().start(
            target, allow_untrusted_tls=allow_untrusted,
            enable_vulnerability_intelligence=intelligence,
            enable_nvd=request.form.get("enable_nvd") == "on",
            enable_searchsploit=request.form.get("enable_searchsploit") == "on",
            enable_kev=request.form.get("enable_kev") == "on",
            enable_epss=request.form.get("enable_epss") == "on",
            capture_interface=capture_interface,
            capture_seconds=capture_seconds,
        )
    except (InvalidTargetError, ValueError) as exc:
        flash(str(exc), "danger")
        return render_template("new_scan.html", target=target), 400
    return redirect(url_for("web.scan_progress", scan_id=job.scan_uuid))


@web.get("/scans/<uuid:scan_id>/progress")
def scan_progress(scan_id):
    """Render the polling page for one process-local job."""
    stored = manager().get(str(scan_id))
    if stored is not None:
        return redirect(url_for("web.scan_result", scan_id=scan_id))
    job = manager().job(str(scan_id))
    if job is None:
        abort(404)
    return render_template("progress.html", job=job)


@web.get("/scans/<uuid:scan_id>/status")
def scan_status(scan_id):
    """Return bounded internal progress state for the polling page."""
    job = manager().job(str(scan_id))
    if job is None:
        if manager().get(str(scan_id)) is not None:
            return jsonify({"scan_uuid": str(scan_id), "status": "complete",
                            "completed": True, "progress_percent": 100,
                            "result_url": url_for("web.scan_result", scan_id=scan_id)})
        abort(404)
    payload = job.to_dict()
    if job.result_available:
        payload["result_url"] = url_for("web.scan_result", scan_id=scan_id)
    return jsonify(redact_sensitive(payload))


@web.get("/scans/<uuid:scan_id>")
def scan_result(scan_id):
    """Render one stored unified result without rerunning assessment logic."""
    stored = manager().get(str(scan_id))
    if stored is None:
        abort(404)
    result = _normalise_result(redact_sensitive(stored.result))
    return render_template("result.html", scan=stored, result=result,
                           services=_services(result), http_rows=_http_rows(result),
                           expiry_label=manager().expiry_label(stored))


@web.post("/scans/<uuid:scan_id>/save")
def save_scan(scan_id):
    """Idempotently promote a temporary assessment to saved storage."""
    stored = manager().save(str(scan_id))
    if stored is None:
        abort(404)
    flash("Assessment saved.", "success")
    return redirect(url_for("web.scan_result", scan_id=stored.scan_id))


@web.post("/scans/<uuid:scan_id>/reports/regenerate")
def regenerate_reports(scan_id):
    """Regenerate reports only for an explicitly saved assessment."""
    stored = manager().regenerate_reports(str(scan_id))
    if stored is None:
        abort(404)
    flash("Reports regenerated.", "success")
    return redirect(url_for("web.scan_result", scan_id=stored.scan_id))


@web.post("/scans/<uuid:scan_id>/delete")
def delete_scan(scan_id):
    """Explicitly remove one temporary or saved assessment."""
    if not manager().delete(str(scan_id)):
        abort(404)
    flash("Assessment deleted.", "success")
    return redirect(url_for("web.dashboard"))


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
    allowed_root = (manager().store.saved_root / stored.scan_id / "reports").resolve()
    if candidate.parent != allowed_root or not candidate.is_file():
        abort(404)
    return send_file(candidate, as_attachment=True, download_name=candidate.name)


def _scan_row(scan) -> dict[str, Any]:
    result = scan.result if isinstance(scan.result, Mapping) else {}
    summary = result.get("summary", {}) if isinstance(result.get("summary"), Mapping) else {}
    services = _services(result)
    traffic = result.get("traffic_assessments", [])
    return {
        "scan": scan,
        "target": scan.metadata.get("target", result.get("scan_target", "unknown")),
        "completed_at": scan.metadata.get("completed_at", "unknown"),
        "services": len(services),
        "findings": summary.get("total_findings", len(result.get("findings", []))),
        "vulnerabilities": summary.get("total_vulnerabilities", len(result.get("vulnerabilities", []))),
        "correlations": summary.get("total_correlations", len(result.get("correlations", []))),
        "traffic": str(result.get("traffic_status", {}).get("status_label", "Not requested"))
                   if isinstance(result.get("traffic_status"), Mapping) else
                   ("Captured" if isinstance(traffic, list) and traffic else "Not requested"),
        "status": "Complete",
        "storage_state": scan.storage_state,
        "expiry": manager().expiry_label(scan),
    }


def _job_row(job) -> dict[str, Any]:
    return {
        "scan": None, "scan_id": job.scan_uuid, "target": job.target,
        "completed_at": job.started_at, "services": "—", "findings": "—",
        "vulnerabilities": "—", "correlations": "—", "traffic": "Pending",
        "storage_state": "pending", "expiry": "Not applicable",
        "status": job.status.title(), "progress": job.progress_percent,
    }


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
    result["traffic_status"] = build_traffic_status(
        result.get("traffic_source"), result["traffic_assessments"],
        result["findings"], result["correlations"],
    ).to_dict()
    return result
