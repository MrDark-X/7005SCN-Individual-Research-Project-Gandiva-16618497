"""Bounded, process-local orchestration for Web UI scans."""

from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from threading import Lock, RLock
from typing import Any, Mapping
from uuid import uuid4

from gandiva.core.scanner import discover_target
from gandiva.core.target import validate_target
from gandiva.reporting.report_builder import ReportBuilder
from gandiva.utils.redaction import redact_sensitive


@dataclass(frozen=True, slots=True)
class StoredScan:
    """A completed, redacted assessment and its generated report paths."""

    scan_id: str
    result: dict[str, Any]
    reports: dict[str, str]
    report_errors: dict[str, str]


class ScanManager:
    """Invoke existing Gandiva APIs and retain a bounded in-memory history."""

    def __init__(self, *, max_scans: int = 10, report_dir: Path = Path("outputs/reports/web")) -> None:
        if max_scans < 1:
            raise ValueError("max_scans must be at least one")
        self.max_scans = max_scans
        self.report_dir = report_dir
        self._scans: OrderedDict[str, StoredScan] = OrderedDict()
        self._lock = RLock()
        self._run_lock = Lock()
        self._completed_count = 0

    def run(self, target: str, *, allow_untrusted_tls: bool = False,
            enable_vulnerability_intelligence: bool = True,
            enable_nvd: bool = True, enable_searchsploit: bool = True,
            enable_kev: bool = True, enable_epss: bool = False) -> StoredScan:
        """Validate and synchronously assess one target using the core scanner."""
        validated = validate_target(target)
        scan_id = str(uuid4())
        # Web UI v1 is synchronous. Serialize assessments to avoid overlapping
        # Nmap/probe workloads in Flask's process-local manager.
        with self._run_lock:
            result = discover_target(
                validated.original, allow_untrusted_tls=allow_untrusted_tls,
                enable_vulnerability_intelligence=enable_vulnerability_intelligence,
                enable_nvd=enable_nvd, enable_searchsploit=enable_searchsploit,
                enable_kev=enable_kev, enable_epss=enable_epss,
            )
            safe_result = redact_sensitive(result)
            generated = ReportBuilder(safe_result).generate(
                ["all"], self.report_dir / scan_id
            )
        stored = StoredScan(
            scan_id, safe_result, dict(generated.paths), dict(generated.errors)
        )
        with self._lock:
            self._scans[scan_id] = stored
            self._completed_count += 1
            while len(self._scans) > self.max_scans:
                self._scans.popitem(last=False)
        return stored

    def get(self, scan_id: str) -> StoredScan | None:
        """Return a scan without accepting alternate identifiers or paths."""
        with self._lock:
            return self._scans.get(scan_id)

    def completed(self) -> list[StoredScan]:
        """Return completed scans newest first."""
        with self._lock:
            return list(reversed(self._scans.values()))

    def dashboard(self) -> Mapping[str, Any]:
        """Return current-process aggregate data for the dashboard."""
        scans = self.completed()
        latest = scans[0] if scans else None
        result = latest.result if latest else {}
        summary = result.get("summary", {}) if isinstance(result, Mapping) else {}
        return {
            "scans_completed": self._completed_count,
            "latest": latest,
            "latest_target": result.get("scan_target") if latest else None,
            "latest_findings": summary.get("total_findings", 0) if isinstance(summary, Mapping) else 0,
            "latest_vulnerabilities": summary.get("total_vulnerabilities", 0) if isinstance(summary, Mapping) else 0,
            "latest_correlations": summary.get("total_correlations", 0) if isinstance(summary, Mapping) else 0,
            "severity": _severity(summary),
        }


def _severity(summary: Any) -> dict[str, int]:
    values = summary.get("by_severity", {}) if isinstance(summary, Mapping) else {}
    return {name: int(values.get(name, 0) or 0) for name in
            ("critical", "high", "medium", "low", "informational")}
