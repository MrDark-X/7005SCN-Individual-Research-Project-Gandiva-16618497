"""Serialized background Web UI orchestration with filesystem retention."""

from datetime import datetime, timezone
from pathlib import Path
from queue import Queue
from threading import Event, Lock, RLock, Thread
import tempfile
from typing import Any, Callable, Mapping
from uuid import UUID, uuid4

from gandiva.core.scanner import discover_target
from gandiva.core.target import validate_target
from gandiva.models.traffic_status import build_traffic_status
from gandiva.utils.redaction import redact_sensitive
from gandiva.utils.redaction import redact_text
from gandiva.web.jobs import ScanJob, stages_for, utc_now
from gandiva.web.storage import ScanStore, StoredScan


class ScanManager:
    """Invoke the canonical scanner and persist only redacted reopenable results."""

    def __init__(self, *, max_scans: int | None = None,
                 report_dir: Path = Path("outputs/reports/web"),
                 output_dir: Path | None = None,
                 temporary_dir: Path | None = None,
                 saved_dir: Path | None = None,
                 clock: Callable[[], datetime] | None = None) -> None:
        # Retained arguments keep source/API compatibility. TTL, not a count,
        # now controls temporary history; reports live with saved assessments.
        self.max_scans = max_scans
        self.report_dir = report_dir
        self.output_dir = output_dir
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        temporary_dir = temporary_dir or report_dir / "temporary-scans"
        saved_dir = saved_dir or report_dir / "saved-scans"
        self.store = ScanStore(temporary_dir, saved_dir, clock=self.clock)
        self._run_lock = Lock()
        self._jobs_lock = RLock()
        self._jobs: dict[str, ScanJob] = {}
        self._job_stages: dict[str, tuple[str, ...]] = {}
        self._job_events: dict[str, Event] = {}
        self._queue: Queue[tuple[str, dict[str, Any]]] = Queue()
        self._worker_thread: Thread | None = None

    def start(self, target: str, **options: Any) -> ScanJob:
        """Validate, enqueue, and immediately return a progress-bearing job."""
        validated = validate_target(target)
        capture_seconds = options.get("capture_seconds", 30)
        if not isinstance(capture_seconds, int) or not 1 <= capture_seconds <= 300:
            raise ValueError("Capture duration must be between 1 and 300 seconds.")
        capture = bool(options.get("capture_interface"))
        intelligence = bool(options.get("enable_vulnerability_intelligence", True))
        stages = stages_for(capture=capture, intelligence=intelligence)
        scan_id = str(uuid4())
        now = utc_now()
        with self._jobs_lock:
            busy = any(job.status in {"queued", "running"} for job in self._jobs.values())
            job = ScanJob(scan_id, validated.original, "queued" if busy else "running",
                          "initializing", 0, len(stages), 0, now, now,
                          "Scan queued" if busy else "Initializing")
            self._jobs[scan_id] = job
            self._job_stages[scan_id] = stages
            self._job_events[scan_id] = Event()
            self._ensure_worker()
            self._queue.put((scan_id, {"target": validated.original, **options}))
            return ScanJob(**job.to_dict())

    def job(self, scan_id: str) -> ScanJob | None:
        try:
            scan_id = str(UUID(scan_id))
        except (ValueError, AttributeError):
            return None
        with self._jobs_lock:
            job = self._jobs.get(scan_id)
            return ScanJob(**job.to_dict()) if job else None

    def jobs(self) -> list[ScanJob]:
        with self._jobs_lock:
            values = [ScanJob(**job.to_dict()) for job in self._jobs.values()
                      if not (job.completed and job.result_available)]
        return sorted(values, key=lambda item: item.started_at, reverse=True)

    def wait(self, scan_id: str, timeout: float = 10.0) -> ScanJob | None:
        """Wait for a job in tests/management checks without busy polling."""
        with self._jobs_lock:
            event = self._job_events.get(scan_id)
        if event is None or not event.wait(timeout):
            return self.job(scan_id)
        return self.job(scan_id)

    def _ensure_worker(self) -> None:
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._worker_thread = Thread(target=self._worker, name="gandiva-scan-worker",
                                         daemon=True)
            self._worker_thread.start()

    def _worker(self) -> None:
        while True:
            scan_id, options = self._queue.get()
            try:
                self._set_job(scan_id, status="running", stage="initializing",
                              message="Initializing")
                stored = self._execute(scan_id=scan_id, progress=True, **options)
                self._set_job(scan_id, status="complete", stage="complete",
                              message="Assessment complete", completed=True,
                              result_available=stored is not None)
            except Exception as exc:
                self._set_job(scan_id, status="failed", message="Scan failed",
                              error=redact_text(str(exc))[:300], completed=True)
            finally:
                with self._jobs_lock:
                    event = self._job_events.get(scan_id)
                    if event:
                        event.set()
                self._queue.task_done()

    def _set_job(self, scan_id: str, *, status: str | None = None,
                 stage: str | None = None, message: str | None = None,
                 error: str | None = None, completed: bool | None = None,
                 result_available: bool | None = None) -> None:
        with self._jobs_lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return
            if stage is not None:
                stages = self._job_stages[scan_id]
                if stage in stages:
                    index = stages.index(stage) + 1
                    if index >= job.stage_index:
                        job.current_stage = stage
                        job.stage_index = index
                        job.progress_percent = min(100, int(index * 100 / len(stages)))
            if status is not None:
                job.status = status
            if message is not None:
                job.message = message
            if error is not None:
                job.error = error
            if completed is not None:
                job.completed = completed
            if result_available is not None:
                job.result_available = result_available
            job.updated_at = utc_now()

    def _progress(self, scan_id: str, stage: str, message: str) -> None:
        self._set_job(scan_id, stage=stage, message=message)

    def run(self, target: str, *, allow_untrusted_tls: bool = False,
            enable_vulnerability_intelligence: bool = True,
            enable_nvd: bool = True, enable_searchsploit: bool = True,
            enable_kev: bool = True, enable_epss: bool = False,
            capture_interface: str | None = None,
            capture_seconds: int = 30) -> StoredScan:
        """Synchronous compatibility entry point used by CLI-style tests."""
        return self._execute(
            target=target, allow_untrusted_tls=allow_untrusted_tls,
            enable_vulnerability_intelligence=enable_vulnerability_intelligence,
            enable_nvd=enable_nvd, enable_searchsploit=enable_searchsploit,
            enable_kev=enable_kev, enable_epss=enable_epss,
            capture_interface=capture_interface, capture_seconds=capture_seconds,
        )

    def _execute(self, target: str, *, allow_untrusted_tls: bool = False,
                 enable_vulnerability_intelligence: bool = True,
                 enable_nvd: bool = True, enable_searchsploit: bool = True,
                 enable_kev: bool = True, enable_epss: bool = False,
                 capture_interface: str | None = None, capture_seconds: int = 30,
                 scan_id: str | None = None, progress: bool = False) -> StoredScan:
        """Execute one job under the global scan lock and persist only success."""
        validated = validate_target(target)
        if not 1 <= capture_seconds <= 300:
            raise ValueError("Capture duration must be between 1 and 300 seconds.")
        scan_id = scan_id or str(uuid4())
        self.cleanup()
        started = self.clock()
        with self._run_lock, tempfile.TemporaryDirectory(prefix="gandiva-web-scan-") as workspace:
            work = Path(workspace)
            scanner_options: dict[str, Any] = dict(
                allow_untrusted_tls=allow_untrusted_tls,
                output_dir=work / "nmap",
                traffic_output_dir=work / "traffic",
                capture_interface=capture_interface,
                capture_seconds=capture_seconds,
                enable_vulnerability_intelligence=enable_vulnerability_intelligence,
                enable_nvd=enable_nvd,
                enable_searchsploit=enable_searchsploit,
                enable_kev=enable_kev,
                enable_epss=enable_epss,
            )
            # Keep the legacy mock-facing call shape for synchronous callers.
            if progress:
                scanner_options.update(
                    assessment_uuid=scan_id,
                    progress_callback=lambda stage, message: self._progress(scan_id, stage, message),
                )
            result = discover_target(validated.original, **scanner_options)
            if progress:
                self._set_job(scan_id, stage="report_preparation", message="Report preparation")
        safe_result = redact_sensitive(result)
        # These paths refer to deliberately discarded Web UI working files.
        safe_result.pop("output_files", None)
        source = safe_result.get("traffic_source")
        if isinstance(source, dict):
            source.pop("capture_file", None)
            source.pop("source_file", None)
        completed = self.clock()
        safe_result.setdefault("assessment_uuid", scan_id)
        safe_result.setdefault("assessment_started_at", started.isoformat())
        safe_result.setdefault("assessment_completed_at", completed.isoformat())
        safe_result.setdefault("assessment_elapsed_seconds",
                               round((completed - started).total_seconds(), 3))
        safe_result.setdefault("started_at", safe_result["assessment_started_at"])
        safe_result.setdefault("completed_at", safe_result["assessment_completed_at"])
        safe_result.setdefault("elapsed_seconds", safe_result["assessment_elapsed_seconds"])
        safe_result["traffic_status"] = build_traffic_status(
            safe_result.get("traffic_source"), safe_result.get("traffic_assessments", []),
            safe_result.get("findings", []), safe_result.get("correlations", []),
        ).to_dict()
        stored = self.store.create(scan_id, safe_result, started_at=started,
                                   completed_at=completed)
        if progress:
            self._set_job(scan_id, stage="finalizing", message="Finalizing")
        self.cleanup()
        return stored

    def get(self, scan_id: str) -> StoredScan | None:
        try:
            return self.store.get(scan_id)
        except ValueError:
            return None

    def completed(self) -> list[StoredScan]:
        return self.store.list()

    def save(self, scan_id: str) -> StoredScan | None:
        try:
            return self.store.save(scan_id)
        except ValueError:
            return None

    def delete(self, scan_id: str) -> bool:
        try:
            return self.store.delete(scan_id)
        except ValueError:
            return False

    def regenerate_reports(self, scan_id: str) -> StoredScan | None:
        try:
            return self.store.regenerate_reports(scan_id)
        except ValueError:
            return None

    def cleanup(self) -> int:
        return self.store.cleanup_expired()

    def expiry_label(self, scan: StoredScan) -> str:
        return self.store.expiry_label(scan)

    def dashboard(self) -> Mapping[str, Any]:
        scans = self.completed()
        latest = scans[0] if scans else None
        result = latest.result if latest else {}
        summary = result.get("summary", {}) if isinstance(result, Mapping) else {}
        return {
            "scans_completed": len(scans),
            "scans": scans,
            "jobs": self.jobs(),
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


__all__ = ["ScanManager", "StoredScan"]
