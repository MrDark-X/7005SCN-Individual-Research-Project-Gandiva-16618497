"""Safe filesystem persistence for temporary and saved Web UI assessments."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable, Mapping
from uuid import UUID

from gandiva import AUTHOR, DETECTION_MATRIX_VERSION, PROJECT_VERSION
from gandiva.reporting.report_builder import ReportBuilder
from gandiva.utils.redaction import redact_sensitive

LOGGER = logging.getLogger(__name__)
RETENTION = timedelta(hours=24)
MAX_STORED_JSON_BYTES = 50_000_000


@dataclass(frozen=True, slots=True)
class StoredScan:
    scan_id: str
    result: dict[str, Any]
    metadata: dict[str, Any]
    reports: dict[str, str]
    report_errors: dict[str, str]

    @property
    def storage_state(self) -> str:
        return str(self.metadata.get("storage_state", "temporary"))


class ScanStore:
    """Persist redacted assessments in explicitly separated storage tiers."""

    def __init__(self, temporary_root: Path, saved_root: Path,
                 *, clock: Callable[[], datetime] | None = None) -> None:
        if temporary_root.is_symlink() or saved_root.is_symlink():
            raise ValueError("Scan storage roots must not be symbolic links.")
        temporary_root.mkdir(parents=True, exist_ok=True)
        saved_root.mkdir(parents=True, exist_ok=True)
        self.temporary_root = temporary_root.resolve()
        self.saved_root = saved_root.resolve()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        for root in (self.temporary_root, self.saved_root):
            if not root.is_dir():
                raise ValueError(f"Scan storage root is not a directory: {root}")
        self.cleanup_expired()

    def create(self, scan_id: str, result: Mapping[str, Any], *,
               started_at: datetime, completed_at: datetime) -> StoredScan:
        scan_id = _uuid(scan_id)
        safe_result = redact_sensitive(dict(result))
        metadata = _metadata(scan_id, safe_result, started_at, completed_at)
        destination = self.temporary_root / scan_id
        self._write_directory(destination, safe_result, metadata)
        return StoredScan(scan_id, safe_result, metadata, {}, {})

    def get(self, scan_id: str) -> StoredScan | None:
        scan_id = _uuid(scan_id)
        self.cleanup_expired()
        for root in (self.saved_root, self.temporary_root):
            loaded = self._load(root / scan_id, root)
            if loaded is not None:
                return loaded
        return None

    def list(self) -> list[StoredScan]:
        self.cleanup_expired()
        rows: list[StoredScan] = []
        for root in (self.saved_root, self.temporary_root):
            for path in root.iterdir():
                loaded = self._load(path, root)
                if loaded is not None:
                    rows.append(loaded)
        return sorted(rows, key=lambda item: str(item.metadata.get("completed_at", "")), reverse=True)

    def save(self, scan_id: str) -> StoredScan | None:
        scan_id = _uuid(scan_id)
        self.cleanup_expired()
        saved = self._load(self.saved_root / scan_id, self.saved_root)
        temporary_path = self.temporary_root / scan_id
        if saved is not None:
            self._remove_exact(temporary_path, self.temporary_root)
            return saved
        temporary = self._load(temporary_path, self.temporary_root)
        if temporary is None:
            return None
        now = _utc(self.clock())
        metadata = dict(temporary.metadata)
        metadata.update(storage_state="saved", expires_at=None,
                        saved_at=_format(now))
        destination = self.saved_root / scan_id
        staging = Path(tempfile.mkdtemp(prefix=f".{scan_id}.", dir=self.saved_root))
        try:
            _write_json(staging / "assessment.json", temporary.result)
            _write_json(staging / "metadata.json", metadata)
            generated = ReportBuilder(temporary.result).generate(["all"], staging / "reports")
            if destination.exists():
                shutil.rmtree(staging)
            else:
                os.replace(staging, destination)
                _fsync_directory(self.saved_root)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        self._remove_exact(temporary_path, self.temporary_root)
        loaded = self._load(destination, self.saved_root)
        if loaded is None:
            raise OSError("Saved assessment could not be reopened after promotion.")
        if generated.errors:
            return StoredScan(loaded.scan_id, loaded.result, loaded.metadata,
                              loaded.reports, dict(generated.errors))
        return loaded

    def delete(self, scan_id: str) -> bool:
        scan_id = _uuid(scan_id)
        removed = False
        for root in (self.temporary_root, self.saved_root):
            path = root / scan_id
            if path.exists() or path.is_symlink():
                self._remove_exact(path, root)
                removed = True
        return removed

    def regenerate_reports(self, scan_id: str) -> StoredScan | None:
        """Regenerate a saved scan's reports using an atomic directory swap."""
        scan_id = _uuid(scan_id)
        saved_path = self.saved_root / scan_id
        saved = self._load(saved_path, self.saved_root)
        if saved is None:
            return None
        staging = Path(tempfile.mkdtemp(prefix=".reports.", dir=saved_path))
        old_reports = saved_path / ".reports.previous"
        reports = saved_path / "reports"
        generated = ReportBuilder(saved.result).generate(["all"], staging)
        if generated.errors:
            shutil.rmtree(staging)
            return StoredScan(saved.scan_id, saved.result, saved.metadata,
                              saved.reports, dict(generated.errors))
        try:
            if old_reports.exists():
                shutil.rmtree(old_reports)
            if reports.exists():
                os.replace(reports, old_reports)
            os.replace(staging, reports)
            _fsync_directory(saved_path)
            if old_reports.exists():
                shutil.rmtree(old_reports)
        except OSError:
            if not reports.exists() and old_reports.exists():
                os.replace(old_reports, reports)
            raise
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        return self._load(saved_path, self.saved_root)

    def cleanup_expired(self) -> int:
        now = _utc(self.clock())
        removed = 0
        for path in self.temporary_root.iterdir():
            if path.is_symlink():
                LOGGER.warning("Ignoring symlinked temporary scan entry: %s", path.name)
                continue
            try:
                scan_id = _uuid(path.name)
                metadata = _read_json(path / "metadata.json")
                if (metadata.get("scan_uuid") != scan_id or
                        metadata.get("storage_state") != "temporary"):
                    raise ValueError("metadata identity/state mismatch")
                expires = _parse(str(metadata.get("expires_at", "")))
                if now >= expires:
                    self._remove_exact(path, self.temporary_root)
                    removed += 1
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                LOGGER.warning("Ignoring malformed temporary scan %s (%s)", path.name,
                               exc.__class__.__name__)
        return removed

    def expiry_label(self, scan: StoredScan) -> str:
        if scan.storage_state == "saved":
            return "No expiry"
        try:
            remaining = _parse(str(scan.metadata["expires_at"])) - _utc(self.clock())
        except (KeyError, TypeError, ValueError):
            return "Expiry unknown"
        minutes = max(0, int(remaining.total_seconds() // 60))
        hours, minutes = divmod(minutes, 60)
        return f"Expires in {hours}h {minutes}m" if hours else f"Expires in {minutes}m"

    def _write_directory(self, destination: Path, result: Mapping[str, Any],
                         metadata: Mapping[str, Any]) -> None:
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("Scan UUID already exists.")
        staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
        try:
            _write_json(staging / "assessment.json", result)
            _write_json(staging / "metadata.json", metadata)
            os.replace(staging, destination)
            _fsync_directory(destination.parent)
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    def _load(self, path: Path, root: Path) -> StoredScan | None:
        if not path.exists():
            return None
        if path.is_symlink() or not path.is_dir() or path.parent.resolve() != root:
            LOGGER.warning("Rejected unsafe scan storage entry: %s", path.name)
            return None
        try:
            scan_id = _uuid(path.name)
            metadata = _read_json(path / "metadata.json")
            result = _read_json(path / "assessment.json")
            if metadata.get("scan_uuid") != scan_id:
                raise ValueError("scan UUID mismatch")
            expected = "saved" if root == self.saved_root else "temporary"
            if metadata.get("storage_state") != expected:
                raise ValueError("storage state mismatch")
            if not isinstance(result, dict):
                raise ValueError("assessment is not an object")
            reports: dict[str, str] = {}
            if expected == "saved":
                report_dir = path / "reports"
                for name, extension in (("html", ".html"), ("markdown", ".md"), ("csv", ".csv")):
                    candidates = list(report_dir.glob(f"*{extension}")) if report_dir.is_dir() else []
                    if len(candidates) == 1 and candidates[0].is_file() and not candidates[0].is_symlink():
                        reports[name] = str(candidates[0])
            return StoredScan(scan_id, redact_sensitive(result), metadata, reports, {})
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            LOGGER.warning("Could not load scan %s (%s)", path.name, exc.__class__.__name__)
            return None

    @staticmethod
    def _remove_exact(path: Path, root: Path) -> None:
        if path.is_symlink():
            raise ValueError("Refusing to delete a symlinked scan directory.")
        if path.parent.resolve() != root or not path.name:
            raise ValueError("Refusing unsafe scan deletion path.")
        if path.exists():
            shutil.rmtree(path)
            _fsync_directory(root)


def _metadata(scan_id: str, result: Mapping[str, Any], started: datetime,
              completed: datetime) -> dict[str, Any]:
    completed = _utc(completed)
    return {
        "scan_uuid": scan_id,
        "target": str(result.get("scan_target") or result.get("input_target") or "unknown")[:512],
        "started_at": _format(_utc(started)),
        "completed_at": _format(completed),
        "expires_at": _format(completed + RETENTION),
        "storage_state": "temporary",
        "status": "complete",
        "elapsed_seconds": result.get("assessment_elapsed_seconds"),
        "traffic_status": (result.get("traffic_status", {}).get("state", "not_requested")
                           if isinstance(result.get("traffic_status"), Mapping)
                           else "not_requested"),
        "saved_at": None,
        "matrix_version": DETECTION_MATRIX_VERSION,
        "gandiva_version": PROJECT_VERSION,
        "developed_by": AUTHOR,
    }


def _uuid(value: str) -> str:
    parsed = UUID(str(value))
    if str(parsed) != str(value).lower():
        raise ValueError("Invalid scan UUID.")
    return str(parsed)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("Timestamp must be timezone-aware.")
    return value.astimezone(timezone.utc)


def _format(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return _utc(parsed)


def _read_json(path: Path) -> dict[str, Any]:
    if path.is_symlink() or path.stat().st_size > MAX_STORED_JSON_BYTES:
        raise ValueError("Unsafe or oversized scan data file.")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Stored JSON must be an object.")
    return value


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    encoded = json.dumps(redact_sensitive(dict(value)), indent=2) + "\n"
    if len(encoded.encode("utf-8")) > MAX_STORED_JSON_BYTES:
        raise ValueError("Stored assessment exceeds the 50 MB safety limit.")
    with path.open("x", encoding="utf-8") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
