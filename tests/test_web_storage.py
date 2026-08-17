"""Filesystem retention and promotion tests for Web UI v1.1."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from gandiva.web.scan_manager import ScanManager
from gandiva.web.storage import ScanStore
from tests.report_fixture import sample_result


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 8, 9, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


class WebStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.clock = Clock()
        self.temp_root = self.root / "temporary-scans"
        self.saved_root = self.root / "saved-scans"
        self.store = ScanStore(self.temp_root, self.saved_root, clock=self.clock)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def create(self):
        scan_id = str(uuid4())
        return self.store.create(scan_id, sample_result(), started_at=self.clock.now,
                                 completed_at=self.clock.now)

    def test_temporary_scan_survives_store_and_manager_recreation(self) -> None:
        scan = self.create()
        recreated = ScanStore(self.temp_root, self.saved_root, clock=self.clock)
        self.assertEqual(recreated.get(scan.scan_id).result["scan_target"], "host.test")
        manager = ScanManager(temporary_dir=self.temp_root, saved_dir=self.saved_root,
                              clock=self.clock)
        self.assertEqual(manager.completed()[0].scan_id, scan.scan_id)

    def test_2359_remains_and_exactly_24_hours_expires(self) -> None:
        scan = self.create()
        self.clock.now += timedelta(hours=23, minutes=59)
        self.assertEqual(self.store.cleanup_expired(), 0)
        self.assertIsNotNone(self.store.get(scan.scan_id))
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.store.cleanup_expired(), 1)
        self.assertIsNone(self.store.get(scan.scan_id))

    def test_saved_scan_never_expires_and_promotion_is_idempotent(self) -> None:
        scan = self.create()
        saved = self.store.save(scan.scan_id)
        self.assertEqual(saved.storage_state, "saved")
        self.assertFalse((self.temp_root / scan.scan_id).exists())
        self.assertTrue((self.saved_root / scan.scan_id / "assessment.json").is_file())
        self.assertTrue((self.saved_root / scan.scan_id / "reports").is_dir())
        again = self.store.save(scan.scan_id)
        self.assertEqual(again.scan_id, scan.scan_id)
        self.clock.now += timedelta(days=365)
        self.store.cleanup_expired()
        self.assertIsNotNone(self.store.get(scan.scan_id))
        self.assertIsNone(saved.metadata["expires_at"])

    def test_malformed_metadata_is_nonfatal_and_conservatively_retained(self) -> None:
        malformed = self.temp_root / str(uuid4())
        malformed.mkdir()
        (malformed / "metadata.json").write_text("{broken", encoding="utf-8")
        self.assertEqual(self.store.cleanup_expired(), 0)
        self.assertTrue(malformed.exists())
        self.assertEqual(self.store.list(), [])

    def test_traversal_and_symlink_scan_directories_are_rejected(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        link = self.temp_root / str(uuid4())
        link.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.store.cleanup_expired(), 0)
        self.assertTrue(link.is_symlink())
        with self.assertRaises(ValueError):
            self.store.get("../../outside")
        with self.assertRaises(ValueError):
            self.store.delete(str(link.name))
        self.assertTrue(outside.exists())

    def test_expiry_uses_metadata_not_filesystem_mtime(self) -> None:
        scan = self.create()
        path = self.temp_root / scan.scan_id
        old = datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp()
        for item in (path, path / "metadata.json", path / "assessment.json"):
            item.touch()
            import os
            os.utime(item, (old, old))
        self.assertEqual(self.store.cleanup_expired(), 0)

    def test_metadata_schema_and_countdown(self) -> None:
        scan = self.create()
        metadata = json.loads((self.temp_root / scan.scan_id / "metadata.json").read_text())
        for key in ("scan_uuid", "target", "started_at", "completed_at", "expires_at",
                    "storage_state", "saved_at", "matrix_version", "gandiva_version"):
            self.assertIn(key, metadata)
        self.clock.now += timedelta(minutes=18)
        self.assertEqual(self.store.expiry_label(scan), "Expires in 23h 42m")
