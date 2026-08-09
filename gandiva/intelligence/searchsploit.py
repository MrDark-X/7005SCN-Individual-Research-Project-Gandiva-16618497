"""Optional SearchSploit metadata enrichment without exploit execution."""

from dataclasses import replace
import json
import shutil
import subprocess
from typing import Any

from gandiva.intelligence.models import ProviderStatus, VulnerabilityMatch


class SearchSploitProvider:
    def __init__(self, *, timeout: float = 5.0, executable: str | None = None) -> None:
        self.timeout = timeout
        self.executable = executable if executable is not None else shutil.which("searchsploit")
        self.status = ProviderStatus("searchsploit", "available" if self.executable else "not_installed")
        self._cache: dict[str, tuple[tuple[str, ...], tuple[str, ...]] | None] = {}

    def enrich(self, match: VulnerabilityMatch) -> VulnerabilityMatch:
        """Attach reference metadata; never open or execute an exploit."""
        if not self.executable:
            return match
        if match.cve_id in self._cache:
            cached = self._cache[match.cve_id]
            return match if cached is None else _apply(match, *cached)
        try:
            process = subprocess.run(
                [self.executable, "--cve", match.cve_id, "--json"], capture_output=True,
                text=True, timeout=self.timeout, check=False, shell=False,
            )
            if process.returncode not in (0, 6):
                raise RuntimeError(f"SearchSploit exited {process.returncode}")
            ids, titles = _parse(process.stdout)
            self._cache[match.cve_id] = (ids, titles)
            self.status = ProviderStatus("searchsploit", "available")
            return _apply(match, ids, titles)
        except Exception as exc:
            self._cache[match.cve_id] = None
            self.status = ProviderStatus("searchsploit", "error", f"{exc.__class__.__name__}: enrichment unavailable")
            return match


def _parse(value: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if len(value) > 1_000_000:
        raise ValueError("SearchSploit output exceeded limit")
    data: Any = json.loads(value or "{}")
    rows: list[Any] = []
    if isinstance(data, dict):
        for key in ("RESULTS_EXPLOIT", "RESULTS_SHELLCODE"):
            if isinstance(data.get(key), list):
                rows.extend(data[key])
    ids, titles = [], []
    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        identifier = str(row.get("EDB-ID") or row.get("EDB_ID") or "")[:30]
        title = str(row.get("Title") or "")[:300]
        if identifier:
            ids.append(identifier)
            titles.append(title)
    return tuple(ids), tuple(titles)


def _raise_priority(priority: str) -> str:
    return {"routine": "moderate", "moderate": "high", "high": "urgent"}.get(priority, priority)


def _apply(match: VulnerabilityMatch, ids: tuple[str, ...], titles: tuple[str, ...]) -> VulnerabilityMatch:
    if not ids:
        return replace(match, public_exploit_available=False,
                       exploitability_status="no_public_exploit_found")
    return replace(match, public_exploit_available=True, exploitdb_ids=ids,
                   exploit_titles=titles, exploitability_status="public_exploit_available",
                   priority=_raise_priority(match.priority))
