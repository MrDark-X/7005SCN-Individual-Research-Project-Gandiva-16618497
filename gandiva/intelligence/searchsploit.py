"""Optional SearchSploit metadata enrichment without exploit execution."""

from dataclasses import replace
from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from gandiva.intelligence.models import ProviderStatus, VulnerabilityMatch

OFFICIAL_EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb.git"
DEFAULT_EXPLOITDB_PATH = Path("/opt/exploitdb")
MAX_DIAGNOSTIC_CHARS = 300


class SearchSploitState(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    AVAILABLE = "available"
    BROKEN = "broken"
    TIMEOUT = "timeout"
    MISCONFIGURED = "misconfigured"


@dataclass(frozen=True, slots=True)
class SearchSploitHealth:
    state: SearchSploitState
    executable: str | None = None
    database: str | None = None
    detail: str = ""

    @property
    def usable(self) -> bool:
        return self.state == SearchSploitState.AVAILABLE


@dataclass(frozen=True, slots=True)
class ExploitDbRepository:
    path: Path
    exists: bool
    git_repository: bool
    official_remote: bool
    clean: bool | None
    revision: str | None = None


def check_searchsploit(*, executable: str | None = None, validate: bool = True,
                       timeout: float = 5.0) -> SearchSploitHealth:
    """Return one bounded, canonical local SearchSploit health state."""
    resolved = (shutil.which(executable) or executable if executable is not None
                else shutil.which("searchsploit"))
    if not resolved:
        return SearchSploitHealth(SearchSploitState.NOT_INSTALLED)
    path = Path(resolved)
    try:
        if path.is_symlink() and not path.exists():
            return SearchSploitHealth(SearchSploitState.BROKEN, str(path), detail="Broken symbolic link")
        if not path.is_file() or not path.stat().st_mode & 0o111:
            return SearchSploitHealth(SearchSploitState.BROKEN, str(path), detail="Executable is not runnable")
    except OSError:
        return SearchSploitHealth(SearchSploitState.BROKEN, str(path), detail="Executable cannot be inspected")
    database = _database_for(path)
    if not validate:
        return SearchSploitHealth(SearchSploitState.INSTALLED, str(path), database)
    try:
        process = subprocess.run(
            [str(path), "-h"], capture_output=True, text=True, timeout=timeout,
            check=False, shell=False,
        )
    except subprocess.TimeoutExpired:
        return SearchSploitHealth(SearchSploitState.TIMEOUT, str(path), database,
                                  "Health check timed out")
    except (OSError, PermissionError) as exc:
        return SearchSploitHealth(SearchSploitState.BROKEN, str(path), database,
                                  _diagnostic(str(exc)))
    output = f"{process.stdout}\n{process.stderr}".lower()
    signature = "usage: searchsploit" in output and "options" in output
    illegal = "illegal option" in output or "unknown option" in output
    # Official SearchSploit releases conventionally return 2 for requested
    # help, despite producing their complete supported help text on stderr.
    if process.returncode in (0, 2) and signature and not illegal:
        return SearchSploitHealth(SearchSploitState.AVAILABLE, str(path), database)
    return SearchSploitHealth(
        SearchSploitState.BROKEN, str(path), database,
        f"Health check failed (exit {process.returncode})",
    )


def inspect_exploitdb_repository(path: Path = DEFAULT_EXPLOITDB_PATH,
                                 *, timeout: float = 5.0) -> ExploitDbRepository:
    """Inspect the managed database without modifying its Git state."""
    if not path.is_dir():
        return ExploitDbRepository(path, False, False, False, None)
    if not (path / ".git").is_dir():
        return ExploitDbRepository(path, True, False, False, None)
    origin = _git(path, ["remote", "get-url", "origin"], timeout)
    status = _git(path, ["status", "--porcelain"], timeout)
    revision = _git(path, ["rev-parse", "--short", "HEAD"], timeout)
    official = _normalise_remote(origin) == _normalise_remote(OFFICIAL_EXPLOITDB_URL)
    clean = None if status is None else not bool(status.strip())
    return ExploitDbRepository(path, True, True, official, clean,
                               revision.strip() if revision else None)


def _git(path: Path, arguments: list[str], timeout: float) -> str | None:
    try:
        result = subprocess.run(["git", "-C", str(path), *arguments],
                                capture_output=True, text=True, timeout=timeout,
                                check=False, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()[:1000] if result.returncode == 0 else None


def _normalise_remote(value: str | None) -> str:
    return (value or "").strip().lower().removesuffix("/").removesuffix(".git")


def _database_for(executable: Path) -> str | None:
    try:
        resolved = executable.resolve()
    except OSError:
        return None
    if (DEFAULT_EXPLOITDB_PATH / "searchsploit").resolve() == resolved:
        return str(DEFAULT_EXPLOITDB_PATH)
    for candidate in (resolved.parent, resolved.parent.parent):
        if (candidate / "files_exploits.csv").is_file():
            return str(candidate)
    return None


def _diagnostic(value: str) -> str:
    return " ".join(value.split())[:MAX_DIAGNOSTIC_CHARS]


class SearchSploitProvider:
    def __init__(self, *, timeout: float = 5.0, executable: str | None = None) -> None:
        self.timeout = timeout
        self.executable = executable if executable is not None else shutil.which("searchsploit")
        local = check_searchsploit(executable=self.executable, validate=False)
        self.status = ProviderStatus("searchsploit", local.state.value)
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
                [self.executable, "--cve", match.cve_id, "-j"], capture_output=True,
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
