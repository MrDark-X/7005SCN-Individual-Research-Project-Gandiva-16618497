"""Bounded CISA Known Exploited Vulnerabilities enrichment."""

from dataclasses import replace
import json
from typing import Any, Callable, Mapping
from urllib.request import Request, urlopen

from gandiva.intelligence.models import ProviderStatus, VulnerabilityMatch

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KevProvider:
    def __init__(self, *, timeout: float = 6.0, max_bytes: int = 5_000_000,
                 opener: Callable[..., Any] = urlopen) -> None:
        self.timeout, self.max_bytes, self.opener = timeout, max_bytes, opener
        self.status = ProviderStatus("cisa_kev", "not_assessed", "No CVE required catalog lookup")
        self._catalog: dict[str, Mapping[str, Any]] | None = None
        self._loaded = False

    def enrich(self, match: VulnerabilityMatch) -> VulnerabilityMatch:
        catalog = self._load()
        if catalog is None:
            return match
        record = catalog.get(match.cve_id)
        if record is None:
            return replace(match, cisa_kev=False, known_ransomware_use=False)
        ransomware = str(record.get("knownRansomwareCampaignUse", "")).lower() == "known"
        return replace(match, cisa_kev=True, kev_date_added=str(record.get("dateAdded", ""))[:40],
                       known_ransomware_use=ransomware, exploitability_status="known_exploited",
                       priority="urgent")

    def _load(self) -> dict[str, Mapping[str, Any]] | None:
        if self._loaded:
            return self._catalog
        self._loaded = True
        try:
            request = Request(KEV_URL, headers={"User-Agent": "Project-Gandiva/2.1"})
            with self.opener(request, timeout=self.timeout) as response:
                payload = response.read(self.max_bytes + 1)
            if len(payload) > self.max_bytes:
                raise ValueError("KEV response exceeded limit")
            data = json.loads(payload.decode("utf-8"))
            rows = data.get("vulnerabilities", []) if isinstance(data, Mapping) else []
            self._catalog = {str(row.get("cveID")): row for row in rows if isinstance(row, Mapping) and row.get("cveID")}
            self.status = ProviderStatus("cisa_kev", "available")
        except Exception as exc:
            self.status = ProviderStatus("cisa_kev", "unavailable", f"{exc.__class__.__name__}: catalog unavailable")
            return None
        return self._catalog
