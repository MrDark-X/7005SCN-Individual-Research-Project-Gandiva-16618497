"""Non-fatal orchestration for dynamic vulnerability intelligence."""

from typing import Any, Mapping

from gandiva.intelligence.inventory import build_product_inventory
from gandiva.intelligence.kev import KevProvider
from gandiva.intelligence.models import ProviderStatus, VulnerabilityMatch
from gandiva.intelligence.nvd import NvdProvider
from gandiva.intelligence.searchsploit import SearchSploitProvider


class VulnerabilityIntelligenceEngine:
    def __init__(self, *, nvd: NvdProvider | None = None,
                 searchsploit: SearchSploitProvider | None = None,
                 kev: KevProvider | None = None, enable_nvd: bool = True,
                 enable_searchsploit: bool = True, enable_kev: bool = True,
                 enable_epss: bool = False) -> None:
        self.nvd, self.searchsploit, self.kev = nvd or NvdProvider(), searchsploit or SearchSploitProvider(), kev or KevProvider()
        self.enable_nvd, self.enable_searchsploit, self.enable_kev = enable_nvd, enable_searchsploit, enable_kev
        self.enable_epss = enable_epss

    def assess(self, result: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, str]]]:
        inventory = build_product_inventory(result)
        matches: dict[tuple[str, str, int | None, str, str], VulnerabilityMatch] = {}
        if self.enable_nvd:
            for item in inventory:
                for match in self.nvd.lookup(item):
                    if match.match_status in {"exact_match", "probable_match"}:
                        if self.enable_searchsploit:
                            match = self.searchsploit.enrich(match)
                        if self.enable_kev:
                            match = self.kev.enrich(match)
                        matches[(match.cve_id, match.target, match.port,
                                 match.product.lower(), match.cpe.lower())] = match
        statuses = {
            "nvd": (self.nvd.status if self.enable_nvd else ProviderStatus("nvd", "disabled")).to_dict(),
            "searchsploit": (self.searchsploit.status if self.enable_searchsploit else ProviderStatus("searchsploit", "disabled")).to_dict(),
            "cisa_kev": (self.kev.status if self.enable_kev else ProviderStatus("cisa_kev", "disabled")).to_dict(),
            "epss": ProviderStatus("epss", "disabled" if not self.enable_epss else "unavailable", "Provider interface reserved for optional enrichment").to_dict(),
        }
        return [item.to_dict() for item in inventory], [item.to_dict() for item in matches.values()], statuses
