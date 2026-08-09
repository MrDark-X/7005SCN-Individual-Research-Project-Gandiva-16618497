"""Bounded optional client for the NVD CVE API 2.0."""

import json
import os
import re
from typing import Any, Callable, Mapping
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from gandiva.intelligence.models import ProductInventoryItem, ProviderStatus, VulnerabilityMatch
from gandiva.utils.redaction import redact_text

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdProvider:
    """Query NVD once per unique CPE with bounded I/O and scan-local caching."""

    def __init__(self, *, timeout: float = 6.0, max_bytes: int = 2_000_000,
                 opener: Callable[..., Any] = urlopen, api_key: str | None = None,
                 max_queries: int = 10) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.opener = opener
        self.api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "")
        self.max_queries = max(1, max_queries)
        self._queries = 0
        self._cache: dict[str, Any] = {}
        self.status = ProviderStatus("nvd", "not_assessed", "No eligible CPE queried")

    def lookup(self, item: ProductInventoryItem) -> tuple[VulnerabilityMatch, ...]:
        """Return applicable or conservatively probable CVEs for a reliable CPE."""
        if not item.cpe:
            return ()
        if item.cpe in self._cache:
            cached = self._cache[item.cpe]
            return tuple(_parse_nvd(cached, item)) if cached is not None else ()
        if self._queries >= self.max_queries:
            self.status = ProviderStatus("nvd", "partial", "Per-scan NVD query limit reached")
            return ()
        self._queries += 1
        headers = {"Accept": "application/json", "User-Agent": "Project-Gandiva/2.1"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        query = urlencode({"cpeName": item.cpe, "resultsPerPage": 500})
        request = Request(f"{NVD_URL}?{query}&isVulnerable", headers=headers)
        try:
            with self.opener(request, timeout=self.timeout) as response:
                payload = response.read(self.max_bytes + 1)
            if len(payload) > self.max_bytes:
                raise ValueError("NVD response exceeded the configured size limit")
            data = json.loads(payload.decode("utf-8"))
            matches = tuple(_parse_nvd(data, item))
            self._cache[item.cpe] = data
            self.status = ProviderStatus("nvd", "available", "NVD API query completed")
        except Exception as exc:
            status = "rate_limited" if isinstance(exc, HTTPError) and exc.code in {403, 429} else "error"
            self.status = ProviderStatus("nvd", status, f"{exc.__class__.__name__}: provider unavailable")
            matches = ()
            self._cache[item.cpe] = None
        return matches


def _parse_nvd(data: Any, item: ProductInventoryItem) -> list[VulnerabilityMatch]:
    if not isinstance(data, Mapping):
        return []
    results = []
    wrappers = data.get("vulnerabilities", []) if isinstance(data.get("vulnerabilities"), list) else []
    for wrapper in wrappers[:500]:
        cve = wrapper.get("cve", {}) if isinstance(wrapper, Mapping) else {}
        if not isinstance(cve, Mapping) or not str(cve.get("id", "")).startswith("CVE-"):
            continue
        status, confidence, expression = _applicability(cve.get("configurations"), item)
        if status in {"not_affected", "unknown"}:
            continue
        score = _cvss(cve.get("metrics"))
        descriptions = cve.get("descriptions", [])
        description = next((str(value.get("value", "")) for value in descriptions
                            if isinstance(value, Mapping) and value.get("lang") == "en"), "")
        weaknesses = cve.get("weaknesses", [])
        cwes = tuple(sorted({str(desc.get("value")) for weakness in weaknesses if isinstance(weakness, Mapping)
                            for desc in weakness.get("description", []) if isinstance(desc, Mapping)
                            and str(desc.get("value", "")).startswith("CWE-")}))
        references = tuple(_safe_reference(str(value.get("url"))) for value in cve.get("references", [])
                           if isinstance(value, Mapping) and str(value.get("url", "")).startswith(("https://", "http://")))[:20]
        vendor, product = _cpe_parts(item.cpe)
        results.append(VulnerabilityMatch(
            cve_id=str(cve["id"]), title=str(cve["id"]), description=redact_text(description[:4000]),
            target=item.target, port=item.port, protocol=item.protocol, vendor=vendor,
            product=item.product or product, detected_version=item.version,
            normalized_version=_normalize_version(item.version), cpe=item.cpe,
            affected_version_expression=expression, match_status=status, match_confidence=confidence,
            cvss_version=score[0], cvss_score=score[1], cvss_severity=score[2], cvss_vector=score[3],
            cwe_ids=cwes, references=references,
            source_metadata={"provider": "NVD", "published": str(cve.get("published", ""))[:40]},
            priority=_priority(score[2], confidence),
        ))
    return results


def _applicability(configurations: Any, item: ProductInventoryItem) -> tuple[str, str, str]:
    if not item.version:
        return "insufficient_version", "low", "Detected product has no reliable version"
    configurations_list = configurations if isinstance(configurations, list) else []
    candidates: list[Mapping[str, Any]] = []
    for config in configurations_list:
        if isinstance(config, Mapping):
            candidates.extend(_cpe_matches(config.get("nodes", [])))
    relevant = [match for match in candidates if _same_product(str(match.get("criteria", "")), item.cpe)]
    if not relevant:
        return "unknown", "low", "No aligned CPE applicability statement"
    distro_uncertain = _distribution_qualified(item.version)
    complex_configuration = _has_and_node(configurations_list)
    for match in relevant:
        expression = _range_expression(match)
        if not bool(match.get("vulnerable", True)):
            continue
        affected = _version_in_range(item.version, match)
        if affected is False:
            continue
        if affected is None or distro_uncertain or complex_configuration:
            return "probable_match", "medium", expression
        return "exact_match", "high", expression
    return "not_affected", "high", "Outside NVD CPE applicability range"


def _version_in_range(version: str, match: Mapping[str, Any]) -> bool | None:
    if not version:
        return None
    value = _version_tuple(version)
    if value is None:
        return None
    checks = (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
              ("versionEndIncluding", "<="), ("versionEndExcluding", "<"))
    for key, operator in checks:
        if key not in match:
            continue
        bound = _version_tuple(str(match[key]))
        if bound is None:
            return None
        comparison = _compare_versions(value, bound)
        if operator == ">=" and comparison < 0 or operator == ">" and comparison <= 0 or operator == "<=" and comparison > 0 or operator == "<" and comparison >= 0:
            return False
    if not any(key in match for key, _operator in checks):
        parts = str(match.get("criteria", "")).split(":")
        criterion_version = parts[5] if len(parts) > 5 else "*"
        if criterion_version not in {"", "*", "-"}:
            bound = _version_tuple(criterion_version)
            return _compare_versions(value, bound) == 0 if bound is not None else None
    return True


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = re.match(r"^\s*(\d+(?:\.\d+)*)\s*$", value)
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def _normalize_version(value: str) -> str:
    parsed = _version_tuple(value)
    return ".".join(str(part) for part in parsed) if parsed else ""


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """Compare numeric versions after normalizing insignificant trailing zeros."""
    length = max(len(left), len(right))
    normalized_left = left + (0,) * (length - len(left))
    normalized_right = right + (0,) * (length - len(right))
    return (normalized_left > normalized_right) - (normalized_left < normalized_right)


def _cpe_matches(nodes: Any, *, negated: bool = False) -> list[Mapping[str, Any]]:
    """Collect non-negated CPE applicability records from nested NVD nodes."""
    results: list[Mapping[str, Any]] = []
    for node in nodes if isinstance(nodes, list) else []:
        if not isinstance(node, Mapping):
            continue
        node_negated = negated or bool(node.get("negate", False))
        if not node_negated:
            results.extend(match for match in node.get("cpeMatch", []) if isinstance(match, Mapping))
        results.extend(_cpe_matches(node.get("children", []), negated=node_negated))
        results.extend(_cpe_matches(node.get("nodes", []), negated=node_negated))
    return results


def _has_and_node(configurations: list[Any]) -> bool:
    """Identify applicability that depends on additional platform conditions."""
    def contains(nodes: Any) -> bool:
        for node in nodes if isinstance(nodes, list) else []:
            if not isinstance(node, Mapping):
                continue
            if str(node.get("operator", "OR")).upper() == "AND":
                return True
            if contains(node.get("children", [])) or contains(node.get("nodes", [])):
                return True
        return False
    return any(contains(config.get("nodes", [])) for config in configurations
               if isinstance(config, Mapping))


def _distribution_qualified(value: str) -> bool:
    """Recognize explicit distribution package markers without substring guesses."""
    return bool(re.search(r"(?i)(?:^|[\s+._-])(ubuntu|debian|rhel|suse|el\d+)(?:$|[\s+._-])", value))


def _range_expression(match: Mapping[str, Any]) -> str:
    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    return ", ".join(f"{key}={match[key]}" for key in keys if key in match) or str(match.get("criteria", ""))[:300]


def _same_product(left: str, right: str) -> bool:
    a, b = _cpe_parts(left), _cpe_parts(right)
    return bool(a[1] and a[1] == b[1] and (not a[0] or not b[0] or a[0] == b[0]))


def _cpe_parts(cpe: str) -> tuple[str, str]:
    parts = cpe.split(":")
    return (parts[3].lower(), parts[4].lower()) if len(parts) > 4 else ("", "")


def _cvss(metrics: Any) -> tuple[str, float | None, str, str]:
    if not isinstance(metrics, Mapping):
        return "", None, "unknown", ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if not isinstance(entries, list) or not entries:
            continue
        entry = next((item for item in entries if isinstance(item, Mapping)
                      and str(item.get("type", "")).lower() == "primary"), entries[0])
        data = entry.get("cvssData", {}) if isinstance(entry, Mapping) else {}
        if isinstance(data, Mapping):
            raw = data.get("baseScore")
            try:
                score = float(raw)
            except (TypeError, ValueError):
                score = None
            severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or _severity(score)).lower()
            return str(data.get("version", "")), score, severity, str(data.get("vectorString", ""))[:300]
    return "", None, "unknown", ""


def _severity(score: float | None) -> str:
    if score is None: return "unknown"
    if score >= 9: return "critical"
    if score >= 7: return "high"
    if score >= 4: return "medium"
    if score > 0: return "low"
    return "informational"


def _priority(severity: str, confidence: str) -> str:
    if severity == "critical" and confidence == "high": return "urgent"
    if severity in {"critical", "high"}: return "high"
    if severity == "medium": return "moderate"
    return "routine"


def _safe_reference(value: str) -> str:
    """Bound external references and discard query/fragment credential channels."""
    parsed = urlsplit(value[:1000])
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))[:500]
