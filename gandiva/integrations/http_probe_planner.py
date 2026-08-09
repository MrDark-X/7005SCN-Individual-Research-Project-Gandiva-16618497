"""Curated, bounded HTTP endpoint probes for disclosure signatures."""

from dataclasses import dataclass
import hashlib
import http.client
import json
import logging
import re
import secrets
import ssl
from typing import Any, Callable
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from gandiva.models.http import WebEndpoint
from gandiva.models.http_probe import EndpointProbeEvidence

LOGGER = logging.getLogger(__name__)
DEFAULT_MAX_PROBES = 40
MAX_PROBE_BYTES = 64 * 1024
SENSITIVE_PROBE_BYTES = 8 * 1024
MAX_ROBOTS_PATHS = 5
MAX_SITEMAP_URLS = 1000

# One curated pass only: no discovered path is ever enqueued or crawled.
PROBE_PATHS: tuple[tuple[str, str, int], ...] = (
    ("diagnostic", "/server-status", 16384), ("diagnostic", "/server-info", 16384),
    ("diagnostic", "/debug/vars", 16384), ("diagnostic", "/debug/pprof/", 16384),
    ("api_docs", "/swagger-ui.html", 32768), ("api_docs", "/v3/api-docs", 32768),
    ("api_docs", "/openapi.json", 32768), ("api_docs", "/redoc", 32768),
    ("actuator", "/actuator", 16384), ("actuator", "/actuator/health", 16384),
    ("actuator", "/actuator/env", 8192),
    ("metrics", "/metrics", 32768), ("metrics", "/prometheus", 32768),
    ("health", "/health", 16384), ("health", "/healthz", 16384),
    ("health", "/status", 16384), ("health", "/api/health", 16384),
    ("source_control", "/.git/HEAD", 4096), ("source_control", "/.git/config", 8192),
    ("source_control", "/.svn/entries", 4096), ("source_control", "/.hg/requires", 4096),
    ("environment", "/.env", 8192), ("environment", "/.env.local", 8192),
    ("environment", "/.env.production", 8192),
    ("artifact", "/backup.zip", 4096), ("artifact", "/backup.tar.gz", 4096),
    ("artifact", "/config.php.bak", 8192), ("artifact", "/web.config.bak", 8192),
    ("artifact", "/database.sql", 8192), ("artifact", "/dump.sql", 8192),
    ("robots", "/robots.txt", 16384), ("sitemap", "/sitemap.xml", 65536),
)


@dataclass(frozen=True, slots=True)
class ProbePlannerConfig:
    """Bounds and TLS behavior for one endpoint probe plan."""

    connection_timeout: float = 5.0
    read_timeout: float = 10.0
    max_probes: int = DEFAULT_MAX_PROBES
    max_consecutive_failures: int = 3
    max_response_bytes: int = MAX_PROBE_BYTES
    user_agent: str = "Project-Gandiva/2.0"
    allow_untrusted_tls: bool = False

    def validate(self) -> None:
        if self.connection_timeout <= 0 or self.read_timeout <= 0:
            raise ValueError("HTTP probe timeouts must be greater than zero.")
        if not 1 <= self.max_probes <= 64:
            raise ValueError("HTTP endpoint probe limit must be between 1 and 64.")
        if not 1 <= self.max_consecutive_failures <= 10:
            raise ValueError("HTTP consecutive failure limit must be between 1 and 10.")
        if not 1024 <= self.max_response_bytes <= MAX_PROBE_BYTES:
            raise ValueError("HTTP endpoint response limit must be between 1 KiB and 64 KiB.")


@dataclass(frozen=True, slots=True)
class _Response:
    status: int
    content_type: str
    content_length: int | None
    content_disposition: str
    body: bytes
    truncated: bool


class HttpProbePlanner:
    """Run a fixed, deduplicated, non-recursive endpoint assessment."""

    def __init__(self, config: ProbePlannerConfig | None = None) -> None:
        self.config = config or ProbePlannerConfig()
        self.config.validate()

    def assess(self, endpoint: WebEndpoint) -> list[EndpointProbeEvidence]:
        """Return signature-only evidence; individual failures are non-fatal."""
        performed = 0
        results: list[EndpointProbeEvidence] = []
        baseline_path = f"/.__gandiva_absent_{secrets.token_hex(8)}"
        baseline: _Response | None = None
        consecutive_failures = 0
        try:
            baseline = self._request(endpoint, baseline_path, min(8192, self.config.max_response_bytes))
        except Exception as exc:
            LOGGER.debug("Soft-404 baseline unavailable for %s:%s (%s)", endpoint.target, endpoint.port, exc.__class__.__name__)
            consecutive_failures = 1
        performed += 1
        seen: set[str] = {baseline_path}
        for category, path, path_limit in PROBE_PATHS:
            if performed >= self.config.max_probes:
                break
            if path in seen:
                continue
            seen.add(path)
            performed += 1
            limit = min(path_limit, self.config.max_response_bytes)
            try:
                response = self._request(endpoint, path, limit)
                consecutive_failures = 0
                if _is_soft_404(baseline, response, baseline_path, path):
                    continue
                classified = _classify(category, path, response)
                if classified is None:
                    continue
                signature, severity, sensitive, metadata = classified
                results.append(EndpointProbeEvidence(
                    target=endpoint.target, url=f"{endpoint.scheme}://{endpoint.target}:{endpoint.port}{path}",
                    path=path, port=endpoint.port, scheme=endpoint.scheme,
                    status_code=response.status, content_type=response.content_type,
                    content_length=response.content_length, probe_type="bounded_get",
                    signature=signature, exposure_category=category,
                    sensitive_content_present=sensitive, truncated=response.truncated,
                    severity_hint=severity, metadata=metadata,
                ))
            except Exception as exc:
                LOGGER.debug("Endpoint probe failed for %s:%s%s (%s)", endpoint.target, endpoint.port, path, exc.__class__.__name__)
                consecutive_failures += 1
                if consecutive_failures >= self.config.max_consecutive_failures:
                    LOGGER.info("Stopped endpoint probes after %d consecutive failures for %s:%s",
                                consecutive_failures, endpoint.target, endpoint.port)
                    break
        LOGGER.info("Performed %d bounded endpoint probes for %s:%s", performed, endpoint.target, endpoint.port)
        return results

    def _request(self, endpoint: WebEndpoint, path: str, limit: int) -> _Response:
        connection_class: Callable[..., http.client.HTTPConnection]
        kwargs: dict[str, Any] = {"timeout": self.config.connection_timeout}
        if endpoint.scheme == "https":
            connection_class = http.client.HTTPSConnection
            context = ssl.create_default_context()
            if self.config.allow_untrusted_tls:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            kwargs["context"] = context
        else:
            connection_class = http.client.HTTPConnection
        connection = connection_class(endpoint.target, endpoint.port, **kwargs)
        try:
            connection.request("GET", path, headers={"User-Agent": self.config.user_agent,
                                                     "Accept": "text/plain,text/html,application/json,application/xml,*/*;q=0.1",
                                                     "Connection": "close"})
            if connection.sock is not None:
                connection.sock.settimeout(self.config.read_timeout)
            response = connection.getresponse()
            headers = {name.lower(): value for name, value in response.getheaders()}
            body = response.read(limit + 1)
            truncated = len(body) > limit
            body = body[:limit]
            try:
                length = int(headers["content-length"]) if "content-length" in headers else len(body)
            except ValueError:
                length = None
            return _Response(response.status, headers.get("content-type", "")[:256], length,
                             headers.get("content-disposition", "")[:256], body, truncated)
        finally:
            connection.close()


def _is_soft_404(baseline: _Response | None, candidate: _Response, baseline_path: str, path: str) -> bool:
    if baseline is None or baseline.status != candidate.status or candidate.status != 200:
        return False
    return _body_fingerprint(baseline.body, baseline_path) == _body_fingerprint(candidate.body, path)


def _body_fingerprint(body: bytes, path: str) -> str:
    text = body[:8192].decode("utf-8", errors="replace").lower().replace(path.lower(), "{path}")
    normalized = re.sub(r"\s+", " ", text).strip()
    return hashlib.sha256(normalized.encode()).hexdigest()


def _classify(category: str, path: str, response: _Response):
    if response.status < 200 or response.status >= 300:
        return None
    body = response.body.decode("utf-8", errors="replace")
    lowered = body.lower()
    if category == "diagnostic":
        if "apache server status for" in lowered or ("server version:" in lowered and "server uptime:" in lowered):
            return "Apache runtime status", "medium", True, {}
        if '"memstats"' in lowered and '"cmdline"' in lowered:
            return "Go debug variables", "high", True, {}
        if "profile" in lowered and "goroutine" in lowered and "heap" in lowered:
            return "Go pprof index", "high", True, {}
        if "apache server information" in lowered and "module name" in lowered:
            return "Apache server information", "high", True, {}
    elif category == "api_docs":
        if "swagger-ui" in lowered and ("swagger" in lowered or "openapi" in lowered):
            return "Swagger UI", "low", False, {}
        data = _json_object(body)
        if (isinstance(data.get("openapi"), str) or isinstance(data.get("swagger"), str)) and isinstance(data.get("paths"), dict):
            return "OpenAPI schema", "low", False, {"path_count": min(len(data["paths"]), 1000)}
        if "redoc" in lowered and "openapi" in lowered:
            return "ReDoc interface", "low", False, {}
    elif category == "actuator":
        data = _json_object(body)
        if path.endswith("/env") and ("propertySources" in data or "activeProfiles" in data):
            return "Spring Boot Actuator environment metadata", "high", True, {"endpoint_type": "environment"}
        if path.endswith("/health") and str(data.get("status", "")).upper() in {"UP", "DOWN", "OUT_OF_SERVICE", "UNKNOWN"}:
            detailed = any(key in data for key in ("components", "details"))
            return "Spring Boot Actuator health", "medium" if detailed else "low", detailed, {"endpoint_type": "health"}
        links = data.get("_links")
        if isinstance(links, dict) and any("actuator" in str(value).lower() for value in links.values()):
            return "Spring Boot Actuator root", "medium", False, {"endpoint_type": "root"}
    elif category == "metrics":
        content_type = response.content_type.lower()
        prometheus = "openmetrics-text" in content_type or ("# help " in lowered and "# type " in lowered)
        if prometheus:
            internal = any(marker in lowered for marker in ("process_", "jvm_", "go_memstats", "python_gc_"))
            return "Prometheus/OpenMetrics exposition", "medium" if internal else "low", internal, {"internal_metric_markers": internal}
    elif category == "health":
        stripped = lowered.strip().strip('"')
        if stripped in {"ok", "up", "healthy", "true"}:
            return None
        data = _json_object(body)
        sensitive_keys = sorted({str(key).lower() for key in _walk_keys(data)} & {
            "database", "db", "redis", "dependencies", "components", "hostname", "build", "version", "services"
        })
        if len(sensitive_keys) >= 2 or "components" in sensitive_keys or "dependencies" in sensitive_keys:
            return "Detailed dependency health metadata", "medium", True, {"indicator_names": sensitive_keys[:6]}
    elif category == "source_control":
        if path.endswith("/.git/HEAD") and re.match(r"^ref:\s+refs/(heads|tags)/[A-Za-z0-9._/-]+\s*$", body):
            return "Git HEAD reference", "high", True, {}
        if path.endswith("/.git/config") and "[core]" in lowered and "repositoryformatversion" in lowered:
            return "Git repository configuration", "high", True, {}
        if path.endswith("/.svn/entries") and (lowered.startswith("<?xml") and "svn:" in lowered or re.match(r"^\d+\s*\n", body)):
            return "Subversion working-copy metadata", "high", True, {}
        if path.endswith("/.hg/requires") and any(line.strip() in {"revlogv1", "store", "fncache", "dotencode"} for line in lowered.splitlines()):
            return "Mercurial repository metadata", "high", True, {}
    elif category == "environment":
        assignments = [match.group(1) for line in body.splitlines() if (match := re.match(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=", line))]
        strong = sum(any(marker in name for marker in ("APP_", "DB_", "DATABASE", "SECRET", "TOKEN", "KEY", "PASSWORD", "HOST", "PORT")) for name in assignments)
        if len(assignments) >= 3 and strong >= 2 and "<html" not in lowered:
            return "Environment-style configuration markers; values redacted", "critical", True, {"assignment_count": min(len(assignments), 100)}
    elif category == "artifact":
        content_type = response.content_type.lower()
        disposition = response.content_disposition.lower()
        if response.body.startswith(b"PK\x03\x04") or response.body.startswith(b"\x1f\x8b"):
            return "Backup archive signature", "high", True, {"artifact_category": "archive"}
        if "application/zip" in content_type or "application/gzip" in content_type or "attachment" in disposition:
            return "Downloadable backup artifact metadata", "high", True, {"artifact_category": "archive"}
        if any(marker in lowered for marker in ("-- mysql dump", "postgresql database dump", "create table ", "sqlite format 3")):
            return "Database dump signature", "critical", True, {"artifact_category": "database_dump"}
        if path.endswith(".bak") and any(marker in lowered for marker in ("<?php", "<configuration", "rewriteengine", "database_")):
            return "Configuration backup signature", "critical", True, {"artifact_category": "configuration_backup"}
    elif category == "robots":
        paths = []
        for line in body.splitlines()[:500]:
            match = re.match(r"^\s*(?:disallow|allow)\s*:\s*([^#\s]+)", line, re.I)
            if match:
                safe_path = _sensitive_path_category(match.group(1))
                if safe_path and safe_path not in paths:
                    paths.append(safe_path)
        if paths:
            return "Security-relevant robots.txt paths", "low", False, {"disclosed_paths": paths[:MAX_ROBOTS_PATHS], "path_count": min(len(paths), MAX_ROBOTS_PATHS)}
    elif category == "sitemap":
        if b"<!doctype" in response.body.lower() or b"<!entity" in response.body.lower():
            return None
        try:
            root = ET.fromstring(response.body)
        except ET.ParseError:
            return None
        local = root.tag.rsplit("}", 1)[-1].lower()
        if local not in {"urlset", "sitemapindex"}:
            return None
        locs = [node.text for node in root.iter() if node.tag.rsplit("}", 1)[-1].lower() == "loc" and node.text]
        return "Valid XML sitemap", "informational", False, {"url_count": min(len(locs), MAX_SITEMAP_URLS)}
    return None


def _json_object(body: str) -> dict[str, Any]:
    try:
        value = json.loads(body)
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


def _walk_keys(value: Any):
    if isinstance(value, dict):
        for key, nested in value.items():
            yield key
            yield from _walk_keys(nested)
    elif isinstance(value, list):
        for nested in value[:100]:
            yield from _walk_keys(nested)


def _sensitive_path_category(path: str) -> str:
    """Return a category-only path, discarding deeper potentially secret segments."""
    lowered = urlsplit(path).path.lower()
    if re.search(r"/api/internal(?:/|$)", lowered):
        return "/api/internal/..."
    match = re.search(r"(?:^|/)(admin|private|internal|backup|debug|staging)(?:/|$)", lowered)
    return f"/{match.group(1)}/..." if match else ""
