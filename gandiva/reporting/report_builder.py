"""Central orchestration for pure presentation-layer report generation."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

from gandiva.reporting.csv_report import render_csv
from gandiva.reporting.html_report import render_html
from gandiva.reporting.markdown_report import render_markdown
from gandiva.models.traffic_status import build_traffic_status
from gandiva.utils.redaction import redact_sensitive, redact_text

LOGGER = logging.getLogger(__name__)
REPORT_FORMATS = ("html", "markdown", "csv")
_EXTENSIONS = {"html": ".html", "markdown": ".md", "csv": ".csv"}


@dataclass(frozen=True, slots=True)
class ReportGenerationResult:
    """Successful output paths and isolated per-format failures."""

    paths: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


class ReportBuilder:
    """Generate reports from an existing unified assessment dictionary."""

    def __init__(self, result: Mapping[str, Any]) -> None:
        self.result = _normalise(redact_sensitive(dict(result)))

    def generate(self, formats: Sequence[str], output_dir: Path = Path("outputs/reports")) -> ReportGenerationResult:
        """Generate requested formats independently without changing the result."""
        requested = _expand_formats(formats)
        if not requested:
            return ReportGenerationResult()
        directory = output_dir.resolve()
        paths: dict[str, str] = {}
        errors: dict[str, str] = {}
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            message = f"Could not create report directory {output_dir}: {exc}"
            return ReportGenerationResult(errors={name: message for name in requested})
        renderers: dict[str, Callable[[Mapping[str, Any]], str]] = {
            "html": render_html, "markdown": render_markdown, "csv": render_csv,
        }
        basename = safe_report_basename(self.result)
        for name in requested:
            try:
                destination = safe_report_path(directory, basename, _EXTENSIONS[name])
                destination.write_text(renderers[name](self.result), encoding="utf-8", newline="")
                paths[name] = str(destination)
            except Exception as exc:
                diagnostic = redact_text(str(exc))
                LOGGER.warning("Could not generate %s report: %s", name, diagnostic)
                errors[name] = diagnostic
        return ReportGenerationResult(paths=paths, errors=errors)


def safe_report_basename(result: Mapping[str, Any]) -> str:
    """Return a deterministic basename containing only safe characters."""
    target = str(result.get("scan_target") or result.get("input_target") or "unknown")
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("._-") or "unknown"
    safe_target = safe_target[:120]
    timestamp = str(result.get("scanned_at") or "")
    safe_timestamp = re.sub(r"[^0-9TZ]", "", timestamp)
    if not safe_timestamp:
        safe_timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"gandiva_{safe_target}_{safe_timestamp}"


def safe_report_path(directory: Path, basename: str, extension: str) -> Path:
    """Resolve a report path and enforce containment in the output directory."""
    if extension not in _EXTENSIONS.values():
        raise ValueError("Unsupported report extension.")
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", basename).strip(".") or "gandiva_report"
    root = directory.resolve()
    candidate = (root / f"{safe_name}{extension}").resolve()
    if candidate.parent != root:
        raise ValueError("Unsafe report output path.")
    return candidate


def _expand_formats(formats: Sequence[str]) -> list[str]:
    names = [str(item).lower() for item in formats]
    if "all" in names:
        return list(REPORT_FORMATS)
    result = []
    for name in names:
        if name == "json":
            continue
        if name not in REPORT_FORMATS:
            raise ValueError(f"Unsupported report format: {name}")
        if name not in result:
            result.append(name)
    return result


def _normalise(result: dict[str, Any]) -> dict[str, Any]:
    """Drop malformed collection members while preserving scalar evidence."""
    for key in ("hosts", "services", "http_assessments", "tls_assessments",
                "traffic_assessments", "findings", "vulnerabilities", "correlations",
                "product_inventory"):
        value = result.get(key, [])
        result[key] = [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []
    summary = result.get("summary")
    result["summary"] = dict(summary) if isinstance(summary, Mapping) else {}
    result["traffic_status"] = build_traffic_status(
        result.get("traffic_source"), result["traffic_assessments"],
        result["findings"], result["correlations"],
    ).to_dict()
    result["report_generated_at"] = datetime.now(timezone.utc).isoformat()
    return result
