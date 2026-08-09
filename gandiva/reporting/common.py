"""Shared safe presentation helpers."""

from typing import Any, Mapping

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")


def records(result: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    value = result.get(key, [])
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def ordered_findings(result: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    order = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
    return sorted(records(result, "findings"), key=lambda item: order.get(text(item.get("severity")).lower(), 99))


def recommendations(result: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    for key in ("findings", "vulnerabilities", "correlations"):
        for item in records(result, key):
            value = text(item.get("recommendation"))
            if key == "vulnerabilities" and not value:
                value = text(item.get("remediation"))
            marker = value.casefold()
            if value and marker not in seen:
                seen.add(marker)
                values.append(value)
    return values


def severity_counts(result: Mapping[str, Any], correlations: bool = False) -> dict[str, int]:
    summary = result.get("summary", {})
    key = "correlations_by_severity" if correlations else "by_severity"
    stored = summary.get(key, {}) if isinstance(summary, Mapping) else {}
    if isinstance(stored, Mapping):
        return {severity: integer(stored.get(severity)) for severity in SEVERITY_ORDER}
    return {severity: 0 for severity in SEVERITY_ORDER}


def text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return ""


def integer(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
