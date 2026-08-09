"""Detection Matrix v2.1 semantics, separate from evidence collection."""

from dataclasses import dataclass, replace
from typing import Any, Mapping

from gandiva.core.scope import internet_exposure_for_scope


@dataclass(frozen=True, slots=True)
class RulePolicy:
    """Presentation and validation semantics for one static matrix rule."""

    finding_class: str
    base_severity: str
    validation_state: str
    scope_changes_severity: bool = False
    vulnerability_intelligence_applies: bool = False
    false_positive_control: str = "Requires the rule's documented evidence gate."


def _build_policies() -> dict[str, RulePolicy]:
    policies: dict[str, RulePolicy] = {}

    def add(prefix: str, count: int, policy: RulePolicy) -> None:
        for number in range(1, count + 1):
            policies[f"GDV-{prefix}-{number:03d}"] = policy

    observation = RulePolicy(
        "observation", "informational", "observed", False, True,
        "Identification alone does not establish vulnerability.",
    )
    add("NET", 21, RulePolicy("misconfiguration", "high", "confirmed"))
    for number in range(1, 7):
        policies[f"GDV-NET-{number:03d}"] = observation
    policies["GDV-NET-007"] = RulePolicy(
        "exposure", "low", "observed", True, False,
        "Reachability is not compromise or confirmed Internet exposure.",
    )
    policies["GDV-NET-008"] = RulePolicy(
        "exposure", "low", "observed", True, False,
        "Administrative reachability is not itself a vulnerability.",
    )
    policies["GDV-NET-011"] = RulePolicy(
        "vulnerability", "high", "confirmed", False, True,
        "Requires active SMBv1 negotiation, not a port inference.",
    )
    for number, severity in {9:"high", 10:"high", 12:"high", 13:"medium",
                             14:"critical", 15:"critical", 16:"high", 17:"critical",
                             18:"high", 19:"high", 20:"critical", 21:"high"}.items():
        key = f"GDV-NET-{number:03d}"
        policies[key] = replace(policies[key], base_severity=severity)

    add("WEB", 37, RulePolicy("misconfiguration", "medium", "indicated"))
    for number in (6, 32, 33, 34, 35, 36):
        policies[f"GDV-WEB-{number:03d}"] = observation
    for number in (2, 3, 4, 5, 13, 14, 15, 16, 17, 37):
        policies[f"GDV-WEB-{number:03d}"] = RulePolicy(
            "hardening", "low" if number in (5, 13, 14, 15, 37) else "medium",
            "observed", False, False,
            "A missing or permissive control is not proof of exploitation.",
        )
    policies["GDV-WEB-024"] = RulePolicy(
        "exposure", "low", "confirmed", False, False,
        "Requires a product-specific documentation signature.",
    )
    policies["GDV-WEB-031"] = RulePolicy("observation", "low", "observed")
    for number in (28, 29, 30):
        policies[f"GDV-WEB-{number:03d}"] = RulePolicy(
            "misconfiguration", "high" if number != 29 else "critical", "confirmed",
            False, False, "Requires bounded signatures; HTTP 200 alone is insufficient.",
        )
    web_severities = {
        1:"medium", 2:"medium", 3:"medium", 4:"medium", 5:"low", 6:"low",
        7:"medium", 8:"medium", 9:"low", 10:"medium", 11:"medium", 12:"medium",
        13:"low", 14:"low", 15:"low", 16:"medium", 17:"medium", 18:"medium",
        19:"high", 20:"low", 21:"medium", 22:"medium", 23:"medium", 24:"low",
        25:"low", 26:"low", 27:"low", 28:"high", 29:"critical", 30:"high",
        31:"low", 32:"informational", 33:"informational", 34:"informational",
        35:"informational", 36:"informational", 37:"low",
    }
    for number, severity in web_severities.items():
        key = f"GDV-WEB-{number:03d}"
        policies[key] = replace(policies[key], base_severity=severity)

    add("TLS", 16, RulePolicy("misconfiguration", "medium", "confirmed"))
    severities = {1: "high", 2: "medium", 3: "high", 4: "high", 5: "medium",
                  6: "high", 7: "medium", 8: "high", 9: "high", 10: "critical",
                  11: "high", 12: "medium", 13: "medium", 14: "medium",
                  15: "informational", 16: "medium"}
    for number, severity in severities.items():
        key = f"GDV-TLS-{number:03d}"
        policies[key] = replace(policies[key], base_severity=severity)
    policies["GDV-TLS-015"] = RulePolicy(
        "hardening", "informational", "observed", False, False,
        "OCSP absence is not certificate compromise.",
    )

    add("TRF", 26, RulePolicy(
        "passive_evidence", "medium", "observed", False, False,
        "Passive protocol evidence does not prove compromise.",
    ))
    for number in (10, 14, 17, 18):
        policies[f"GDV-TRF-{number:03d}"] = RulePolicy(
            "passive_evidence", "informational", "observed"
        )
    for number in (2, 4, 6, 8, 22, 23, 24, 25, 26):
        key = f"GDV-TRF-{number:03d}"
        policies[key] = replace(policies[key], validation_state="confirmed")
    traffic_severities = {
        1:"medium", 2:"high", 3:"informational", 4:"critical", 5:"low",
        6:"critical", 7:"high", 8:"high", 9:"high", 10:"informational",
        11:"low", 12:"medium", 13:"high", 14:"informational", 15:"medium",
        16:"medium", 17:"informational", 18:"informational", 19:"medium",
        20:"medium", 21:"high", 22:"medium", 23:"medium", 24:"high",
        25:"critical", 26:"high",
    }
    for number, severity in traffic_severities.items():
        key = f"GDV-TRF-{number:03d}"
        policies[key] = replace(policies[key], base_severity=severity)

    add("COR", 20, RulePolicy(
        "correlation", "high", "confirmed", False, False,
        "Independent evidence must align by target and meaningful endpoint.",
    ))
    return policies


RULE_POLICIES = _build_policies()


def enrich_finding(finding: Mapping[str, Any], scope: str) -> dict[str, Any]:
    """Apply v2.1 context while preserving detector-specific evidence."""
    result = dict(finding)
    identifier = str(result.get("finding_id") or result.get("correlation_id") or "")
    policy = RULE_POLICIES.get(identifier)
    if policy is None:
        return result
    current_severity = str(result.get("severity") or policy.base_severity).lower()
    severity = policy.base_severity
    if identifier in {"GDV-NET-007", "GDV-NET-008"}:
        severity = "medium" if scope == "public" else (
            "informational" if scope == "loopback" else "low"
        )
    elif identifier.startswith("GDV-COR-"):
        severity = current_severity
    elif identifier == "GDV-TRF-024" and current_severity == "informational":
        severity = current_severity
    elif identifier in {"GDV-WEB-009", "GDV-WEB-010", "GDV-WEB-012", "GDV-WEB-015",
                        "GDV-WEB-023", "GDV-WEB-025", "GDV-WEB-026", "GDV-WEB-027",
                        "GDV-WEB-030", "GDV-WEB-037", "GDV-COR-003", "GDV-COR-005"}:
        severity = _higher_severity(severity, current_severity)
    result.update({
        "severity": severity,
        "finding_class": policy.finding_class,
        "validation_state": policy.validation_state,
        "target_scope": scope,
        "internet_exposure": internet_exposure_for_scope(scope),
        "exploitability_status": "not_applicable",
        "priority": _priority(policy.finding_class, severity, scope),
    })
    if identifier == "GDV-NET-008":
        result["title"] = "Administrative service reachable"
    return result


def _higher_severity(left: str, right: str) -> str:
    order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return right if order.get(right, -1) > order.get(left, -1) else left


def _priority(finding_class: str, severity: str, scope: str) -> str:
    """Derive triage priority without rewriting intrinsic finding severity."""
    if finding_class == "observation":
        return "routine"
    if severity == "critical":
        return "urgent"
    if severity == "high":
        return "high"
    if severity == "medium" or finding_class == "exposure" and scope == "public":
        return "moderate"
    return "routine"
