"""HTTP service selection and web hardening detections."""

import logging
import re
from typing import Any, Final, Mapping, Sequence
from urllib.parse import urlsplit

from gandiva.models.finding import Finding
from gandiva.models.http import HttpResponseEvidence, WebEndpoint
from gandiva.models.http_probe import EndpointProbeEvidence
from gandiva.intelligence.models import TechnologyFingerprint
CORS_TEST_ORIGIN = "https://gandiva.invalid"

LOGGER = logging.getLogger(__name__)

COMMON_WEB_PORTS: Final[Mapping[int, str]] = {
    80: "http",
    443: "https",
    8000: "http",
    8080: "http",
    8443: "https",
}
_VERSION_BANNER = re.compile(r"^[A-Za-z][A-Za-z0-9 ._-]*/v?\d[^\r\n]*$")
_INDEX_TITLE = re.compile(
    r"<(?:title|h1)[^>]*>\s*(?:index of|directory listing(?:\s+for|\s*--))",
    re.IGNORECASE,
)
_PARENT_LINK = re.compile(
    r"(?:href\s*=\s*['\"]\.\.?/['\"]|>\s*(?:parent directory|to parent directory)\s*<)",
    re.IGNORECASE,
)


def discover_web_endpoints(scan_result: Mapping[str, Any]) -> list[WebEndpoint]:
    """Select open TCP services that Nmap indicates may speak HTTP."""
    endpoints: list[WebEndpoint] = []
    default_target = str(scan_result.get("scan_target", ""))
    hosts = scan_result.get("hosts", [])
    if not isinstance(hosts, list):
        return endpoints

    seen: set[tuple[str, int, str]] = set()
    for host in hosts:
        if not isinstance(host, dict):
            continue
        target = default_target or str(
            host.get("hostname") or host.get("target_address") or ""
        )
        services = host.get("services", [])
        if not target or not isinstance(services, list):
            continue
        for service in services:
            if not isinstance(service, dict):
                continue
            if service.get("protocol") != "tcp" or service.get("port_state") != "open":
                continue
            port = _port_number(service.get("port_number"))
            service_name = str(service.get("service_name", "")).lower()
            scheme = _web_scheme(port, service_name)
            if scheme is None:
                continue
            key = (target, port, scheme)
            if key not in seen:
                seen.add(key)
                endpoints.append(WebEndpoint(target=target, port=port, scheme=scheme))

    LOGGER.info("Selected %d Nmap-discovered HTTP endpoints", len(endpoints))
    return endpoints


def detect_web_findings(
    assessments: Sequence[HttpResponseEvidence],
    endpoint_probes: Sequence[EndpointProbeEvidence] = (),
) -> list[dict[str, Any]]:
    """Generate serialisable web findings from collected HTTP evidence."""
    findings: list[Finding] = []
    https_targets = {
        assessment.target
        for assessment in assessments
        if assessment.scheme == "https"
    }
    for assessment in assessments:
        if not assessment.available:
            continue
        if assessment.scheme == "http" and assessment.target not in https_targets:
            findings.append(_http_without_https(assessment))
        findings.extend(_header_findings(assessment))
        if _meaningful_server_banner(assessment.server_header):
            findings.append(_server_banner_finding(assessment))
        if _directory_listing(assessment.response_body):
            findings.append(_directory_listing_finding(assessment))
        findings.extend(_extended_web_findings(assessment))
        findings.extend(_v2_b1_findings(assessment))

    findings.extend(_endpoint_probe_findings(endpoint_probes))
    fingerprints = fingerprint_web_technologies(assessments, endpoint_probes)
    findings.extend(_technology_findings(fingerprints))

    LOGGER.info("Generated %d web findings", len(findings))
    return [finding.to_dict() for finding in findings]


def _web_scheme(port: int, service_name: str) -> str | None:
    """Infer a scheme from common ports or explicit Nmap HTTP naming."""
    if "https" in service_name or "ssl/http" in service_name:
        return "https"
    if service_name == "http" or service_name.startswith("http-"):
        return "https" if port in {443, 8443} else "http"
    return COMMON_WEB_PORTS.get(port)


def _header_findings(assessment: HttpResponseEvidence) -> list[Finding]:
    """Create applicable missing-header hardening findings."""
    headers = {name.lower(): value for name, value in assessment.response_headers.items()}
    findings: list[Finding] = []
    if assessment.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            _missing_header_finding(
                assessment,
                finding_id="GDV-WEB-002",
                title="Missing Strict-Transport-Security",
                header="Strict-Transport-Security",
                severity="medium",
                description=(
                    "The HTTPS response does not advertise HSTS. This is a transport "
                    "security hardening weakness, not evidence of confirmed exploitation."
                ),
                recommendation=(
                    "After confirming all content is available over HTTPS, add a suitable "
                    "Strict-Transport-Security policy."
                ),
            )
        )
    rules = (
        (
            "content-security-policy",
            "GDV-WEB-003",
            "Missing Content-Security-Policy",
            "Content-Security-Policy",
            "medium",
            "The response lacks a Content-Security-Policy header, reducing browser-side defence in depth.",
            "Define and deploy a restrictive Content-Security-Policy appropriate to the application.",
        ),
        (
            "x-frame-options",
            "GDV-WEB-004",
            "Missing X-Frame-Options",
            "X-Frame-Options",
            "medium",
            "The response lacks X-Frame-Options, which is a clickjacking hardening weakness.",
            "Set X-Frame-Options to DENY or SAMEORIGIN, or enforce equivalent CSP frame-ancestors controls.",
        ),
        (
            "x-content-type-options",
            "GDV-WEB-005",
            "Missing X-Content-Type-Options",
            "X-Content-Type-Options",
            "low",
            "The response lacks X-Content-Type-Options, which is a browser content-type hardening weakness.",
            "Set X-Content-Type-Options to nosniff.",
        ),
    )
    for key, finding_id, title, header, severity, description, recommendation in rules:
        if key not in headers:
            findings.append(
                _missing_header_finding(
                    assessment,
                    finding_id=finding_id,
                    title=title,
                    header=header,
                    severity=severity,
                    description=description,
                    recommendation=recommendation,
                )
            )
    return findings


def _missing_header_finding(
    assessment: HttpResponseEvidence,
    *,
    finding_id: str,
    title: str,
    header: str,
    severity: str,
    description: str,
    recommendation: str,
) -> Finding:
    """Build a missing security-header finding."""
    return _finding(
        assessment,
        finding_id=finding_id,
        title=title,
        description=description,
        severity=severity,
        confidence="high",
        evidence=f"{header} header was absent from the HTTP response.",
        recommendation=recommendation,
    )


def _http_without_https(assessment: HttpResponseEvidence) -> Finding:
    """Build the cleartext-only HTTP availability finding."""
    return _finding(
        assessment,
        finding_id="GDV-WEB-001",
        title="HTTP available without HTTPS",
        description=(
            "The host returned an HTTP response and Nmap did not discover a "
            "corresponding HTTPS service. Cleartext transport may expose data in transit."
        ),
        severity="medium",
        confidence="medium",
        evidence=f"HTTP responded on port {assessment.port}; no HTTPS service was discovered.",
        recommendation="Provide HTTPS for the service and redirect HTTP clients after HTTPS is correctly configured.",
    )


def _meaningful_server_banner(value: str) -> bool:
    """Require a product/version-shaped Server value."""
    return bool(value.strip() and _VERSION_BANNER.fullmatch(value.strip()))


def _server_banner_finding(assessment: HttpResponseEvidence) -> Finding:
    """Build a server product/version disclosure finding."""
    return _finding(
        assessment,
        finding_id="GDV-WEB-006",
        title="Server software banner exposed",
        description=(
            "The Server header meaningfully exposes software product and version "
            "information, which can assist targeted reconnaissance."
        ),
        severity="low",
        confidence="high",
        evidence=f"Server: {assessment.server_header}",
        recommendation="Configure the web server or proxy to suppress detailed product and version information.",
    )


def _directory_listing(body: str) -> bool:
    """Conservatively recognise common generated directory indexes."""
    return bool(_INDEX_TITLE.search(body) and _PARENT_LINK.search(body))


def _directory_listing_finding(assessment: HttpResponseEvidence) -> Finding:
    """Build a directory-index exposure finding."""
    return _finding(
        assessment,
        finding_id="GDV-WEB-008",
        title="Directory listing detected",
        description=(
            "The response contains multiple indicators of an automatically generated "
            "directory listing, which may disclose files and directory structure."
        ),
        severity="medium",
        confidence="high",
        evidence="Response contained an index/directory-listing title and a parent-directory link.",
        recommendation="Disable automatic directory indexing and explicitly publish only intended resources.",
    )


def _extended_web_findings(assessment: HttpResponseEvidence) -> list[Finding]:
    """Evaluate confirmed method, page, cookie, and CORS evidence."""
    findings: list[Finding] = []
    if assessment.trace_status_code == 200:
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-007", title="HTTP TRACE method enabled",
            description="The web server accepts the TRACE method, which may increase exposure to certain client-side or diagnostic abuse scenarios.",
            severity="medium", confidence="high",
            evidence="A safe TRACE request was accepted with HTTP status 200" + (" and the probe marker was reflected." if assessment.trace_request_reflected else "."),
            recommendation="Disable TRACE unless operationally required.",
        ))
    page = _page_signature(assessment)
    if page is not None:
        page_type, severity, confidence = page
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-009", title="Default or sensitive service page exposed",
            description="A strong product-specific signature identified a default, test, or service-management landing page.",
            severity=severity, confidence=confidence, evidence=f"Page signature identified: {page_type}.",
            recommendation="Remove default/test pages and restrict administrative interfaces to authorised users/networks.",
        ))
    for cookie in assessment.cookies:
        if cookie.deletion or not cookie.likely_session:
            continue
        if not cookie.secure:
            findings.append(_finding(
                assessment, finding_id="GDV-WEB-010", title="Cookie missing Secure flag",
                description="A likely session or authentication cookie was set without the Secure transport attribute.",
                severity="medium", confidence="high", evidence=f"Cookie '{cookie.name}' was set without the Secure attribute; its value was not retained.",
                recommendation="Set the Secure attribute on cookies containing session or authentication state.",
            ))
        if not cookie.httponly:
            findings.append(_finding(
                assessment, finding_id="GDV-WEB-011", title="Cookie missing HttpOnly flag",
                description="A likely session or authentication cookie was set without the HttpOnly attribute.",
                severity="medium", confidence="high", evidence=f"Cookie '{cookie.name}' was set without the HttpOnly attribute; its value was not retained.",
                recommendation="Set HttpOnly on session/authentication cookies unless client-side script access is explicitly required.",
            ))
    cors = assessment.cors_allow_origin.strip()
    reflected = cors == CORS_TEST_ORIGIN and assessment.cors_test_origin == CORS_TEST_ORIGIN
    sensitive_context = (
        "json" in assessment.content_type.lower()
        or any(cookie.likely_session and not cookie.deletion for cookie in assessment.cookies)
        or (page is not None and page[1] == "medium")
    )
    if reflected or (cors == "*" and sensitive_context):
        high = reflected and assessment.cors_allow_credentials
        reason = "the harmless synthetic Origin was reflected"
        if cors == "*":
            reason = "a wildcard origin was returned for an endpoint with sensitive/application indicators"
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-012", title="Overly permissive CORS policy",
            description="The endpoint's cross-origin policy permits an arbitrary or overly broad origin.",
            severity="high" if high else "medium", confidence="high" if reflected else "medium",
            evidence=f"CORS probe confirmed {reason}" + (" with credentialed access enabled." if high else "."),
            recommendation="Restrict allowed origins to explicitly trusted origins and avoid credentialed cross-origin access for arbitrary origins.",
        ))
    return findings


def _page_signature(assessment: HttpResponseEvidence) -> tuple[str, str, str] | None:
    """Match only distinctive product signatures or multi-indicator pages."""
    body = assessment.response_body.lower()
    headers = {name.lower(): value.lower() for name, value in assessment.response_headers.items()}
    signatures = (
        ("Apache default/test page", "low", "high", "apache2 ubuntu default page", "it works"),
        ("nginx default welcome page", "low", "high", "<title>welcome to nginx", "thank you for using nginx"),
        ("phpinfo() diagnostic page", "medium", "high", "<title>phpinfo()", "php version"),
        ("Apache Tomcat default page", "low", "high", "<title>apache tomcat", "tomcat documentation"),
        ("Microsoft IIS default page", "low", "high", "iis windows server", "iisstart"),
        ("Grafana service page", "medium", "high", "<title>grafana", "public/build"),
        ("Prometheus interface", "medium", "high", "<title>prometheus", "graph"),
        ("Kubernetes Dashboard", "medium", "high", "kubernetes dashboard", "kd-login"),
        ("Cockpit management interface", "medium", "high", "<title>cockpit", "cockpit"),
    )
    for label, severity, confidence, first, second in signatures:
        if first in body and second in body:
            return label, severity, confidence
    if "x-jenkins" in headers and ("jenkins" in body or "x-jenkins-session" in headers):
        return "Jenkins service page", "medium", "high"
    if "webmin" in body and "miniserv" in headers.get("server", ""):
        return "Webmin management interface", "medium", "high"
    if _directory_listing(assessment.response_body):
        return "default directory index", "low", "high"
    return None


def _v2_b1_findings(assessment: HttpResponseEvidence) -> list[Finding]:
    """Evaluate V2-B1 policy, CSP, cookie, and method-capability rules."""
    findings: list[Finding] = []
    if not assessment.referrer_policy.strip():
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-013", title="Missing Referrer-Policy",
            description="The assessed response lacks an explicit Referrer-Policy; this is a browser privacy hardening issue, not evidence of exploitation.",
            severity="low", confidence="high", evidence="Referrer-Policy header was absent from the successful HTTP response.",
            recommendation="Deploy an application-appropriate Referrer-Policy such as strict-origin-when-cross-origin.",
        ))
    if not assessment.permissions_policy.strip():
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-014", title="Missing Permissions-Policy",
            description="The assessed response lacks an explicit Permissions-Policy; absence is a hardening observation and is not inherently exploitable.",
            severity="low", confidence="high", evidence="Permissions-Policy header was absent from the successful HTTP response.",
            recommendation="Define an explicit Permissions-Policy appropriate to application functionality.",
        ))
    isolation = {
        "Cross-Origin-Opener-Policy": assessment.cross_origin_opener_policy,
        "Cross-Origin-Embedder-Policy": assessment.cross_origin_embedder_policy,
        "Cross-Origin-Resource-Policy": assessment.cross_origin_resource_policy,
    }
    missing_isolation = [name for name, value in isolation.items() if not value.strip()]
    if assessment.cross_origin_isolation_relevant and missing_isolation:
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-015", title="Missing cross-origin isolation policy headers",
            description="The response has an observed cross-origin-isolation signal but lacks part of the associated policy set; these controls are context-dependent and are not required by every application.",
            severity="medium" if len(missing_isolation) >= 2 else "low", confidence="medium",
            evidence="Observed isolation context; missing headers: " + ", ".join(missing_isolation) + ".",
            recommendation="Confirm whether cross-origin isolation is required and, where applicable, deploy compatible COOP, COEP, and CORP policies.",
        ))
    directives = assessment.csp_directives if isinstance(assessment.csp_directives, Mapping) else {}
    inline_directives = _csp_directives_with(directives, "'unsafe-inline'", ("script-src", "style-src", "default-src"))
    if inline_directives:
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-016", title="CSP permits unsafe-inline",
            description="The Content-Security-Policy permits inline script or style execution in a relevant directive, weakening CSP protection.",
            severity="medium", confidence="high", evidence="CSP token 'unsafe-inline' appeared in: " + ", ".join(inline_directives) + ".",
            recommendation="Remove 'unsafe-inline' and use nonces or hashes for required inline resources.",
        ))
    eval_directives = _csp_directives_with(directives, "'unsafe-eval'", ("script-src", "default-src"))
    if eval_directives:
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-017", title="CSP permits unsafe-eval",
            description="The Content-Security-Policy permits evaluated script in a script-applicable directive; this is a configuration weakness, not confirmed exploitation.",
            severity="medium", confidence="high", evidence="CSP token 'unsafe-eval' appeared in: " + ", ".join(eval_directives) + ".",
            recommendation="Remove 'unsafe-eval' and refactor code that depends on dynamic string evaluation.",
        ))
    for cookie in assessment.cookies:
        if cookie.deletion or not cookie.likely_session:
            continue
        if cookie.samesite is None:
            findings.append(_finding(
                assessment, finding_id="GDV-WEB-018", title="Session cookie missing SameSite",
                description="A likely session or authentication cookie lacks an explicit SameSite attribute.",
                severity="medium", confidence="high", evidence=f"Cookie '{cookie.name}' lacks SameSite; its value was not retained.",
                recommendation="Set an application-appropriate SameSite attribute on session and authentication cookies.",
            ))
        if cookie.samesite == "none" and not cookie.secure:
            findings.append(_finding(
                assessment, finding_id="GDV-WEB-019", title="SameSite=None cookie missing Secure",
                description="A likely session or authentication cookie uses SameSite=None without the Secure attribute.",
                severity="high", confidence="high", evidence=f"Cookie '{cookie.name}' attributes: SameSite=None; Secure absent; value not retained.",
                recommendation="Set Secure whenever SameSite=None is required, and transmit the cookie only over HTTPS.",
            ))
    methods = tuple(method for method in assessment.allowed_methods if isinstance(method, str))
    risky = sorted(set(methods) & {"PUT", "DELETE", "PATCH", "CONNECT"})
    if risky:
        findings.append(_finding(
            assessment, finding_id="GDV-WEB-020", title="Potentially unsafe HTTP OPTIONS capability",
            description="A safe OPTIONS request advertised state-changing or tunnelling methods; this indicates capability only and does not confirm successful state modification.",
            severity="low", confidence="medium", evidence="OPTIONS Allow advertised: " + ", ".join(risky) + ".",
            recommendation="Restrict advertised HTTP methods to those required by the application and enforce authorisation for state-changing operations.",
        ))
    if "PUT" in methods:
        findings.append(_method_finding(assessment, "GDV-WEB-021", "PUT"))
    if "DELETE" in methods:
        findings.append(_method_finding(assessment, "GDV-WEB-022", "DELETE"))
    findings.extend(_sensitive_cache_findings(assessment))
    return findings


_SERVER_TECH = {
    "apache": "Apache", "nginx": "nginx", "microsoft-iis": "Microsoft IIS",
    "iis": "Microsoft IIS", "tomcat": "Tomcat", "jetty": "Jetty",
    "lighttpd": "Lighttpd", "openresty": "OpenResty", "gunicorn": "Gunicorn",
}


def fingerprint_web_technologies(
    assessments: Sequence[HttpResponseEvidence], endpoint_probes: Sequence[EndpointProbeEvidence] = (),
) -> list[TechnologyFingerprint]:
    """Normalize conservative web technology signals without vulnerability inference."""
    found: dict[tuple[str, int, str], TechnologyFingerprint] = {}
    for assessment in assessments:
        if not assessment.available:
            continue
        headers = {str(key).lower(): str(value) for key, value in assessment.response_headers.items()}
        body = assessment.response_body.lower()
        server = assessment.server_header.strip()
        combined_server = f"{server} {headers.get('via', '')}".lower()
        for token, product in _SERVER_TECH.items():
            if token in combined_server:
                version_match = re.search(rf"{re.escape(token)}[/ ]v?([0-9][A-Za-z0-9._-]*)", combined_server)
                _put_fingerprint(found, TechnologyFingerprint(product, version_match.group(1) if version_match else "",
                    confidence="high" if token in server.lower() else "medium", evidence_sources=("server_header",) if token in server.lower() else ("via_header",),
                    category="web_server", target=assessment.target, port=assessment.port))
        framework_signals = (
            ("Express", "express", "x-powered-by", "express"),
            ("ASP.NET", "asp.net", "x-powered-by", "asp.net"),
            ("ASP.NET", "asp.net", "x-aspnet-version", ""),
            ("Flask", "flask", "server", "werkzeug"),
        )
        for product, _name, header, marker in framework_signals:
            value = server if header == "server" else headers.get(header, "")
            if value and (not marker or marker in value.lower()):
                _put_fingerprint(found, TechnologyFingerprint(product, confidence="high",
                    evidence_sources=(f"http_header:{header}",), category="framework", target=assessment.target, port=assessment.port))
        cookie_names = {cookie.name.lower() for cookie in assessment.cookies}
        if "csrftoken" in cookie_names and "sessionid" in cookie_names:
            _put_fingerprint(found, TechnologyFingerprint("Django", confidence="high", evidence_sources=("cookie_names",), category="framework", target=assessment.target, port=assessment.port))
        if "asp.net_sessionid" in cookie_names:
            _put_fingerprint(found, TechnologyFingerprint("ASP.NET", confidence="high", evidence_sources=("cookie_name",), category="framework", target=assessment.target, port=assessment.port))
        generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body, re.I)
        generator_value = generator.group(1) if generator else ""
        cms_signatures = {
            "WordPress": ("rel=\"https://api.w.org/\"" in body
                          or "rel='https://api.w.org/'" in body
                          or ("wp-emoji-release.min.js" in body and "/wp-includes/" in body)),
            "Drupal": "data-drupal-selector" in body and "drupal-settings-json" in body,
            "Joomla": "/media/system/js/" in body and "option=com_" in body,
        }
        for product in ("WordPress", "Drupal", "Joomla"):
            generator_match = product.lower() in generator_value.lower()
            if generator_match or cms_signatures[product]:
                version = ""
                match = re.search(rf"{product}\s+([0-9][0-9.]*)", generator_value, re.I)
                if match:
                    version = match.group(1)
                _put_fingerprint(found, TechnologyFingerprint(product, version, confidence="high" if generator_match else "medium",
                    evidence_sources=("html_generator",) if generator_match else ("html_markers",), category="cms", target=assessment.target, port=assessment.port))
        page = _page_signature(assessment)
        if page:
            for product in ("Jenkins", "Grafana", "Kibana", "phpMyAdmin", "GitLab", "SonarQube"):
                if product.lower() in page[0].lower() or product.lower() in body:
                    _put_fingerprint(found, TechnologyFingerprint(product, confidence="high", evidence_sources=("product_specific_page",),
                        category="platform", target=assessment.target, port=assessment.port))
        if "x-jenkins" in headers:
            _put_fingerprint(found, TechnologyFingerprint("Jenkins", headers["x-jenkins"][:64], confidence="high",
                evidence_sources=("http_header:x-jenkins",), category="platform", target=assessment.target, port=assessment.port))
    for probe in endpoint_probes:
        if probe.exposure_category == "actuator" and probe.signature:
            _put_fingerprint(found, TechnologyFingerprint("Spring Boot", confidence="high", evidence_sources=("actuator_signature",),
                category="framework", target=probe.target, port=probe.port))
    return list(found.values())


def _put_fingerprint(found: dict[tuple[str, int, str], TechnologyFingerprint], item: TechnologyFingerprint) -> None:
    key = (item.target, item.port or 0, item.product.lower())
    ranking = {"low": 0, "medium": 1, "high": 2}
    if key not in found or ranking.get(item.confidence, 0) > ranking.get(found[key].confidence, 0):
        found[key] = item


def _technology_findings(fingerprints: Sequence[TechnologyFingerprint]) -> list[Finding]:
    ids = {"web_server": ("GDV-WEB-033", "Web server technology identified"),
           "framework": ("GDV-WEB-034", "Web application framework identified"),
           "cms": ("GDV-WEB-035", "Content-management platform identified"),
           "platform": ("GDV-WEB-036", "Administrative or development platform identified")}
    result = []
    for item in fingerprints:
        if item.category not in ids:
            continue
        finding_id, title = ids[item.category]
        version = f" {item.version}" if item.version else ""
        result.append(Finding(finding_id, title,
            "A normalized technology fingerprint was identified; product presence does not imply a vulnerability.",
            item.target, item.port, "tcp", "informational", item.confidence, "http-fingerprint",
            f"Technology: {item.product}{version}; evidence sources: {', '.join(item.evidence_sources)}.",
            "Maintain identified technology on a supported release and confirm the fingerprint during asset review."))
    return result


def _sensitive_cache_findings(assessment: HttpResponseEvidence) -> list[Finding]:
    headers = {str(key).lower(): str(value).lower() for key, value in assessment.response_headers.items()}
    page = _page_signature(assessment)
    path = urlsplit(assessment.final_url).path.lower() if assessment.final_url else ""
    session_context = any(cookie.likely_session and not cookie.deletion for cookie in assessment.cookies)
    sensitive = session_context or bool(page and page[1] == "medium") or bool(re.search(r"/(?:login|signin|auth|account|admin)(?:/|$)", path))
    cache = headers.get("cache-control", "")
    protected = "no-store" in cache or "private" in cache or headers.get("pragma", "") == "no-cache"
    if not sensitive or protected:
        return []
    return [_finding(assessment, finding_id="GDV-WEB-037", title="Sensitive response missing cache controls",
        description="A session, authentication, or management response lacks defensive cache directives; this does not prove sensitive data was cached.",
        severity="medium" if session_context else "low", confidence="medium",
        evidence="Sensitive response context was observed without Cache-Control no-store/private or Pragma no-cache.",
        recommendation="Apply suitable no-store or private cache controls to authentication, session, and administrative responses.")]


def _csp_directives_with(directives: Mapping[str, Any], token: str, applicable: tuple[str, ...]) -> list[str]:
    """Return applicable directives containing an exact normalized CSP token."""
    matches = []
    for name in applicable:
        values = directives.get(name, ())
        if isinstance(values, (tuple, list)) and token in {str(value).lower() for value in values}:
            matches.append(name)
    return matches


def _method_finding(assessment: HttpResponseEvidence, finding_id: str, method: str) -> Finding:
    """Build a capability-only PUT or DELETE finding."""
    return _finding(
        assessment, finding_id=finding_id, title=f"HTTP {method} capability indicated",
        description=f"OPTIONS metadata indicates {method} support; Gandiva did not send a {method} request and this does not confirm successful state modification.",
        severity="medium", confidence="medium", evidence=f"OPTIONS Allow included {method}; no {method} request was sent.",
        recommendation=f"Disable HTTP {method} where unnecessary and require explicit authorisation where it is operationally required.",
    )


_PROBE_RULES: Final[Mapping[str, tuple[str, str, str, str]]] = {
    "diagnostic": ("GDV-WEB-023", "Sensitive diagnostic endpoint exposed", "A diagnostic or debug endpoint exposed recognizable runtime or configuration information.", "Restrict diagnostic endpoints to authorised management networks or disable them in production."),
    "api_docs": ("GDV-WEB-024", "API documentation interface exposed", "An exposed API documentation or developer interface was identified; this is not automatically exploitable.", "Confirm that public API documentation is intended and restrict developer interfaces where appropriate."),
    "actuator": ("GDV-WEB-025", "Spring Boot Actuator endpoint exposed", "A Spring Boot Actuator endpoint was confidently identified from its structured response.", "Expose only required Actuator endpoints and require appropriate authentication and network restrictions."),
    "metrics": ("GDV-WEB-026", "Monitoring or metrics endpoint exposed", "A monitoring endpoint returned a recognized metrics exposition format.", "Restrict metrics endpoints where they disclose internal application or runtime information."),
    "health": ("GDV-WEB-027", "Sensitive health or status endpoint exposed", "A health endpoint disclosed detailed dependency, component, build, or topology metadata beyond a simple status.", "Limit health responses to minimal status externally and restrict detailed operational health data."),
    "source_control": ("GDV-WEB-028", "Source-control metadata exposed", "Recognizable source-control metadata was returned by a fixed, bounded request.", "Block access to source-control metadata and remove repository administration files from deployed web roots."),
    "environment": ("GDV-WEB-029", "Environment file exposure indicator", "Multiple environment-style configuration assignments were observed; all values were discarded immediately.", "Remove environment files from the web root, deny direct access, and rotate potentially exposed secrets."),
    "artifact": ("GDV-WEB-030", "Backup, configuration, or database artifact exposure indicator", "A fixed candidate path returned a recognizable archive, configuration-backup, or database-dump signature.", "Remove sensitive artifacts from web-accessible locations and explicitly deny access to backup and dump extensions."),
    "robots": ("GDV-WEB-031", "robots.txt security-relevant disclosure", "robots.txt disclosed paths matching conservative administrative or sensitive path categories.", "Avoid advertising sensitive operational paths in robots.txt and enforce access control independently of crawler directives."),
    "sitemap": ("GDV-WEB-032", "sitemap.xml discovery", "A valid sitemap structure was observed as informational reconnaissance evidence.", "Review sitemap contents to ensure only intended public URLs are disclosed."),
}


def _endpoint_probe_findings(probes: Sequence[EndpointProbeEvidence]) -> list[Finding]:
    """Create one strongest finding per target, port, and endpoint rule."""
    selected: dict[tuple[str, int, str], EndpointProbeEvidence] = {}
    rank = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for probe in probes:
        if not isinstance(probe, EndpointProbeEvidence) or not probe.signature:
            continue
        rule = _PROBE_RULES.get(probe.exposure_category)
        if rule is None:
            continue
        key = (probe.target, probe.port, rule[0])
        previous = selected.get(key)
        if previous is None or rank.get(probe.severity_hint, -1) > rank.get(previous.severity_hint, -1):
            selected[key] = probe
    findings: list[Finding] = []
    for probe in selected.values():
        finding_id, title, description, recommendation = _PROBE_RULES[probe.exposure_category]
        metadata = probe.metadata if isinstance(probe.metadata, Mapping) else {}
        safe_details = _safe_probe_details(probe.exposure_category, metadata)
        evidence = f"Path {probe.path} returned HTTP {probe.status_code}; signature: {probe.signature}."
        if safe_details:
            evidence += f" {safe_details}"
        if probe.truncated:
            evidence += " Inspection stopped at the configured byte limit."
        findings.append(Finding(
            finding_id=finding_id, title=title, description=description,
            target=probe.target, port=probe.port, protocol="tcp",
            severity=probe.severity_hint or "medium", confidence="high",
            source="http-endpoint-probe", evidence=evidence,
            recommendation=recommendation,
        ))
    return findings


def _safe_probe_details(category: str, metadata: Mapping[str, Any]) -> str:
    """Format only allowlisted, non-secret endpoint metadata."""
    if category == "robots":
        paths = metadata.get("disclosed_paths", [])
        if isinstance(paths, list):
            return "Disclosed paths (bounded): " + ", ".join(str(path)[:160] for path in paths[:5]) + "."
    if category == "sitemap":
        return f"Bounded URL count: {metadata.get('url_count', 0)}."
    if category == "environment":
        return f"Environment assignment markers: {metadata.get('assignment_count', 0)}; values redacted."
    if category == "artifact":
        return f"Artifact category: {metadata.get('artifact_category', 'unknown')}."
    if category == "actuator":
        return f"Endpoint type: {metadata.get('endpoint_type', 'unknown')}."
    if category == "health":
        names = metadata.get("indicator_names", [])
        if isinstance(names, list):
            return "Safe indicator names: " + ", ".join(str(name) for name in names[:6]) + "."
    return ""


def _finding(
    assessment: HttpResponseEvidence,
    *,
    finding_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence: str,
    recommendation: str,
) -> Finding:
    """Build a web finding populated from response evidence."""
    return Finding(
        finding_id=finding_id,
        title=title,
        description=description,
        target=assessment.target,
        port=assessment.port,
        protocol="tcp",
        severity=severity,
        confidence=confidence,
        source="http",
        evidence=evidence,
        recommendation=recommendation,
    )


def _port_number(value: object) -> int:
    """Convert a parsed Nmap port value, returning zero if malformed."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
