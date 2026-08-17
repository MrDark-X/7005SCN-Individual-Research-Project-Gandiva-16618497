# Project Gandiva

Developed by Yaswanth Surya Chalamalasetty

## Integrated Vulnerability Assessment Report

- Target: yashinfosec.com
- Assessment UUID: fde86265-82e8-40f1-acb0-29b78bc5c10f
- Started: 2026-08-15T13:42:40.080269+00:00
- Completed: 2026-08-15T13:43:21.838729+00:00
- Elapsed: 44.283 seconds
- Scan timestamp: 20260815T134306532846Z
- Report generation timestamp: 2026-08-15T13:43:21.843589+00:00

## Executive Summary

The assessment identified 14 detection findings, 0 known-vulnerability matches, and 2 correlated security issues. The highest observed severity was Medium.

## Assessment Scope

- Services discovered: 2
- HTTP assessment ran: Yes
- TLS assessment ran: Yes
- Traffic analysis: Not requested
- Traffic source: None

## Exposure Context

- Target scope: public
- Internet exposure: unknown
- Address scope does not prove Internet exposure.

## Vulnerability Intelligence Providers

- NVD: Unavailable
- CISA KEV: Not queried
- SearchSploit: Installed
- EPSS: Disabled

## Severity Breakdown

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 3 |
| Low | 5 |
| Informational | 6 |

## Discovered Services

| Host | Port | Protocol | Service | Product | Version | State |
|---|---:|---|---|---|---|---|
| 89.116.109.97 | 80 | tcp | http | nginx |  | open |
| 89.116.109.97 | 443 | tcp | http | nginx |  | open |

## Detection Findings

### GDV-WEB-004 — Missing X-Frame-Options

- Severity: medium
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:80
- Protocol: tcp

Description: The response lacks X-Frame-Options, which is a clickjacking hardening weakness.

Evidence: X-Frame-Options header was absent from the HTTP response.

Recommendation: Set X-Frame-Options to DENY or SAMEORIGIN, or enforce equivalent CSP frame-ancestors controls.

### GDV-WEB-002 — Missing Strict-Transport-Security

- Severity: medium
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:443
- Protocol: tcp

Description: The HTTPS response does not advertise HSTS. This is a transport security hardening weakness, not evidence of confirmed exploitation.

Evidence: Strict-Transport-Security header was absent from the HTTP response.

Recommendation: After confirming all content is available over HTTPS, add a suitable Strict-Transport-Security policy.

### GDV-WEB-004 — Missing X-Frame-Options

- Severity: medium
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:443
- Protocol: tcp

Description: The response lacks X-Frame-Options, which is a clickjacking hardening weakness.

Evidence: X-Frame-Options header was absent from the HTTP response.

Recommendation: Set X-Frame-Options to DENY or SAMEORIGIN, or enforce equivalent CSP frame-ancestors controls.

### GDV-WEB-005 — Missing X-Content-Type-Options

- Severity: low
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:80
- Protocol: tcp

Description: The response lacks X-Content-Type-Options, which is a browser content-type hardening weakness.

Evidence: X-Content-Type-Options header was absent from the HTTP response.

Recommendation: Set X-Content-Type-Options to nosniff.

### GDV-WEB-013 — Missing Referrer-Policy

- Severity: low
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:80
- Protocol: tcp

Description: The assessed response lacks an explicit Referrer-Policy; this is a browser privacy hardening issue, not evidence of exploitation.

Evidence: Referrer-Policy header was absent from the successful HTTP response.

Recommendation: Deploy an application-appropriate Referrer-Policy such as strict-origin-when-cross-origin.

### GDV-WEB-014 — Missing Permissions-Policy

- Severity: low
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:80
- Protocol: tcp

Description: The assessed response lacks an explicit Permissions-Policy; absence is a hardening observation and is not inherently exploitable.

Evidence: Permissions-Policy header was absent from the successful HTTP response.

Recommendation: Define an explicit Permissions-Policy appropriate to application functionality.

### GDV-WEB-005 — Missing X-Content-Type-Options

- Severity: low
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:443
- Protocol: tcp

Description: The response lacks X-Content-Type-Options, which is a browser content-type hardening weakness.

Evidence: X-Content-Type-Options header was absent from the HTTP response.

Recommendation: Set X-Content-Type-Options to nosniff.

### GDV-WEB-013 — Missing Referrer-Policy

- Severity: low
- Class: hardening
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http
- Endpoint: yashinfosec.com:443
- Protocol: tcp

Description: The assessed response lacks an explicit Referrer-Policy; this is a browser privacy hardening issue, not evidence of exploitation.

Evidence: Referrer-Policy header was absent from the successful HTTP response.

Recommendation: Deploy an application-appropriate Referrer-Policy such as strict-origin-when-cross-origin.

### GDV-NET-001 — Host reachable

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: nmap
- Endpoint: 89.116.109.97:
- Protocol: 

Description: Nmap reported that the target host is reachable.

Evidence: Host status: up

Recommendation: Review the exposed services to confirm they are required and appropriately restricted.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: nmap
- Endpoint: 89.116.109.97:80
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 80 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: nmap
- Endpoint: 89.116.109.97:80
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: http

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: nmap
- Endpoint: 89.116.109.97:443
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 443 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: nmap
- Endpoint: 89.116.109.97:443
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: http

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-WEB-035 — Content-management platform identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: public
- Internet exposure: unknown
- Confidence: high
- Source: http-fingerprint
- Endpoint: yashinfosec.com:443
- Protocol: tcp

Description: A normalized technology fingerprint was identified; product presence does not imply a vulnerability.

Evidence: Technology: WordPress 6.9.7; evidence sources: html_generator.

Recommendation: Maintain identified technology on a supported release and confirm the fingerprint during asset review.

## Known Vulnerabilities

No known-vulnerability matches were recorded.

## Correlated Findings

Correlations combine multiple pieces of evidence and remain distinct from raw findings.

### GDV-COR-005 — Web transport and hardening weaknesses

- Severity: medium
- Priority: moderate
- Confidence: high
- Endpoint: 89.116.109.97:80
- Sources: nmap, http
- Related findings: GDV-NET-004, GDV-WEB-004, GDV-WEB-005

Correlation reason: 2 related web weaknesses coexist on the same endpoint.

Evidence:
- nmap / GDV-NET-004: Web service identified on TCP port 80
- http / GDV-WEB-004: Missing X-Frame-Options
- http / GDV-WEB-005: Missing X-Content-Type-Options

Recommendation: Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies.

### GDV-COR-005 — Web transport and hardening weaknesses

- Severity: medium
- Priority: moderate
- Confidence: high
- Endpoint: 89.116.109.97:443
- Sources: nmap, http
- Related findings: GDV-NET-004, GDV-WEB-002, GDV-WEB-004, GDV-WEB-005

Correlation reason: 3 related web weaknesses coexist on the same endpoint.

Evidence:
- nmap / GDV-NET-004: Web service identified on TCP port 443
- http / GDV-WEB-002: Missing Strict-Transport-Security
- http / GDV-WEB-004: Missing X-Frame-Options
- http / GDV-WEB-005: Missing X-Content-Type-Options

Recommendation: Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies.

## TLS Assessment

| Host | Port | Trusted | Hostname Match | TLS Version | Cipher | Expiry |
|---|---:|---|---|---|---|---|
| yashinfosec.com | 443 | True | True | TLSv1.3 | TLS_AES_256_GCM_SHA384 | 2026-09-21T12:41:17+00:00 |

## Passive Traffic Assessment

- Status: Not requested
- Source: None
- Interface: Not applicable
- Capture duration: Not applicable
- Packets captured: Unknown
- Packets analyzed: Unknown
- Observed protocols: None observed
- Traffic findings: 0
- Traffic correlations: 0
- Result: Traffic analysis was not requested.

| Protocol | Source | Destination | Evidence Type | TLS Version |
|---|---|---|---|---|
| No packet evidence retained |  |  |  |  |

### Traffic Findings and Correlations

| Type | ID | Title | Severity |
|---|---|---|---|
| No passive security findings were produced |  |  |  |

## Recommendations Summary

- Review the exposed services to confirm they are required and appropriately restricted.
- Confirm that this port is required and restrict access to authorised networks where possible.
- Verify that the identified service is expected and securely configured.
- Set X-Frame-Options to DENY or SAMEORIGIN, or enforce equivalent CSP frame-ancestors controls.
- Set X-Content-Type-Options to nosniff.
- Deploy an application-appropriate Referrer-Policy such as strict-origin-when-cross-origin.
- Define an explicit Permissions-Policy appropriate to application functionality.
- After confirming all content is available over HTTPS, add a suitable Strict-Transport-Security policy.
- Maintain identified technology on a supported release and confirm the fingerprint during asset review.
- Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies.

## Methodology and Limitations

Gandiva combines active service discovery, HTTP/TLS assessment, passive traffic analysis, and evidence correlation.

- Results represent the observed assessment state.
- Version detection does not by itself prove vulnerability.
- Passive findings depend on captured traffic.
- Correlation reduces manual interpretation but does not eliminate false positives.
- No exploitation was performed.

---

Project Gandiva 2.1 · Developed by Yaswanth Surya Chalamalasetty · Detection Matrix v2.1
