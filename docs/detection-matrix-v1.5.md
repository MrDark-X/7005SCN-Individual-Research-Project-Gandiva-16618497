# Project Gandiva Detection Matrix v1.5

This matrix distinguishes informational observations, security weaknesses,
passive indicators, and evidence-backed correlations. `IMPLEMENTED` means the
rule is available; it does not mean every matching condition is an exploitable
vulnerability.

| Category | Implemented |
|---|---:|
| Network | 8/8 |
| Web | 12/12 |
| TLS | 7/7 |
| Traffic | 12/12 |
| Correlation | 8/8 |
| **Total** | **47/47** |

## Network — 8/8

| ID | Status | Title | Source | Severity | Detection condition |
|---|---|---|---|---|---|
| GDV-NET-001 | IMPLEMENTED | Host reachable | Nmap | Informational | Nmap reports the host up. |
| GDV-NET-002 | IMPLEMENTED | Open TCP port detected | Nmap | Informational | A TCP port is open. |
| GDV-NET-003 | IMPLEMENTED | Filtered TCP port detected | Nmap | Informational | TCP state is filtered or open\|filtered. |
| GDV-NET-004 | IMPLEMENTED | Service identified | Nmap | Informational | Nmap supplies a meaningful service name. |
| GDV-NET-005 | IMPLEMENTED | Product and version identified | Nmap | Informational | Product and version are both fingerprinted. |
| GDV-NET-006 | IMPLEMENTED | Operating system fingerprint identified | Nmap | Informational | A probabilistic OS candidate and accuracy are available. |
| GDV-NET-007 | IMPLEMENTED | Potentially risky service exposed | Nmap/rules | Medium/High | An open port matches the documented risky-service rules. |
| GDV-NET-008 | IMPLEMENTED | Administrative service exposed | Nmap/rules | Medium/High | An administrative service is identified or conservatively inferred by port. |

## Web — 12/12

| ID | Status | Title | Source | Severity | Detection condition |
|---|---|---|---|---|---|
| GDV-WEB-001 | IMPLEMENTED | HTTP available without HTTPS | HTTP/Nmap | Medium | HTTP responds and no corresponding HTTPS service exists. |
| GDV-WEB-002 | IMPLEMENTED | Missing Strict-Transport-Security | HTTP | Medium | An HTTPS response lacks HSTS. |
| GDV-WEB-003 | IMPLEMENTED | Missing Content-Security-Policy | HTTP | Medium | A response lacks CSP. |
| GDV-WEB-004 | IMPLEMENTED | Missing X-Frame-Options | HTTP | Medium | A response lacks X-Frame-Options. |
| GDV-WEB-005 | IMPLEMENTED | Missing X-Content-Type-Options | HTTP | Low | A response lacks X-Content-Type-Options. |
| GDV-WEB-006 | IMPLEMENTED | Server software banner exposed | HTTP | Low | Server header exposes a product/version-shaped banner. |
| GDV-WEB-007 | IMPLEMENTED | HTTP TRACE method enabled | HTTP | Medium | A safe TRACE request is clearly accepted. |
| GDV-WEB-008 | IMPLEMENTED | Directory listing detected | HTTP | Medium | Multiple conservative generated-index indicators coexist. |
| GDV-WEB-009 | IMPLEMENTED | Default or sensitive service page exposed | HTTP | Low/Medium | A strong product-specific page signature matches. |
| GDV-WEB-010 | IMPLEMENTED | Cookie missing Secure flag | HTTP | Low/Medium | A meaningful session/authentication cookie lacks Secure. |
| GDV-WEB-011 | IMPLEMENTED | Cookie missing HttpOnly flag | HTTP | Medium | A session/authentication cookie lacks HttpOnly. |
| GDV-WEB-012 | IMPLEMENTED | Overly permissive CORS policy | HTTP | Medium/High | Synthetic-origin reflection or context-relevant wildcard CORS is observed. |

## TLS — 7/7

| ID | Status | Title | Source | Severity | Detection condition |
|---|---|---|---|---|---|
| GDV-TLS-001 | IMPLEMENTED | Expired TLS certificate | TLS | High | Certificate validity has ended. |
| GDV-TLS-002 | IMPLEMENTED | Self-signed or otherwise untrusted TLS certificate | TLS | Medium | Trust validation fails, with self-signing stated only when determinable. |
| GDV-TLS-003 | IMPLEMENTED | Certificate hostname mismatch | TLS | High | Hostname matching explicitly fails. |
| GDV-TLS-004 | IMPLEMENTED | TLS 1.0 supported | TLS | High | Active probing negotiates TLS 1.0. |
| GDV-TLS-005 | IMPLEMENTED | TLS 1.1 supported | TLS | Medium | Active probing negotiates TLS 1.1. |
| GDV-TLS-006 | IMPLEMENTED | Weak cipher suite supported | TLS | High | A conservative weak-cipher rule matches. |
| GDV-TLS-007 | IMPLEMENTED | Certificate expires soon | TLS | Medium | Remaining validity is within the configured threshold. |

## Passive traffic — 12/12

| ID | Status | Title | Source | Severity | Detection condition |
|---|---|---|---|---|---|
| GDV-TRF-001 | IMPLEMENTED | Plaintext HTTP traffic observed | TShark | Medium | HTTP is decoded without TLS. |
| GDV-TRF-002 | IMPLEMENTED | HTTP Basic Authentication observed over plaintext HTTP | TShark | High | Basic authentication material is present in clear HTTP; values are redacted. |
| GDV-TRF-003 | IMPLEMENTED | FTP traffic observed | TShark | Medium | FTP protocol traffic is decoded. |
| GDV-TRF-004 | IMPLEMENTED | FTP credential exchange observed in plaintext | TShark | Critical | USER/PASS command presence is observed; arguments are not retained. |
| GDV-TRF-005 | IMPLEMENTED | Telnet traffic observed | TShark | High | Telnet protocol traffic is decoded. |
| GDV-TRF-006 | IMPLEMENTED | Telnet authentication or command traffic observed | TShark | Critical | Telnet data is present; content is not retained. |
| GDV-TRF-007 | IMPLEMENTED | Unencrypted POP3 traffic observed | TShark | High | POP3 is observed without a TLS layer. |
| GDV-TRF-008 | IMPLEMENTED | SMTP authentication observed over unencrypted transport | TShark | High | SMTP AUTH command presence is observed outside TLS. |
| GDV-TRF-009 | IMPLEMENTED | SMBv1 traffic observed | TShark | High | Traffic is decoded as legacy SMBv1. |
| GDV-TRF-010 | IMPLEMENTED | DNS traffic observed in plaintext | TShark | Informational | A plaintext DNS query is observed. |
| GDV-TRF-011 | IMPLEMENTED | Repeated TCP connection failures/resets observed | TShark | Low | Same-endpoint resets reach the configured threshold. |
| GDV-TRF-012 | IMPLEMENTED | Possible SYN-scan-like traffic pattern observed | TShark | Medium | Many distinct SYN destination ports and few completed handshakes are aggregated. |

## Correlation — 8/8

| ID | Status | Title | Source | Severity | Detection condition |
|---|---|---|---|---|---|
| GDV-COR-001 | IMPLEMENTED | Plaintext HTTP authentication exposure | Nmap + TShark | High | HTTP exposure and plaintext Basic authentication align by endpoint. |
| GDV-COR-002 | IMPLEMENTED | Plaintext FTP authentication confirmed | Nmap + TShark | Critical | FTP exposure and USER/PASS evidence align. |
| GDV-COR-003 | IMPLEMENTED | Insecure Telnet service actively used | Nmap + TShark | High/Critical | Telnet exposure and passive use align; command data increases confidence. |
| GDV-COR-004 | IMPLEMENTED | Deprecated TLS protocol confirmed | TLS + TShark | High | Active legacy support is confirmed in passive use. |
| GDV-COR-005 | IMPLEMENTED | Web transport and hardening weaknesses | Nmap + HTTP | Medium/High | At least two related web weaknesses coexist on one endpoint. |
| GDV-COR-006 | IMPLEMENTED | Untrusted TLS certificate with hostname mismatch | TLS | High | Trust is false and hostname match is explicitly false. |
| GDV-COR-007 | IMPLEMENTED | SMBv1 service exposure confirmed in traffic | Nmap + TShark | Critical | SMB exposure aligns with observed SMBv1 traffic. |
| GDV-COR-008 | IMPLEMENTED | Exposed service with repeated connection failures | Nmap + TShark | Medium | Reset-threshold evidence maps to the same exposed service. |
