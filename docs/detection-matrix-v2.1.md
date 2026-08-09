# Project Gandiva Detection Matrix v2.1

Status: **120 / 120 IMPLEMENTED — 120 / 120 TESTED**

Matrix v2.1 retains every frozen v2.0 ID and evidence condition while adding a
runtime-enforced semantic policy for `finding_class`, `validation_state`, target
scope, Internet-exposure confidence, and exploitability. The complete table
below documents every ID, title, source, evidence gate, false-positive control,
and safe behavior. Its legacy “Classification” wording is superseded by the
normative v2.1 policy in `gandiva/detections/policy.py`; that registry is tested
against all 120 IDs and is the machine-readable source for these additional
fields.

V2.1 interpretation rules:

- `NET-001`–`NET-006`, technology fingerprints, and sitemap discovery are
  observations. Identification is not a vulnerability.
- `NET-007` and `NET-008` are exposures: informational on loopback, low on
  private/unknown scope, and medium on a public address. Public addressing does
  not confirm Internet exposure.
- Optional/missing response controls are hardening findings. Confirmed unsafe
  configurations remain misconfigurations; actively negotiated SMBv1 remains a
  vulnerability indicator.
- Traffic protocol presence is passive evidence. Direct plaintext credential or
  sensitive-material presence is confirmed passive evidence, with values
  discarded.
- `COR-001`–`COR-020` are correlations. They can raise operational priority and
  confidence, but cannot manufacture exploitability.
- Dynamic CVE records are stored in `vulnerabilities` and do not add matrix IDs.

## Severity changes from v2.0

Severity changes are semantic retuning, not evidence-rule changes:

| Rule(s) | v2.0 | v2.1 base | Reason |
|---|---|---|---|
| NET-007, NET-008 | Medium/high presence-based | Low on private/unknown scope; informational loopback; medium public-address context | Reachability is exposure, not vulnerability or proof of Internet exposure. |
| TLS-013 | High | Medium | Reliably observed TLS compression is a configuration weakness, not confirmed exploitation. |
| TLS-015 | Low | Informational | Missing OCSP stapling is optional revocation hardening, not certificate compromise. |
| TRF-003, TRF-005 | Medium/high | Informational/low | FTP or Telnet protocol presence alone is passive inventory; credential rules retain higher severity. |
| TRF-014, TRF-017, TRF-018 | Medium/low/medium | Informational | RDP, SIP, and RTSP presence alone is passive observation. |
| TRF-015, TRF-016 | High/medium | Medium | VNC/TFTP presence is passive exposure evidence without a compromise claim. |
| TRF-019, TRF-020 | High | Medium | Plaintext MQTT/AMQP transport weakness is separate from sensitive payload evidence. |
| TRF-026 | Critical | High | Luhn/context-gated material is an indicator; Gandiva does not establish misuse or compromise. |

Rules not listed retain their detector-defined v2.0 severity or an explicitly
documented evidence-dependent escalation. Operational `priority` is calculated
separately and never overwrites severity.

This document fixes the scope and identifiers for Detection Matrix v2.0 before
detector implementation. Existing v1.5 identifiers are preserved unchanged.
New rules are sequential within their categories. A matrix entry is an
observation, hardening issue, configuration weakness, indicator, passive item,
or correlation as explicitly classified below; it is not automatically an
exploitable vulnerability.

Cloud-specific security assessment is outside Detection Matrix v2.0 scope.
AWS, Azure, GCP, cloud IAM, cloud account APIs, metadata services, and cloud
credential enumeration are excluded.

## Frozen category counts

| Category | v1.5 retained | v2 new | v2 total |
|---|---:|---:|---:|
| Network / service security | 8 | 13 | 21 |
| Web / HTTP security | 12 | 25 | 37 |
| TLS / certificate security | 7 | 9 | 16 |
| Passive traffic | 12 | 14 | 26 |
| Correlation | 8 | 12 | 20 |
| **TOTAL** | **47** | **73** | **120** |

The network category is three above the suggested allocation so DNS AXFR,
SMTP relay, and SMB guest access remain independent, auditable safe checks.
The web category is three below the suggestion because closely related checks
use subtype-aware rules with identical evidence and safety controls.

## Field conventions

- Confidence: `low`, `medium`, `high`, or `confirmed`; unknown properties stay unknown.
- FP control: the minimum false-positive gate beyond the positive condition.
- Safety: the bounded/non-state-changing behavior required during collection.
- Every retained and new rule is `IMPLEMENTED` / `TESTED` after the final v2.0 acceptance gate.

Implementation progress: all 47 retained v1.5 rules and all 73 v2 rules remain
implemented and semantically regression-tested. Detection Matrix metadata is `2.1`.

## Network / service security — 21 rules

| ID | Title | Classification | Source | Default severity | Confidence model | Exact condition | FP control | Safety behavior | Implementation | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| GDV-NET-001 | Host reachable | INFORMATIONAL OBSERVATION | Nmap | Informational | High from host state | Nmap host state is `up`. | No vulnerability claim. | Discovery output only. | IMPLEMENTED | TESTED |
| GDV-NET-002 | Open TCP port detected | INFORMATIONAL OBSERVATION | Nmap | Informational | High from port state | TCP port state is `open`. | Open is not compromise. | Discovery output only. | IMPLEMENTED | TESTED |
| GDV-NET-003 | Filtered TCP port detected | INFORMATIONAL OBSERVATION | Nmap | Informational | High from exact state | TCP state is `filtered` or `open\|filtered`. | Never call filtering vulnerable. | Discovery output only. | IMPLEMENTED | TESTED |
| GDV-NET-004 | Service identified | INFORMATIONAL OBSERVATION | Nmap | Informational | High from service fingerprint | Open TCP service has a meaningful name. | Reject unknown/unrecognised names. | Discovery output only. | IMPLEMENTED | TESTED |
| GDV-NET-005 | Product and version identified | INFORMATIONAL OBSERVATION | Nmap | Informational | High from version probe | Product and version are both present. | No vulnerability inference. | Discovery output only. | IMPLEMENTED | TESTED |
| GDV-NET-006 | Operating system fingerprint identified | INFORMATIONAL OBSERVATION | Nmap | Informational | Accuracy: >=90 high, 70–89 medium, <70 low | Best meaningful Nmap OS candidate exists. | Preserve candidate uncertainty. | Privilege failure falls back to service scan. | IMPLEMENTED | TESTED |
| GDV-NET-007 | Potentially risky service exposed | EXPOSURE | Nmap + static rules | Low; informational loopback; medium public-address context | Observed from exact service/port evidence | Open service matches the documented risky-service rule. | Reachability is not vulnerability, compromise, or confirmed Internet exposure. | No additional interaction. | IMPLEMENTED | TESTED |
| GDV-NET-008 | Administrative service reachable | EXPOSURE | Nmap + static rules | Low; informational loopback; medium public-address context | Observed; high identity, medium port-only | Open SSH/Telnet/RDP/VNC/WinRM/Docker/Kubernetes/Cockpit/Webmin endpoint. | Contradictory identity suppresses inference; public address does not prove Internet exposure. | No authentication attempts. | IMPLEMENTED | TESTED |
| GDV-NET-009 | Anonymous FTP enabled | CONFIRMED CONFIGURATION EXPOSURE | FTP safe probe | High | Confirmed on anonymous login success | Bounded control connection accepts anonymous authentication. | Banner/open port alone is insufficient. | Login only; no listing, upload, download, delete, or write. | IMPLEMENTED | TESTED |
| GDV-NET-010 | SMB signing disabled or not required | CONFIGURATION WEAKNESS | SMB negotiation | High | High from negotiated security mode | Read-only SMB negotiate reports signing disabled/not required. | Unknown negotiation state produces no finding. | Negotiate only; no share enumeration or writes. | IMPLEMENTED | TESTED |
| GDV-NET-011 | SMBv1 enabled | VULNERABILITY INDICATOR | SMB negotiation | High | Confirmed when dialect negotiates | Endpoint accepts SMBv1 dialect. | Port/banner alone is insufficient. | Dialect negotiation only. | IMPLEMENTED | TESTED |
| GDV-NET-012 | SNMP default public community accepted | CONFIRMED CONFIGURATION EXPOSURE | SNMP read-only probe | High | Confirmed from valid bounded response | Read-only request using `public` receives a valid response. | Timeout/malformed reply is unknown, not positive. | SNMP GET only; never SET or walk. | IMPLEMENTED | TESTED |
| GDV-NET-013 | Legacy NTP monitoring or control functionality exposed | CONFIGURATION WEAKNESS | NTP bounded probe | Medium | High from valid mode response | Server answers a safe legacy monitoring/control query. | Normal time response alone is negative. | Single bounded query; no amplification/DoS behavior. | IMPLEMENTED | TESTED |
| GDV-NET-014 | Redis accessible without authentication | CONFIRMED CONFIGURATION EXPOSURE | Redis read-only probe | Critical | Confirmed from unauthenticated `PING` response | Redis responds successfully without requesting authentication. | Open port/banner alone is insufficient. | `PING` only; no keys, commands that mutate, or enumeration. | IMPLEMENTED | TESTED |
| GDV-NET-015 | MongoDB accessible without authentication | CONFIRMED CONFIGURATION EXPOSURE | MongoDB read-only metadata probe | Critical | Confirmed from successful unauthenticated server metadata | Bounded `serverStatus` metadata succeeds without authentication. | No database, collection, record, or user listing. | Metadata only; response content is discarded; no writes. | IMPLEMENTED | TESTED |
| GDV-NET-016 | Elasticsearch API exposed without appropriate restriction | CONFIRMED CONFIGURATION EXPOSURE | HTTP read-only probe | High | Confirmed from product signature and successful unauthenticated root response | Elasticsearch signature is returned without authentication. | Generic JSON/port 9200 is insufficient. | Bounded root GET only; no index, search, or document endpoint. | IMPLEMENTED | TESTED |
| GDV-NET-017 | Docker Remote API exposed | CONFIRMED CONFIGURATION EXPOSURE | HTTP read-only probe | Critical | Confirmed from Docker API signature | Unauthenticated bounded ping and version endpoints return Docker API metadata. | Port 2375 alone is insufficient. | `/_ping` and `/version` GET only; never lifecycle or exec operations. | IMPLEMENTED | TESTED |
| GDV-NET-018 | Kubernetes API exposed | CONFIRMED CONFIGURATION EXPOSURE | HTTP read-only probe | High | Confirmed from Kubernetes signature/anonymous response | Bounded `/version` response is available without credentials. | Does not claim anonymous administration; TLS/port 6443 alone is insufficient. | Version endpoint only; no resource listing or mutation. | IMPLEMENTED | TESTED |
| GDV-NET-019 | DNS zone transfer permitted | CONFIRMED CONFIGURATION EXPOSURE | DNS TCP AXFR probe | High | Confirmed only from complete authoritative AXFR response | Authoritative server returns a complete transfer for the explicitly assessed zone. | IP-only targets, refusal, truncation, partial/malformed data are negative/unknown. | One bounded AXFR; cap messages/bytes; retain count only. | IMPLEMENTED | TESTED |
| GDV-NET-020 | SMTP open relay configuration confirmed | CONFIRMED CONFIGURATION EXPOSURE | SMTP dialogue | Critical | Confirmed at envelope stage when external sender and recipient are accepted | Server accepts an unauthenticated reserved-domain external-to-external envelope. | Greeting/port/one response alone is insufficient; later DATA-stage policy remains a limitation. | Reserved invalid domains; issue `RSET`/`QUIT`; never `DATA` or send mail. | IMPLEMENTED | TESTED |
| GDV-NET-021 | SMB guest access permitted | CONFIRMED CONFIGURATION EXPOSURE | SMB session negotiation | High | Confirmed when anonymous/guest session is explicitly granted | Empty-credential negotiation maps to guest/anonymous access. | Auth failure or ambiguous session is negative/unknown. | Session setup only; no shares/files enumeration or writes. | IMPLEMENTED | TESTED |

## Web / HTTP security — 37 rules

| ID | Title | Classification | Source | Default severity | Confidence model | Exact condition | FP control | Safety behavior | Implementation | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| GDV-WEB-001 | HTTP available without HTTPS | CONFIGURATION WEAKNESS | Nmap + HTTP | Medium | Medium | HTTP responds and no corresponding HTTPS service is discovered. | Suppress when HTTPS exists. | GET only. | IMPLEMENTED | TESTED |
| GDV-WEB-002 | Missing Strict-Transport-Security | SECURITY HARDENING ISSUE | HTTPS response | Medium | High | HTTPS response lacks HSTS. | HTTPS only. | Existing response metadata. | IMPLEMENTED | TESTED |
| GDV-WEB-003 | Missing Content-Security-Policy | SECURITY HARDENING ISSUE | HTTP response | Medium | High | Response lacks CSP. | No exploitability claim. | Existing response metadata. | IMPLEMENTED | TESTED |
| GDV-WEB-004 | Missing X-Frame-Options | SECURITY HARDENING ISSUE | HTTP response | Medium | High | Response lacks X-Frame-Options. | No exploitability claim. | Existing response metadata. | IMPLEMENTED | TESTED |
| GDV-WEB-005 | Missing X-Content-Type-Options | SECURITY HARDENING ISSUE | HTTP response | Low | High | Response lacks X-Content-Type-Options. | No exploitability claim. | Existing response metadata. | IMPLEMENTED | TESTED |
| GDV-WEB-006 | Server software banner exposed | INFORMATIONAL OBSERVATION | HTTP response | Low | High | Server header contains meaningful product/version. | Generic server labels are negative. | Header metadata only. | IMPLEMENTED | TESTED |
| GDV-WEB-007 | HTTP TRACE method enabled | CONFIGURATION WEAKNESS | HTTP TRACE probe | Medium | High | Safe TRACE receives 200 acceptance/reflection. | Allow header alone and 403/405/501 are negative. | No payload injection. | IMPLEMENTED | TESTED |
| GDV-WEB-008 | Directory listing detected | CONFIGURATION WEAKNESS | HTTP response | Medium | High | Generated index title and parent-directory indicators coexist. | Single generic phrase is insufficient. | Bounded body only. | IMPLEMENTED | TESTED |
| GDV-WEB-009 | Default or sensitive service page exposed | VULNERABILITY INDICATOR | HTTP response | Low/Medium | High strong signature; medium multi-indicator | Product-specific default/admin/service page signature matches. | Generic login/welcome is negative. | Store page type only. | IMPLEMENTED | TESTED |
| GDV-WEB-010 | Cookie missing Secure flag | CONFIGURATION WEAKNESS | Set-Cookie metadata | Medium | High for session/auth cookie | Meaningful session/auth cookie lacks Secure. | Deletion/preferences suppressed. | Cookie name/flags only; value discarded. | IMPLEMENTED | TESTED |
| GDV-WEB-011 | Cookie missing HttpOnly flag | CONFIGURATION WEAKNESS | Set-Cookie metadata | Medium | High for session/auth cookie | Meaningful session/auth cookie lacks HttpOnly. | Deletion cookies suppressed. | Cookie name/flags only. | IMPLEMENTED | TESTED |
| GDV-WEB-012 | Overly permissive CORS policy | CONFIGURATION WEAKNESS | HTTP synthetic-Origin probe | Medium/High | High reflection; medium context wildcard | Arbitrary origin reflects, or relevant sensitive endpoint uses wildcard; reflected credentials is high. | Public/static wildcard is not automatically positive/high. | Harmless `https://gandiva.invalid` only. | IMPLEMENTED | TESTED |
| GDV-WEB-013 | Missing Referrer-Policy | SECURITY HARDENING ISSUE | HTTP response | Low | High | A successfully assessed web response lacks Referrer-Policy. | Failed assessments are suppressed; no exploitation claim. | Header metadata only. | IMPLEMENTED | TESTED |
| GDV-WEB-014 | Missing Permissions-Policy | SECURITY HARDENING ISSUE | HTTP response | Low | High | A successfully assessed web response lacks Permissions-Policy. | Failed assessments are suppressed; no inherent exploitability claim. | Header metadata only. | IMPLEMENTED | TESTED |
| GDV-WEB-015 | Missing cross-origin isolation policy headers | SECURITY HARDENING ISSUE | HTTP response | Low/Medium | Medium from applicability signal | An isolation API/body marker or partial COOP/COEP/CORP deployment is observed and one or more policy headers are absent. | No finding without observed relevance; do not imply every application requires isolation. | Bounded body/header metadata only. | IMPLEMENTED | TESTED |
| GDV-WEB-016 | CSP permits unsafe-inline | CONFIGURATION WEAKNESS | CSP parser | Medium | High from parsed directive | `script-src`, `style-src`, or `default-src` contains exact token `'unsafe-inline'`. | Missing CSP and unrelated directives are negative. | Bounded header parsing; no scripts executed. | IMPLEMENTED | TESTED |
| GDV-WEB-017 | CSP permits unsafe-eval | CONFIGURATION WEAKNESS | CSP parser | Medium | High from parsed script directive | `script-src` or `default-src` contains exact token `'unsafe-eval'`. | Missing/malformed/unrelated directives are negative; no confirmed-vulnerability claim. | Bounded header parsing only. | IMPLEMENTED | TESTED |
| GDV-WEB-018 | Session cookie missing SameSite | CONFIGURATION WEAKNESS | Set-Cookie metadata | Medium | High for session/auth cookie | Relevant cookie has no recognized SameSite attribute. | Deletion, cleanup, and non-session cookies are suppressed. | Cookie name and flags only; value discarded immediately. | IMPLEMENTED | TESTED |
| GDV-WEB-019 | SameSite=None cookie missing Secure | CONFIGURATION WEAKNESS | Set-Cookie metadata | High | High | Relevant cookie has normalized SameSite=None without Secure. | Exact case-insensitive attributes; deletion/non-session cookies suppressed. | Cookie name and safe flags only; value discarded. | IMPLEMENTED | TESTED |
| GDV-WEB-020 | Potentially unsafe HTTP OPTIONS capability | INFORMATIONAL OBSERVATION | OPTIONS probe | Low | Medium from Allow metadata | OPTIONS explicitly advertises PUT, DELETE, PATCH, or CONNECT. | Ordinary methods and OPTIONS support alone are negative; malformed Allow is unknown. | OPTIONS only; no advertised method invoked. | IMPLEMENTED | TESTED |
| GDV-WEB-021 | HTTP PUT capability indicated | VULNERABILITY INDICATOR | OPTIONS/Allow metadata | Medium | Medium | PUT is explicitly advertised by normalized endpoint capability metadata. | Capability is not successful write access; absent/malformed Allow is unknown. | Never send PUT or modify state. | IMPLEMENTED | TESTED |
| GDV-WEB-022 | HTTP DELETE capability indicated | VULNERABILITY INDICATOR | OPTIONS/Allow metadata | Medium | Medium | DELETE is explicitly advertised by normalized endpoint capability metadata. | Capability is not successful deletion; absent/malformed Allow is unknown. | Never send DELETE or modify state. | IMPLEMENTED | TESTED |
| GDV-WEB-023 | Sensitive diagnostic endpoint exposed | CONFIRMED CONFIGURATION EXPOSURE | Bounded HTTP GET | Medium/High | High from endpoint-specific signature | Fixed Apache or Go diagnostic endpoint returns a strong runtime/debug signature. | HTTP 200, generic status text, login redirects, and soft-404 matches are insufficient. | Fixed paths; 8–16 KiB inspection; retain signature only. | IMPLEMENTED | TESTED |
| GDV-WEB-024 | API documentation interface exposed | INFORMATIONAL OBSERVATION | Bounded HTTP GET | Low | High signature | Swagger UI, OpenAPI schema, or ReDoc signature is present. | Generic JSON is insufficient; no exploitability claim for public documentation. | Fixed paths; at most 32 KiB; no API calls. | IMPLEMENTED | TESTED |
| GDV-WEB-025 | Spring Boot Actuator endpoint exposed | CONFIGURATION WEAKNESS | Bounded HTTP GET | Low/Medium/High | High from actuator-specific schema | Curated Actuator root, health, or environment path returns a strong structured signature. | Generic health JSON and Spring fingerprint alone are insufficient. | Three fixed endpoints; 8–16 KiB; values discarded. | IMPLEMENTED | TESTED |
| GDV-WEB-026 | Monitoring or metrics endpoint exposed | CONFIGURATION WEAKNESS | Bounded HTTP GET | Low/Medium | High from exposition signature | Prometheus/OpenMetrics content type or HELP/TYPE structure is returned. | Generic numbers and text are insufficient. | Two fixed paths; at most 32 KiB; retain subtype only. | IMPLEMENTED | TESTED |
| GDV-WEB-027 | Sensitive health or status endpoint exposed | CONFIGURATION WEAKNESS | Bounded HTTP GET | Medium | High from structured indicator names | Health/status endpoint discloses component, version, dependency, build, or topology keys. | Simple `OK` and generic status JSON are negative. | Four fixed paths; 16 KiB; retain allowlisted key names only. | IMPLEMENTED | TESTED |
| GDV-WEB-028 | Source-control metadata exposed | CONFIRMED CONFIGURATION EXPOSURE | Bounded HTTP GET | High | High from `.git`, `.svn`, or `.hg` signature | Fixed metadata path returns a format-specific HEAD/config/working-copy marker. | Status 200 and branded soft-404 responses are insufficient. | Four fixed requests; 4–8 KiB; never clone, traverse, or follow metadata. | IMPLEMENTED | TESTED |
| GDV-WEB-029 | Environment file exposure indicator | VULNERABILITY INDICATOR | Bounded HTTP GET | Critical | High from multiple assignment markers | Curated `.env` path contains at least three assignment lines and multiple environment-sensitive key-name patterns. | HTML/error pages and one generic assignment are negative. | 8 KiB prefix; values immediately discarded; retain count only. | IMPLEMENTED | TESTED |
| GDV-WEB-030 | Backup, configuration, or database artifact exposure indicator | VULNERABILITY INDICATOR | Bounded HTTP GET | High/Critical | High from content/magic signature | Fixed candidate returns archive magic/type, database-dump marker, or configuration-backup marker. | Filename/status alone and soft-404 matches are insufficient. | 4–8 KiB prefix only; never extract or continue downloading. | IMPLEMENTED | TESTED |
| GDV-WEB-031 | robots.txt security-relevant disclosure | INFORMATIONAL OBSERVATION | Bounded HTTP GET | Low | High from conservative path patterns | robots.txt discloses administrative, private, internal, backup, debug, or staging paths. | Presence and ordinary crawler exclusions are negative. | One 16 KiB request; retain at most five paths; never follow them. | IMPLEMENTED | TESTED |
| GDV-WEB-032 | sitemap.xml discovery | INFORMATIONAL OBSERVATION | Bounded HTTP GET | Informational | High from valid sitemap root | Parsed XML root is `urlset` or `sitemapindex`. | Generic XML is insufficient. | One 64 KiB request; bounded count/sample; never crawl listed URLs. | IMPLEMENTED | TESTED |
| GDV-WEB-033 | Web server technology identified | INFORMATIONAL OBSERVATION | HTTP/Nmap fingerprint matcher | Informational | High exact banner/signature; medium multi-indicator | Apache, nginx, IIS, Tomcat, Gunicorn, Jetty, Lighttpd, or OpenResty normalizes with evidence. | Product existence is not vulnerability; generic headers rejected. | Metadata/body signature only. | IMPLEMENTED | TESTED |
| GDV-WEB-034 | Web application framework identified | INFORMATIONAL OBSERVATION | HTTP fingerprint matcher | Informational | High exact header/cookie; medium multi-indicator | Node.js/Express, Flask, Django, Spring Boot, or ASP.NET normalizes with evidence. | One generic token is insufficient. | Metadata/signature only. | IMPLEMENTED | TESTED |
| GDV-WEB-035 | Content-management platform identified | INFORMATIONAL OBSERVATION | HTTP fingerprint matcher | Informational | High distinctive path/header; medium multi-indicator | WordPress, Drupal, or Joomla signature normalizes. | No vulnerability inference. | Bounded existing response/fixed HEAD only. | IMPLEMENTED | TESTED |
| GDV-WEB-036 | Administrative or development platform identified | INFORMATIONAL OBSERVATION | HTTP fingerprint matcher | Informational | High distinctive header; medium multi-indicator | Jenkins, Grafana, Kibana, phpMyAdmin, GitLab, or SonarQube normalizes. | Generic login/admin wording is negative. | Bounded metadata/signature only. | IMPLEMENTED | TESTED |
| GDV-WEB-037 | Sensitive response missing cache controls | SECURITY HARDENING ISSUE | HTTP response | Medium | Medium/high from auth/session context | Authentication/session-sensitive response lacks `no-store` or equivalent controls. | Public/static pages suppressed; missing cache header alone is insufficient. | Existing response metadata only. | IMPLEMENTED | TESTED |

## TLS / certificate security — 16 rules

| ID | Title | Classification | Source | Default severity | Confidence model | Exact condition | FP control | Safety behavior | Implementation | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| GDV-TLS-001 | Expired TLS certificate | CONFIGURATION WEAKNESS | TLS certificate | High | High | Parsed not-after is in the past. | Parse failure is unknown. | Handshake only. | IMPLEMENTED | TESTED |
| GDV-TLS-002 | Self-signed or otherwise untrusted TLS certificate | CONFIGURATION WEAKNESS | Verified TLS handshake | Medium | High trust failure; self-signed only when determinable | Chain verification fails. | Trust failure does not imply self-signing. | Verified first; optional explicit untrusted evidence path. | IMPLEMENTED | TESTED |
| GDV-TLS-003 | Certificate hostname mismatch | CONFIGURATION WEAKNESS | TLS identity | High | High explicit mismatch | SAN/CN assessment explicitly fails. | Chain failure alone leaves unknown. | No deprecated matcher. | IMPLEMENTED | TESTED |
| GDV-TLS-004 | TLS 1.0 supported | VULNERABILITY INDICATOR | TLS capability probe | High | High negotiated | Endpoint negotiates TLS 1.0. | Protocol failure is unknown/negative. | Bounded handshake. | IMPLEMENTED | TESTED |
| GDV-TLS-005 | TLS 1.1 supported | VULNERABILITY INDICATOR | TLS capability probe | Medium | High negotiated | Endpoint negotiates TLS 1.1. | Protocol failure is unknown/negative. | Bounded handshake. | IMPLEMENTED | TESTED |
| GDV-TLS-006 | Weak cipher suite supported | VULNERABILITY INDICATOR | TLS capability probe | High | High negotiated | Conservative weak-cipher set matches. | Name substring alone is insufficient. | Bounded handshake. | IMPLEMENTED | TESTED |
| GDV-TLS-007 | Certificate expires soon | SECURITY HARDENING ISSUE | TLS certificate | Medium | High parsed date | Days remaining is within configured threshold. | Expired handled separately. | Handshake only. | IMPLEMENTED | TESTED |
| GDV-TLS-008 | RSA certificate key below 2048 bits | CONFIGURATION WEAKNESS | Parsed certificate public key | High | High when algorithm/size parsed | Certificate RSA public key size is <2048. | Non-RSA/unknown size produces no finding. | Parse certificate only. | IMPLEMENTED | TESTED |
| GDV-TLS-009 | SHA-1 certificate signature | VULNERABILITY INDICATOR | Parsed certificate | High | High exact OID/name | Certificate signature algorithm is SHA-1 based. | Exact algorithm mapping only. | Parse certificate only. | IMPLEMENTED | TESTED |
| GDV-TLS-010 | MD5 certificate signature | VULNERABILITY INDICATOR | Parsed certificate | Critical | High exact OID/name | Certificate signature algorithm is MD5 based. | Exact algorithm mapping only. | Parse certificate only. | IMPLEMENTED | TESTED |
| GDV-TLS-011 | Other weak certificate signature algorithm | VULNERABILITY INDICATOR | Parsed certificate | High | High documented algorithm set | Signature matches documented weak set excluding SHA-1/MD5 rules. | No unknown-to-weak conversion; deduplicate 009/010. | Parse certificate only. | IMPLEMENTED | TESTED |
| GDV-TLS-012 | Incomplete TLS certificate chain | CONFIGURATION WEAKNESS | Verified handshake diagnostics | Medium | High explicit chain diagnostic; medium independently parsed chain | Verification explicitly reports missing issuer/intermediate and evidence supports incomplete chain. | Untrusted root/self-signed/hostname mismatch alone is insufficient. | Handshake/chain metadata only. | IMPLEMENTED | TESTED |
| GDV-TLS-013 | TLS compression enabled | CONFIGURATION WEAKNESS | TLS negotiated session | High | High when compression method is non-null | Negotiated TLS session reports compression enabled. | Unsupported API/unknown stays unknown. | Bounded handshake only. | IMPLEMENTED | TESTED |
| GDV-TLS-014 | Forward secrecy unavailable | SECURITY HARDENING ISSUE | Negotiated/supported cipher metadata | Medium | High exact key-exchange; medium conservative negotiated inference | Endpoint's viable modern cipher set lacks ECDHE/DHE forward secrecy. | TLS 1.3 is forward-secret; unknown suite mapping suppresses. | Bounded handshakes only. | IMPLEMENTED | TESTED |
| GDV-TLS-015 | OCSP stapling absent | SECURITY HARDENING ISSUE | TLS handshake | Low | High when API explicitly returns no staple | Publicly trusted end-entity certificate handshake provides no OCSP staple where assessment API supports it. | Self-signed/private/unknown API suppresses. | Bounded handshake only. | IMPLEMENTED | TESTED |
| GDV-TLS-016 | Certificate identity inconsistent across endpoints | CONFIGURATION WEAKNESS | Multiple TLS assessments | Medium | High exact identity comparison; medium partial metadata | Same target identity presents materially different certificate subjects/SANs across discovered TLS ports. | Intentional distinct hostnames and unparseable identities suppress/qualify. | Compare collected evidence; no new connection. | IMPLEMENTED | TESTED |

## Passive traffic — 26 rules

| ID | Title | Classification | Source | Default severity | Confidence model | Exact condition | FP control | Safety behavior | Implementation | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| GDV-TRF-001 | Plaintext HTTP traffic observed | PASSIVE EVIDENCE | TShark | Medium | High decoded protocol | HTTP observed without TLS. | Does not imply compromise. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-002 | HTTP Basic Authentication observed over plaintext HTTP | PASSIVE EVIDENCE | TShark | High | High/confirmed direct marker | Basic auth presence in plaintext HTTP. | Requires auth field marker. | Values never requested/stored. | IMPLEMENTED | TESTED |
| GDV-TRF-003 | FTP traffic observed | PASSIVE EVIDENCE | TShark | Medium | High decoded protocol | FTP traffic observed. | No compromise claim. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-004 | FTP credential exchange observed in plaintext | PASSIVE EVIDENCE | TShark | Critical | High direct command marker | USER/PASS presence observed. | Requires exact command. | Argument never requested/stored. | IMPLEMENTED | TESTED |
| GDV-TRF-005 | Telnet traffic observed | PASSIVE EVIDENCE | TShark | High | High decoded protocol | Telnet observed. | No auth assumption. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-006 | Telnet authentication or command traffic observed | PASSIVE EVIDENCE | TShark | Critical | High data-presence marker | Telnet data is present. | Content not interpreted as credential. | Payload never retained. | IMPLEMENTED | TESTED |
| GDV-TRF-007 | Unencrypted POP3 traffic observed | PASSIVE EVIDENCE | TShark | High | High decoded protocol | POP3 observed without TLS. | TLS-layer POP3 suppressed. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-008 | SMTP authentication observed over unencrypted transport | PASSIVE EVIDENCE | TShark | High | Confirmed direct command outside TLS | SMTP AUTH marker occurs without TLS layer. | SMTP without AUTH and AUTH under TLS are negative. | Frame marker only; blobs never requested. | IMPLEMENTED | TESTED |
| GDV-TRF-009 | SMBv1 traffic observed | PASSIVE EVIDENCE | TShark | High | High decoded dialect | SMBv1 observed. | SMB2+ suppressed. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-010 | DNS traffic observed in plaintext | INFORMATIONAL OBSERVATION | TShark | Informational | High decoded protocol | Plain DNS query observed. | Never classify normal DNS as malicious. | Query metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-011 | Repeated TCP connection failures or resets observed | PASSIVE EVIDENCE | TShark aggregation | Low | Medium threshold | Same endpoint reset count reaches configured threshold. | One/few resets negative. | Aggregate metadata. | IMPLEMENTED | TESTED |
| GDV-TRF-012 | Possible SYN-scan-like traffic pattern observed | VULNERABILITY INDICATOR | TShark aggregation | Medium | Medium conservative heuristic | One source contacts many ports with SYN and few handshakes. | Small/ordinary establishment suppressed. | Aggregate flags only. | IMPLEMENTED | TESTED |
| GDV-TRF-013 | Unencrypted LDAP traffic observed | PASSIVE EVIDENCE | TShark | High | High decoded LDAP without TLS | LDAP operations observed without TLS/LDAPS. | TLS-layer LDAP suppressed. | Metadata/operation type only. | IMPLEMENTED | TESTED |
| GDV-TRF-014 | RDP traffic observed | PASSIVE EVIDENCE | TShark | Medium | High decoded protocol; medium port+handshake | RDP/X.224 negotiation is observed. | Port alone without handshake is insufficient. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-015 | VNC traffic observed | PASSIVE EVIDENCE | TShark | High | High RFB signature | RFB/VNC handshake is observed. | Port alone is insufficient. | Version/security-type metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-016 | TFTP traffic observed | PASSIVE EVIDENCE | TShark | Medium | High decoded protocol | TFTP request/data metadata observed. | UDP/69 alone is insufficient. | Opcode/endpoint only; filenames redacted. | IMPLEMENTED | TESTED |
| GDV-TRF-017 | SIP signalling observed | PASSIVE EVIDENCE | TShark | Low | High decoded protocol | SIP request/response metadata observed. | RTP/port alone is insufficient. | Method/status only; URIs/tokens redacted. | IMPLEMENTED | TESTED |
| GDV-TRF-018 | RTSP traffic observed | PASSIVE EVIDENCE | TShark | Medium | High decoded protocol | RTSP method/status metadata observed without TLS. | Generic streaming traffic negative. | Method/status only; URLs redacted. | IMPLEMENTED | TESTED |
| GDV-TRF-019 | MQTT traffic observed without TLS | PASSIVE EVIDENCE | TShark | High | High decoded MQTT outside TLS | MQTT control packets observed without TLS. | TLS-layer MQTT suppressed. | Packet type only; topics/payloads not retained. | IMPLEMENTED | TESTED |
| GDV-TRF-020 | AMQP traffic observed without TLS | PASSIVE EVIDENCE | TShark | High | High decoded AMQP outside TLS | AMQP protocol header/frames observed without TLS. | TLS-layer AMQP suppressed. | Frame metadata only. | IMPLEMENTED | TESTED |
| GDV-TRF-021 | Unencrypted IMAP traffic observed | PASSIVE EVIDENCE | TShark | High | High decoded IMAP outside TLS | IMAP commands observed without TLS. | IMAPS/TLS-layer IMAP suppressed. | Command verb only; arguments not retained. | IMPLEMENTED | TESTED |
| GDV-TRF-022 | NTLM authentication metadata observed | PASSIVE EVIDENCE | TShark marker | Medium | High exact NTLMSSP marker | NTLM negotiation/authentication presence is observed. | No hash/identity extraction. | Frame/protocol marker only. | IMPLEMENTED | TESTED |
| GDV-TRF-023 | HTTP Digest or Negotiate authentication metadata observed | PASSIVE EVIDENCE | TShark marker | Medium | High exact scheme marker | Digest or Negotiate authorization/challenge presence is observed. | Generic authorization traffic is insufficient. | Scheme boolean only; values never requested. | IMPLEMENTED | TESTED |
| GDV-TRF-024 | Bearer, JWT, or API-key authorization metadata observed | PASSIVE EVIDENCE | TShark marker | High | High exact field/scheme marker; medium conservative API-key header-name marker | Bearer/JWT/API-key-like authorization presence is observed. | Pattern must identify scheme/type, not arbitrary text. | Booleans only; token/value never requested. | IMPLEMENTED | TESTED |
| GDV-TRF-025 | Potential private-key material observed | PASSIVE EVIDENCE | TShark bounded presence matcher | Critical | High exact private-key envelope marker | Reassembled plaintext application metadata contains a private-key envelope signature. | Generic word `key` is negative. | Presence boolean only; bytes/content never retained/logged. | IMPLEMENTED | TESTED |
| GDV-TRF-026 | Potential payment-card-like material observed | PASSIVE EVIDENCE | TShark bounded presence matcher | Critical | Medium after format plus checksum/context gate | Plaintext application data contains card-number-like format satisfying checksum and payment context. | Require Luhn/context; suppress random numeric identifiers. | Presence/count only; digits never returned or logged. | IMPLEMENTED | TESTED |

## Correlation — 20 rules

| ID | Title | Classification | Source | Default severity | Confidence model | Exact condition | FP control | Safety behavior | Implementation | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| GDV-COR-001 | Plaintext HTTP authentication exposure | CORRELATED FINDING | Nmap + TShark | High | Confirmed direct passive auth | Same endpoint has HTTP service, plaintext HTTP, and Basic auth evidence. | Target/port alignment required. | Redacted evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-002 | Plaintext FTP authentication confirmed | CORRELATED FINDING | Nmap + TShark | Critical | Confirmed | Same FTP endpoint has USER/PASS evidence. | Target/port alignment required. | Redacted evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-003 | Insecure Telnet service actively used | CORRELATED FINDING | Nmap + TShark | High/Critical | High use; confirmed data marker | Same Telnet endpoint is exposed and observed. | Target/port alignment required. | Content not retained. | IMPLEMENTED | TESTED |
| GDV-COR-004 | Deprecated TLS protocol confirmed | CORRELATED FINDING | TLS + TShark | High | Confirmed | Active TLS 1.0/1.1 support aligns with passive use. | Exact version/endpoint alignment. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-COR-005 | Web transport and hardening weaknesses | CORRELATED FINDING | Nmap + HTTP | Medium/High | High multiple indicators | Same web endpoint has at least two relevant weaknesses. | One missing header is insufficient. | Existing evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-006 | Untrusted TLS certificate with hostname mismatch | CORRELATED FINDING | TLS | High | High explicit properties | Trusted is false and hostname match is explicitly false. | Unknown hostname result suppresses. | Existing evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-007 | SMBv1 service exposure confirmed in traffic | CORRELATED FINDING | Nmap + TShark | Critical | Confirmed | SMB endpoint aligns with SMBv1 traffic. | Exact endpoint alignment. | Metadata only. | IMPLEMENTED | TESTED |
| GDV-COR-008 | Exposed service with repeated connection failures | CORRELATED FINDING | Nmap + TShark | Medium | Medium | Reset threshold maps to same open service. | Does not prove attack. | Aggregate evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-009 | Administrative service with exposed management page | CORRELATED FINDING | Network + HTTP | High | High independent sources | NET-008 endpoint aligns with product-specific admin/management page. | Generic login page and port-only mismatch suppress. | Existing evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-010 | Authentication endpoint with weak transport protection | CORRELATED FINDING | HTTP + TLS/traffic | High | High multiple indicators; confirmed passive credential presence | Auth/session endpoint aligns with plaintext transport or material TLS weakness. | Generic login text alone insufficient. | Redacted metadata only. | IMPLEMENTED | TESTED |
| GDV-COR-011 | SMTP service with open relay confirmation | CORRELATED FINDING | Nmap + NET-020 | Critical | Confirmed | SMTP exposure and safe relay confirmation align. | Banner/port alone insufficient. | No mail sent; envelope evidence only. | IMPLEMENTED | TESTED |
| GDV-COR-012 | SMBv1 with SMB signing weakness | CORRELATED FINDING | NET-010 + NET-011/TShark | Critical | Confirmed when both active; high mixed evidence | Same SMB endpoint supports SMBv1 and lacks required signing. | Exact endpoint/dialect alignment. | Negotiation metadata only. | IMPLEMENTED | TESTED |
| GDV-COR-013 | Redis exposure with unauthenticated access | CORRELATED FINDING | Nmap + NET-014 | Critical | Confirmed | Redis service exposure aligns with unauthenticated PING success. | Port alone insufficient. | No key access or mutation. | IMPLEMENTED | TESTED |
| GDV-COR-014 | MongoDB exposure with unauthenticated access | CORRELATED FINDING | Nmap + NET-015 | Critical | High/confirmed from handshake | MongoDB service aligns with unauthenticated metadata response. | No data enumeration. | Handshake metadata only. | IMPLEMENTED | TESTED |
| GDV-COR-015 | Docker API unauthenticated management exposure | CORRELATED FINDING | Nmap + NET-017 | Critical | Confirmed | Docker service aligns with an explicit safe-check management-capability flag beyond version metadata. | Port/banner and `/version` alone are insufficient. | No container/action endpoints. | IMPLEMENTED | TESTED |
| GDV-COR-016 | Kubernetes API anonymous capability exposure | CORRELATED FINDING | Nmap + NET-018 | High | Confirmed bounded capability | Kubernetes exposure aligns with an explicit anonymous-capability flag beyond version metadata. | `/version` alone never triggers this correlation. | No resource enumeration or mutation. | IMPLEMENTED | TESTED |
| GDV-COR-017 | Elasticsearch API unrestricted exposure | CORRELATED FINDING | Nmap + NET-016 | High | Confirmed bounded capability | Elasticsearch exposure aligns with an explicit unrestricted-capability flag beyond root metadata. | Generic JSON, port 9200, and root metadata alone are insufficient. | No index/document/search operation. | IMPLEMENTED | TESTED |
| GDV-COR-018 | Authentication endpoint with session-cookie weakness | CORRELATED FINDING | HTTP findings | High | High multiple related indicators | Same endpoint has strong auth-page context and WEB-010/011/018/019 cookie weakness. | Generic login text and unrelated port suppress. | Cookie names/flags only. | IMPLEMENTED | TESTED |
| GDV-COR-019 | Technology fingerprint with high-confidence offline intelligence match | CORRELATED FINDING | Fingerprint + intelligence provider | High | High exact match; medium probable match cannot raise to high | Normalized product/version/CPE aligns with high-confidence offline intelligence record. | Product existence or insufficient version never implies vulnerability. | Offline read-only provider; evidence/status only. | IMPLEMENTED | TESTED |
| GDV-COR-020 | Passive credential evidence aligned with active service exposure | CORRELATED FINDING | Nmap/HTTP + TShark | Critical | Confirmed | Redacted passive credential/token-presence evidence aligns with its corresponding active service endpoint. | Protocol, target, and port must all match; deduplicate specialized COR rules. | Presence booleans only; no secret content. | IMPLEMENTED | TESTED |

## Completed implementation phases

No phase may start until the previous phase gate passes. Every gate runs
`python -m pytest -v`, `python -m compileall gandiva`, and `git diff --check`.

1. **V2-A — Safe network configuration (13 rules):** NET-009–NET-021; bounded protocol clients and network evidence models.
2. **V2-B1 — HTTP policy/cookie/method rules (10 rules):** WEB-013–WEB-022; extend safe response and OPTIONS metadata.
3. **V2-B2 — HTTP endpoint exposure rules (10 rules):** WEB-023–WEB-032; fixed-path bounded probe planner, signature-only evidence.
4. **V2-F — Technology/version intelligence (5 rules):** WEB-033–WEB-037 plus offline intelligence architecture needed by COR-019. WEB-037 remains response-policy analysis; technology rules are WEB-033–036.
5. **V2-C — TLS expansion (9 rules):** TLS-008–TLS-016; certificate/session evidence with unknown-preserving behavior.
6. **V2-D1 — Passive protocol expansion (9 rules):** TRF-013–TRF-021; allowlisted protocol metadata.
7. **V2-D2 — Passive sensitive-presence expansion (5 rules):** TRF-022–TRF-026; marker-only collection and end-to-end secret planting tests.
8. **V2-G — Correlation expansion (12 rules):** COR-009–COR-020; strict target/port/protocol joins and deduplication.
9. **V2 final acceptance:** 120 unique implemented/tested IDs, report serialization, no cloud rules, and no state-changing checks verified; metadata promoted to `2.0`.

## Implemented architecture

Key additions:

- `gandiva/models/network_checks.py`
- `gandiva/models/intelligence.py` or `gandiva/intelligence/models.py`
- `gandiva/integrations/service_checks.py` split into protocol-focused modules if size requires
- `gandiva/integrations/http_probe_planner.py`
- `gandiva/intelligence/__init__.py`
- `gandiva/intelligence/models.py`
- `gandiva/intelligence/provider.py`
- `gandiva/intelligence/matcher.py`
- phase-specific detector, integration, redaction, correlation, and reporting tests

Key modifications:

- `gandiva/models/http.py`, `tls.py`, and `traffic.py`
- `gandiva/integrations/http_client.py`, `tls_client.py`, `tshark_runner.py`, and `tshark_parser.py`
- `gandiva/detections/network.py`, `web.py`, `tls.py`, and `traffic.py`
- `gandiva/correlation/rules.py` and `engine.py`
- `gandiva/core/scanner.py` for evidence orchestration only
- `gandiva/utils/redaction.py` for exact keys: token, bearer, jwt, api-key,
  apikey, secret, private-key, credential, smtp-auth, and ftp-pass
- existing report renderers only for clean optional intelligence sections; all
  findings continue through generic JSON/HTML/Markdown/CSV paths
- `README.md` and version metadata after phase gates

Cloud-specific security assessment remains outside Detection Matrix v2.0 scope.
