# Project Gandiva

## Integrated Vulnerability Assessment Report

- Target: 10.15.20.23
- Scan timestamp: 20260808T011310620729Z
- Report generation timestamp: 2026-08-08T01:13:10.806386+00:00

## Executive Summary

The assessment identified 15 findings and 2 correlated security issues. The highest observed severity was High.

## Assessment Scope

- Services discovered: 3
- HTTP assessment ran: Yes
- TLS assessment ran: Yes
- Traffic analysis ran: No

## Severity Breakdown

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 1 |
| Medium | 4 |
| Low | 1 |
| Informational | 9 |

## Discovered Services

| Host | Port | Protocol | Service | Product | Version | State |
|---|---:|---|---|---|---|---|
| 10.15.20.23 | 22 | tcp | ssh | OpenSSH | 9.6p1 Ubuntu 3ubuntu13.18 | open |
| 10.15.20.23 | 25 | tcp | smtp | Postfix smtpd |  | open |
| 10.15.20.23 | 443 | tcp | https |  |  | open |

## Findings

### GDV-TLS-003 — Certificate hostname mismatch

- Severity: high
- Confidence: high
- Source: tls
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: The certificate identity does not match the assessed hostname.

Evidence: Certificate does not match hostname 10.15.20.23.

Recommendation: Deploy a certificate whose subject alternative names include the service hostname.

### GDV-NET-008 — Administrative service exposed

- Severity: medium
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: A remote administrative or management service is exposed on the assessed interface.

Evidence: SSH administrative service on TCP port 22; service: ssh; product: OpenSSH; version: 9.6p1 Ubuntu 3ubuntu13.18

Recommendation: Restrict administrative services to trusted management networks, VPNs, bastion hosts, or allowlisted addresses and enforce strong authentication.

### GDV-NET-007 — Potentially risky service exposed: SMTP

- Severity: medium
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: SMTP is exposed on its commonly associated TCP port and may increase the target's attack surface.

Evidence: TCP port 25 is open; Nmap service: smtp

Recommendation: Restrict SMTP exposure to required systems and verify relay, authentication, and anti-abuse controls.

### GDV-WEB-002 — Missing Strict-Transport-Security

- Severity: medium
- Confidence: high
- Source: http
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: The HTTPS response does not advertise HSTS. This is a transport security hardening weakness, not evidence of confirmed exploitation.

Evidence: Strict-Transport-Security header was absent from the HTTP response.

Recommendation: After confirming all content is available over HTTPS, add a suitable Strict-Transport-Security policy.

### GDV-TLS-002 — TLS certificate is not trusted

- Severity: medium
- Confidence: high
- Source: tls
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: Certificate-chain validation failed, but the certificate was not proven to be self-signed.

Evidence: TLS certificate verification failed: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1000)

Recommendation: Use a certificate issued by a trusted authority and provide the complete certificate chain.

### GDV-WEB-005 — Missing X-Content-Type-Options

- Severity: low
- Confidence: high
- Source: http
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: The response lacks X-Content-Type-Options, which is a browser content-type hardening weakness.

Evidence: X-Content-Type-Options header was absent from the HTTP response.

Recommendation: Set X-Content-Type-Options to nosniff.

### GDV-NET-001 — Host reachable

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:
- Protocol: 

Description: Nmap reported that the target host is reachable.

Evidence: Host status: up

Recommendation: Review the exposed services to confirm they are required and appropriately restricted.

### GDV-NET-006 — Operating system fingerprint identified

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:
- Protocol: 

Description: Nmap provided a probabilistic operating-system fingerprint; the identification is not definitive.

Evidence: Nmap OS fingerprint suggests Linux 2.6.32 Linux 2.6.X with 92% accuracy; CPE: cpe:/o:linux:linux_kernel:2.6.32.

Recommendation: Maintain the identified operating system on a supported and fully patched release.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 22 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: ssh

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-NET-005 — Product and version identified

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap identified the product and version for an exposed service.

Evidence: Product: OpenSSH; version: 9.6p1 Ubuntu 3ubuntu13.18

Recommendation: Maintain the product at a supported and fully patched version.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 25 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: smtp

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 443 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: https

Recommendation: Verify that the identified service is expected and securely configured.

## Correlated Findings

Correlations combine multiple pieces of evidence and remain distinct from raw findings.

### GDV-COR-005 — Web transport and hardening weaknesses

- Severity: medium
- Confidence: high
- Endpoint: 10.15.20.23:443
- Sources: nmap, http
- Related findings: GDV-NET-004, GDV-WEB-002, GDV-WEB-005

Correlation reason: 2 related web weaknesses coexist on the same endpoint.

Evidence:
- nmap / GDV-NET-004: Web service identified on TCP port 443
- http / GDV-WEB-002: Missing Strict-Transport-Security
- http / GDV-WEB-005: Missing X-Content-Type-Options

Recommendation: Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies.

### GDV-COR-006 — Untrusted TLS certificate with hostname mismatch

- Severity: high
- Confidence: high
- Endpoint: 10.15.20.23:443
- Sources: tls
- Related findings: GDV-TLS-002, GDV-TLS-003

Correlation reason: Two distinct certificate properties—trust and hostname identity—both failed explicitly.

Evidence:
- tls / GDV-TLS-002: Certificate trust validation failed
- tls / GDV-TLS-003: Certificate identity explicitly mismatched the hostname

Recommendation: Install a certificate issued by a trusted authority whose SAN identities match the service hostname.

## TLS Assessment

| Host | Port | Trusted | Hostname Match | TLS Version | Cipher | Expiry |
|---|---:|---|---|---|---|---|
| 10.15.20.23 | 443 | False | False | TLSv1.3 | TLS_AES_256_GCM_SHA384 | 2036-08-03T14:51:39+00:00 |

## Passive Traffic Assessment

| Protocol | Source | Destination | Evidence Type | TLS Version |
|---|---|---|---|---|
| No traffic data recorded |  |  |  |  |

## Recommendations Summary

- Review the exposed services to confirm they are required and appropriately restricted.
- Maintain the identified operating system on a supported and fully patched release.
- Confirm that this port is required and restrict access to authorised networks where possible.
- Verify that the identified service is expected and securely configured.
- Maintain the product at a supported and fully patched version.
- Restrict administrative services to trusted management networks, VPNs, bastion hosts, or allowlisted addresses and enforce strong authentication.
- Restrict SMTP exposure to required systems and verify relay, authentication, and anti-abuse controls.
- After confirming all content is available over HTTPS, add a suitable Strict-Transport-Security policy.
- Set X-Content-Type-Options to nosniff.
- Use a certificate issued by a trusted authority and provide the complete certificate chain.
- Deploy a certificate whose subject alternative names include the service hostname.
- Deploy HTTPS where needed and implement the missing security headers with application-appropriate policies.
- Install a certificate issued by a trusted authority whose SAN identities match the service hostname.

## Methodology and Limitations

Gandiva combines active service discovery, HTTP/TLS assessment, passive traffic analysis, and evidence correlation.

- Results represent the observed assessment state.
- Version detection does not by itself prove vulnerability.
- Passive findings depend on captured traffic.
- Correlation reduces manual interpretation but does not eliminate false positives.
- No exploitation was performed.
