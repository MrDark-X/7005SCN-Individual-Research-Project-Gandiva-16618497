# Project Gandiva

## Integrated Vulnerability Assessment Report

- Target: 10.15.20.23
- Scan timestamp: 20260809T134212718172Z
- Report generation timestamp: 2026-08-09T13:42:31.106895+00:00

## Executive Summary

The assessment identified 11 detection findings, 0 known-vulnerability matches, and 0 correlated security issues. The highest observed severity was Low.

## Assessment Scope

- Services discovered: 3
- HTTP assessment ran: Yes
- TLS assessment ran: Yes
- Traffic analysis ran: No

## Exposure Context

- Target scope: private
- Internet exposure: not_confirmed
- Address scope does not prove Internet exposure.

## Severity Breakdown

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 2 |
| Informational | 9 |

## Discovered Services

| Host | Port | Protocol | Service | Product | Version | State |
|---|---:|---|---|---|---|---|
| 10.15.20.23 | 22 | tcp | ssh | OpenSSH | 9.6p1 Ubuntu 3ubuntu13.18 | open |
| 10.15.20.23 | 25 | tcp | smtp | Postfix smtpd |  | open |
| 10.15.20.23 | 443 | tcp | https |  |  | open |

## Detection Findings

### GDV-NET-008 — Administrative service reachable

- Severity: low
- Class: exposure
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: A remote administrative or management service is exposed on the assessed interface.

Evidence: SSH administrative service on TCP port 22; service: ssh; product: OpenSSH; version: 9.6p1 Ubuntu 3ubuntu13.18

Recommendation: Restrict administrative services to trusted management networks, VPNs, bastion hosts, or allowlisted addresses and enforce strong authentication.

### GDV-NET-007 — Potentially risky service exposed: SMTP

- Severity: low
- Class: exposure
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: SMTP is exposed on its commonly associated TCP port and may increase the target's attack surface.

Evidence: TCP port 25 is open; Nmap service: smtp

Recommendation: Restrict SMTP exposure to required systems and verify relay, authentication, and anti-abuse controls.

### GDV-NET-001 — Host reachable

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:
- Protocol: 

Description: Nmap reported that the target host is reachable.

Evidence: Host status: up

Recommendation: Review the exposed services to confirm they are required and appropriately restricted.

### GDV-NET-006 — Operating system fingerprint identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: medium
- Source: nmap
- Endpoint: 10.15.20.23:
- Protocol: 

Description: Nmap provided a probabilistic operating-system fingerprint; the identification is not definitive.

Evidence: Nmap OS fingerprint suggests Linux 3.8 Linux 3.X with 89% accuracy; CPE: cpe:/o:linux:linux_kernel:3.8.

Recommendation: Maintain the identified operating system on a supported and fully patched release.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 22 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: ssh

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-NET-005 — Product and version identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:22
- Protocol: tcp

Description: Nmap identified the product and version for an exposed service.

Evidence: Product: OpenSSH; version: 9.6p1 Ubuntu 3ubuntu13.18

Recommendation: Maintain the product at a supported and fully patched version.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 25 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:25
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: smtp

Recommendation: Verify that the identified service is expected and securely configured.

### GDV-NET-002 — Open TCP port detected

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: Nmap detected an open TCP port on the target.

Evidence: TCP port 443 state: open

Recommendation: Confirm that this port is required and restrict access to authorised networks where possible.

### GDV-NET-004 — Service identified

- Severity: informational
- Class: observation
- Validation: observed
- Scope: private
- Internet exposure: not_confirmed
- Confidence: high
- Source: nmap
- Endpoint: 10.15.20.23:443
- Protocol: tcp

Description: Nmap identified the service exposed on an open TCP port.

Evidence: Service name: https

Recommendation: Verify that the identified service is expected and securely configured.

## Known Vulnerabilities

No known-vulnerability matches were recorded.

## Correlated Findings

Correlations combine multiple pieces of evidence and remain distinct from raw findings.

No correlations were produced.

## TLS Assessment

| Host | Port | Trusted | Hostname Match | TLS Version | Cipher | Expiry |
|---|---:|---|---|---|---|---|
| 10.15.20.23 | 443 |  |  |  |  |  |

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

## Methodology and Limitations

Gandiva combines active service discovery, HTTP/TLS assessment, passive traffic analysis, and evidence correlation.

- Results represent the observed assessment state.
- Version detection does not by itself prove vulnerability.
- Passive findings depend on captured traffic.
- Correlation reduces manual interpretation but does not eliminate false positives.
- No exploitation was performed.
