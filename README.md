# Project Gandiva — Detection Matrix v2.0

Project Gandiva is an independent Python vulnerability-assessment prototype.
Milestone 7 preserves all assessment and correlation capabilities and adds a
pure presentation layer for HTML, Markdown, and CSV reports. It contains no
exploitation, injection, brute force, CVE lookup, database storage, or GUI.

Detection Matrix v2.0 implements and tests all 120 frozen rules: 21 network,
37 web, 16 TLS, 26 passive-traffic, and 20 correlation rules. This retains all
47 v1.5 rules and adds 73 conservatively gated v2 rules.
See `docs/detection-matrix-v2.0.md` for
the complete traceability matrix. These rules are not all exploitable
vulnerabilities; many are informational observations or security indicators.

The v2 additions include bounded, non-state-changing service checks; curated
HTTP endpoint probes; normalized offline technology intelligence; expanded TLS
and passive protocol evidence; and endpoint-aligned correlations. Cloud-specific
assessment is outside v2.0 scope.

## Requirements

- Python 3.11 or newer
- Nmap available on `PATH`
- Permission to scan the selected target

Only scan systems for which you have explicit authorisation.

## Usage

Run from the project root:

```bash
python -m gandiva.main example.com
python -m gandiva.main https://example.com/path --timeout 120 --verbose
python -m gandiva.main example.com --http-connect-timeout 3 --http-read-timeout 8 --no-http-redirects
python -m gandiva.main example.com --tls-timeout 4 --tls-expiry-warning-days 45
python -m gandiva.main example.com --pcap lab-traffic.pcapng
python -m gandiva.main example.com --capture-interface eth0 --capture-seconds 30
python -m gandiva.main example.com --report-format html
python -m gandiva.main example.com --report-format all --report-dir outputs/reports
```

Exactly one IPv4 address, DNS hostname, or HTTP(S) URL is accepted. For a URL,
only its hostname is scanned. The fixed Nmap operation is equivalent to
`nmap -sV -oX - -- TARGET`, executed without a shell.

Each successful run prints a serialisable JSON result and writes timestamped raw
XML and an enhanced JSON report beneath `outputs/nmap/`. The report preserves the
scan result and adds network findings plus severity counts. Use `--output-dir`
to select a different directory and `--timeout` to bound Nmap execution time.

The engine reports host reachability, open TCP ports, identified services, and
identified product versions as informational observations. Only configured
risky-service ports generate medium or high findings.

Open Nmap services on ports 80, 443, 8000, 8080, and 8443 are assessed as web
services. Services on other ports are included when Nmap explicitly identifies
HTTP or HTTPS. HTTP controls include independent connection/read timeouts,
same-endpoint redirects, and a configurable User-Agent. TLS certificate
verification remains enabled; certificate failures are recorded in
`http_assessments` for future TLS analysis.

TLS evidence is stored in `tls_assessments` and includes certificate identity,
validity, trust, hostname matching, negotiated settings, and probed legacy
capabilities where available. TLS findings join the same finding list and
severity summary.

`--allow-untrusted-tls` is disabled by default. In authorised controlled
testing it permits a second, explicitly unverified HTTPS connection only after
the normal verified request fails. The HTTP evidence records both
`tls_verification_bypassed: true` and the original validation error.

Traffic analysis is disabled unless `--pcap` or `--capture-interface` is
provided. Live capture stops automatically after the configured duration
(maximum 300 seconds) and saves PCAPNG under `outputs/traffic/`. The unified
report stores allowlisted packet metadata in `traffic_assessments`, source or
capture diagnostics in `traffic_source`, and merges passive findings into the
existing finding list and severity summary. Credential values and packet
payloads are never requested from TShark; only credential-presence markers are
retained.

## Correlation engine

Individual scanner observations are necessarily fragmented: an active probe can
show that a service is exposed or that an old protocol is supported, while a
passive capture can show how an endpoint is actually being used. Gandiva's main
original contribution is a rule-based correlation layer that joins independent
evidence only when target, port, protocol, service, and finding semantics agree.

The unified report keeps all original `findings` and adds `correlations` rather
than replacing evidence. Direct passive evidence confirming an active result can
raise confidence to `confirmed`; multiple indirect indicators use `medium` or
`high`. Severity is assigned explicitly by each correlation rule and is not a
sum of component severities. Correlations are deduplicated per rule, target, and
port, with evidence counts aggregated.

This approach reduces the manual effort needed to connect active and passive
observations and may reduce false-positive interpretation. It does not eliminate
false positives: capture completeness, service identification, network address
translation, and heuristic traffic detections still require analyst judgement.
The summary preserves `by_severity` for ordinary findings and adds
`total_correlations` plus `correlations_by_severity`.

## Professional reporting

Reporting consumes the completed structured assessment result and never reruns
scans or detection rules. No findings or recommendations are invented in the
presentation layer. Raw findings and evidence-backed correlations remain
distinct so readers can trace conclusions to their supporting observations.

The default `--report-format json` preserves existing behaviour. `html`,
`markdown`, and `csv` create deterministic, target-safe files beneath
`outputs/reports` by default; `all` creates all three. HTML is standalone,
offline, escaped, print-friendly, and contains no remote scripts or tracking.
Markdown supports technical documentation and dissertation appendices. CSV
normalises both findings and correlations for further analysis. Together these
formats support executive interpretation without obscuring technical evidence.

All report inputs pass through recursive sensitive-data redaction. HTTP headers
and packet payloads are not rendered, credential presence is represented only
by boolean markers, and output filenames are constrained to the selected report
directory. A failure in one format does not remove the unified JSON assessment
or successful exports in other formats.

## Tests

```bash
python -m unittest discover -s tests -v
```
