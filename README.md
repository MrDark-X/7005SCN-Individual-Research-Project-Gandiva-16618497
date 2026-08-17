# Project Gandiva — Detection Matrix v2.1

Project Gandiva is an independent Python vulnerability-assessment prototype.
It was developed by **Yaswanth Surya Chalamalasetty**.
The current release combines the assessment and correlation engines with
HTML, Markdown, and CSV reporting plus the lightweight Flask Web UI v1. It
contains no exploitation, injection, brute force, database
storage, authentication, scheduler, or REST API.

Detection Matrix v2.1 retains all 120 frozen rules: 21 network,
37 web, 16 TLS, 26 passive-traffic, and 20 correlation rules. This retains all
47 v1.5 rules and adds 73 conservatively gated v2 rules.
See `docs/detection-matrix-v2.1.md` for
the complete traceability matrix. These rules are not all exploitable
vulnerabilities; many are informational observations or security indicators.

The v2 additions include bounded, non-state-changing service checks; curated
HTTP endpoint probes; normalized offline technology intelligence; expanded TLS
and passive protocol evidence; and endpoint-aligned correlations. Cloud-specific
assessment is outside v2.1 scope.

V2.1 distinguishes observations, exposures, hardening issues,
misconfigurations, vulnerability indicators, passive evidence, and
correlations. Public address scope does not prove Internet exposure. Optional
dynamic CVE enrichment is stored separately in `vulnerabilities`; it is not
counted as additional matrix rules. CVSS severity, exploitability metadata, and
operational priority remain separate concepts. See
`docs/vulnerability-intelligence-v2.1.md`.

## Requirements

- Python 3.11 or newer
- Nmap available on `PATH`
- Permission to scan the selected target

Install the declared Python dependencies from `requirements.txt`; these
include Flask for Web UI v1 and cryptography for reliable certificate
key/signature metadata on Python 3.12.

Only scan systems for which you have explicit authorisation.

## Linux installation

Project Gandiva is primarily designed and validated on Ubuntu Linux. Ubuntu
24.04 LTS is the recommended deployment platform.

On a supported Debian/Ubuntu/Kali/Parrot or Fedora/Rocky/AlmaLinux system,
install the production-style private runtime from the repository root:

```bash
sudo ./install.sh
```

On an interactive first install, the installer offers an optional hidden NVD
API-key prompt with confirmation. Declining or running non-interactively does
not block installation; configure it later with `sudo gandiva config set
nvd-api-key`. Existing non-empty keys are preserved without prompting.
On Ubuntu, the installer integrates metadata-only SearchSploit from the
official Exploit-DB GitLab repository under `/opt/exploitdb` when available.
Gandiva never executes exploit code or payloads.
SearchSploit health is validated with its supported `-h` interface and an
expected output signature; executable presence alone is not reported as a
healthy provider. CVE enrichment uses bounded JSON metadata lookup only.

After installation no environment activation or `python -m` command is needed:

```bash
gandiva --help
gandiva 10.15.20.23 --verbose
gandiva scan 10.15.20.23 --report-format all
gandiva doctor
gandiva web
gandiva info
gandiva status
gandiva providers
gandiva self-test
```

The Web UI can also be managed using `systemctl start|stop|restart|status
gandiva`. Application dependencies live only under `/opt/gandiva/runtime`;
configuration is preserved under `/etc/gandiva`, and results use
`/var/lib/gandiva`. See [Linux installation](docs/linux-installation.md) for
the dependency inventory, service security model, capture permissions, and
uninstallation procedure. See [Management CLI](docs/gandiva-cli.md) for secure
configuration, systemd commands, backup/restore, and clean reinstall validation.

## Usage

For source/development use, run from the project root:

```bash
python -m gandiva.main example.com
python -m gandiva.main https://example.com/path --timeout 120 --verbose
python -m gandiva.main example.com --http-connect-timeout 3 --http-read-timeout 8 --no-http-redirects
python -m gandiva.main example.com --tls-timeout 4 --tls-expiry-warning-days 45
python -m gandiva.main example.com --pcap lab-traffic.pcapng
python -m gandiva.main example.com --capture-interface eth0 --capture-seconds 30
python -m gandiva.main example.com --report-format html
python -m gandiva.main example.com --report-format all --report-dir outputs/reports
python -m gandiva.main example.com --no-vulnerability-intelligence
```

Exactly one IPv4 address, DNS hostname, or HTTP(S) URL is accepted. For a URL,
only its hostname is scanned. The fixed Nmap operation is equivalent to
`nmap -sV -O --osscan-limit -oX - -- TARGET`, executed without a shell.
When OS detection cannot run because privileges are insufficient, Gandiva
retries the service/version scan without `-O`.

Each successful run prints a serialisable JSON result and writes timestamped raw
XML and an enhanced JSON report beneath `outputs/nmap/`. The report preserves the
scan result and adds network findings plus severity counts. Use `--output-dir`
to select a different directory and `--timeout` to bound Nmap execution time.

The engine reports host reachability, open TCP ports, identified services, and
identified product versions as informational observations. Risky and
administrative service reachability is a scope-aware exposure: it is not a
vulnerability and never proves Internet exposure. Specific, actively confirmed
configuration rules retain their documented security severity.

Vulnerability intelligence is enabled by default and uses reliable CPE evidence
for bounded NVD API 2.0 lookup. `NVD_API_KEY` is optional environment
configuration. SearchSploit is used only when installed, and CISA KEV
enrichment is non-fatal. Provider status is recorded transparently. EPSS fields
are defined, but its live provider is disabled in this release. No exploit is
executed, and CVSS severity is never reduced because public exploit metadata is
missing.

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
existing finding list and severity summary. Authentication fields are queried
only as frame-number presence filters. The payment-card check transiently
examines bounded candidate data to apply Luhn validation, then immediately
discards it; reports retain only presence booleans and never packet payloads or
credential values.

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
The summary preserves `by_severity` for static findings and adds
`total_vulnerabilities`, `vulnerabilities_by_severity`, `total_correlations`,
and `correlations_by_severity`.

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
normalises findings, vulnerability records, and correlations for further analysis. Together these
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

## Web UI v1

The lightweight Flask interface is a presentation and orchestration layer over
the existing scanner, correlation engine, and report builder. Start it with:

```bash
python -m gandiva.web.app
```

The development listener binds to `0.0.0.0:8834`, exposing the UI on every
reachable IPv4 interface. Open `http://127.0.0.1:8834` locally or
`http://<GANDIVA-HOST-IP>:8834` from another reachable device. Network routing
and host/network firewalls must permit TCP/8834 for remote access. Do not
hard-code a LAN address into Gandiva; use the server's actual interface address.

**Security warning:** binding to `0.0.0.0` exposes Gandiva to any host able to
reach TCP/8834, and Web UI v1 has no authentication. This development/demo
configuration is intended only for trusted lab networks. Future releases should
add authentication, HTTPS/TLS termination, access control, and safer externally
configurable listener settings.

The UI accepts one validated target, optionally permits the existing controlled
untrusted-TLS evidence path, renders the unified result, and provides the HTML,
Markdown, and CSV files produced by the existing reporting engine. It does not
accept custom Nmap arguments or arbitrary PCAP filesystem paths.

An explicit **Capture live traffic** option is off by default. When enabled,
Gandiva starts a bounded capture before Nmap, stops it after active assessment,
analyses it through the existing passive engine, and deletes the PCAP whether
analysis succeeds or fails. Missing capture permission is reported without
failing the assessment. Retained history supports target search, date/target
sorting, temporary/saved filtering, reopening, saving, deletion, and expiry
countdowns. Saved assessments can regenerate reports on demand.

New assessments run as serialized background jobs. The browser remains on a
progress page whose green bar follows actual scanner-stage callbacks (target
validation, Nmap, network, HTTP, fingerprinting, TLS, intelligence, traffic,
correlation, report preparation, and finalization). Optional stages are removed
from the denominator when disabled. Capture failure is shown as a non-fatal
traffic state while the active assessment continues.

Web UI v1.1 stores redacted unsaved assessments temporarily for 24 hours under
`/var/lib/gandiva/temporary-scans`. Users can select **Save Result** to promote
an assessment to `/var/lib/gandiva/saved-scans`, where it remains until explicit
deletion. Both tiers survive browser closure, service restart, system reboot,
and reinstall while `/var/lib/gandiva` is preserved. Expired temporary scans are
removed opportunistically without browser events or a scheduler. Raw PCAP files
are not retained by default. This is filesystem persistence, not database
storage; Web UI v1.1 still has no database, authentication, scheduler, REST API,
or multi-user functionality.

Exact commands and the verified CLI and Web UI execution flows are documented
in [`docs/web-ui-v1.md`](docs/web-ui-v1.md).
