# Project Gandiva Web UI v1

## Development listener security warning

Web UI v1 binds to `0.0.0.0:8834` by default. This exposes Gandiva on every
reachable IPv4 interface, and there is currently no authentication layer. Any
host that can reach TCP/8834 may potentially access the scanner UI.

Use this development/demo configuration only on trusted lab networks. Routing
and firewall policy must permit TCP/8834 for intended remote clients. Future
releases should add authentication, HTTPS/TLS termination, access control, and
safer user-configurable bind behavior.

## Environment and commands

Activate the project environment:

```bash
cd ~/Projects/project-gandiva
source .venv/bin/activate
```

Run a normal CLI assessment:

```bash
python -m gandiva.main 10.15.20.23 --verbose
```

Run a CLI assessment with controlled untrusted-TLS evidence collection and all
human-readable report formats:

```bash
python -m gandiva.main 10.15.20.23 \
  --verbose \
  --allow-untrusted-tls \
  --report-format all
```

Show CLI help:

```bash
python -m gandiva.main --help
```

Start Web UI v1:

```bash
python -m gandiva.web.app
```

The default listener is `0.0.0.0:8834`. Browse locally to
`http://127.0.0.1:8834`. From another device on a reachable trusted network,
browse to `http://<SERVER-IP>:8834`, substituting the Gandiva host's actual
private interface address, for example `http://192.168.10.20:8834` or
`http://10.15.20.10:8834`. Stop the server with `Ctrl+C`.

## Verified CLI execution workflow

The following sequence reflects the current implementation in
`gandiva/main.py` and `gandiva/core/scanner.py`:

1. `gandiva.main.main()` parses the target and bounded CLI options and validates
   numeric option ranges.
2. It calls the shared `gandiva.core.scanner.discover_target()` function.
3. `discover_target()` validates the target with `validate_target()`, then runs
   `NmapRunner` and parses its XML result. Raw XML is saved under
   `outputs/nmap/`.
4. Nmap-gated, bounded service configuration checks run through
   `run_network_checks()`, followed by the network finding rules.
5. Nmap-discovered web endpoints are assessed by `HttpClient`.
6. `HttpProbePlanner` performs its curated, bounded endpoint probes; the web
   rules analyse the HTTP and endpoint evidence.
7. Web and Nmap product/version/CPE evidence is normalized and deduplicated.
   Optional NVD, SearchSploit, and CISA KEV providers enrich dynamic CVE records
   non-fatally; provider status remains visible when enrichment is unavailable.
8. `TlsClient` assesses Nmap-discovered TLS endpoints and the TLS rules analyse
   the resulting evidence.
9. `assess_traffic()` runs only when `--pcap` or `--capture-interface` requests
   optional TShark analysis; otherwise it returns an empty traffic result.
10. Network, web, TLS, and redacted traffic findings join the static finding
    list. Dynamic vulnerabilities remain a separate collection and summary.
11. `correlate_assessment()` evaluates endpoint-aligned correlations after all
    assessment engines have completed.
12. The enhanced JSON report is written under `outputs/nmap/`. Back in the CLI,
    `ReportBuilder` generates HTML, Markdown, and/or CSV when requested, and the
    unified JSON result is printed to standard output.

In compact form:

```text
CLI parsing → target validation → discover_target()
→ Nmap/XML → bounded network checks → HTTP → bounded endpoint probes
→ technology/product inventory → optional vulnerability intelligence → TLS
→ optional TShark → findings + vulnerabilities → correlation → JSON
→ optional HTML/Markdown/CSV → terminal output
```

## Verified Web UI execution workflow

The browser posts the new-scan form to Flask. The route delegates to
`ScanManager.run()`, which validates the target and calls the same
`gandiva.core.scanner.discover_target()` function used by the CLI. It redacts the
completed result, invokes the existing `ReportBuilder` for HTML, Markdown, and
CSV, and retains at most ten completed results in process memory. Flask then
renders the unified services, findings, vulnerabilities, correlations, HTTP, TLS, traffic, and
report links through escaped Jinja templates.

```text
Browser → Flask route → ScanManager → validate_target() → discover_target()
→ Nmap / network checks / HTTP / endpoint probes / intelligence / TLS
→ optional TShark → findings → correlations → ReportBuilder → result pages
```

The CLI and Web UI therefore reuse the same scanner/core function. Web UI v1
does not expose PCAP/live-capture inputs, so its current form invokes the shared
scanner without traffic options; the core's optional TShark path remains
available to the CLI.

## Current limitations

- Synchronous scans keep the HTTP request open until assessment completes.
- Web UI v1 serializes scans in its process; concurrent/background execution is
  intentionally deferred.
- The latest ten scans are process-local and disappear on restart.
- Generated XML/JSON/report files remain in their configured output directories
  even after a scan leaves the in-memory UI history; lifecycle cleanup is an
  operator responsibility in Web UI v1.
- There is no authentication, TLS termination, access control, scheduler,
  database persistence, REST API, or multi-user isolation.
- Bootstrap and Chart.js are loaded from their CDNs; Gandiva-specific assets are
  served locally.
- There is no CSRF protection or authentication in this trusted-lab release;
  any client that can reach TCP/8834 can initiate an assessment.
