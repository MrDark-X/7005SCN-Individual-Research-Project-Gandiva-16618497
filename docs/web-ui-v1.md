# Project Gandiva Web UI v1.1

Project Gandiva was developed by **Yaswanth Surya Chalamalasetty**.

## Development listener security warning

Web UI v1 binds to `0.0.0.0:8834` by default. This exposes Gandiva on every
reachable IPv4 interface, and there is currently no authentication layer. Any
host that can reach TCP/8834 may potentially access the scanner UI.

Use this development/demo configuration only on trusted lab networks. Routing
and firewall policy must permit TCP/8834 for intended remote clients. Future
releases should add authentication, HTTPS/TLS termination, access control, and
safer user-configurable bind behavior.

## Environment and commands

For a packaged Linux installation, start the service with `sudo systemctl start
gandiva` or run `gandiva web`. The installed listener and persistent paths are
configured in `/etc/gandiva/gandiva.env`; see `linux-installation.md`.
The UI may display only provider availability/configuration state. NVD API keys
remain root-managed through the installer or `sudo gandiva config set
nvd-api-key` and are never accepted or rendered by the unauthenticated UI.

## Assessment retention

Every completed Web UI assessment is temporary by default. Redacted assessment
data and explicit UTC metadata are stored at
`/var/lib/gandiva/temporary-scans/<scan-uuid>/` for 24 hours from completion.
Expiry uses `metadata.json`, not filesystem modification times. Cleanup runs at
application startup, dashboard/New Scan access, and assessment/save operations;
it does not depend on browser-close events, cookies, JavaScript unload handlers,
or a scheduler.

**Save Result** atomically promotes an assessment to
`/var/lib/gandiva/saved-scans/<scan-uuid>/` and generates its persistent HTML,
Markdown, and CSV reports. Saved assessments have no automatic expiry and
remain until explicitly deleted. They survive browser closure, service restart,
system reboot, and reinstall when `/var/lib/gandiva` is preserved. Temporary
results similarly survive restarts until expiry. Raw live-capture PCAP files are
discarded after analysis and are not retained by default.

This filesystem-backed history is not SQLite/M8 and provides no multi-user
transaction model. Malformed entries are logged and retained conservatively.

The commands below describe source/development execution.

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
9. For live capture, the bounded capture session starts before Nmap, stops when
   active assessment completes (or at its duration limit), and is then passed
   to the existing TShark analysis path. Offline PCAP analysis remains optional.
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
`ScanManager.start()`, which validates the target, queues a serialized
process-local job, and redirects to its progress page. That page polls a small
internal status endpoint once per second. Real callbacks from the canonical
scanner advance a green stage-based bar; disabled optional stages are skipped.
The worker calls the same
`gandiva.core.scanner.discover_target()` function used by the CLI. It redacts the
completed result and stores its redacted representation for 24 hours. Saving a
result invokes the existing `ReportBuilder` for HTML, Markdown, and CSV. Flask then
renders the unified services, findings, vulnerabilities, correlations, HTTP, TLS, traffic, and
report links through escaped Jinja templates.

```text
Browser → Flask route → ScanManager queue → progress/status page
→ validate_target() → discover_target()
→ Nmap / network checks / HTTP / endpoint probes / intelligence / TLS
→ optional TShark → findings → correlations → ReportBuilder → result pages
```

The CLI and Web UI therefore reuse the same scanner/core function. Web UI v1.1
offers an explicit, default-off live-capture control with a bounded duration and
interface. Capture failures are non-fatal and raw captures are always discarded.
The dashboard can search and sort retained history and filter temporary/saved
results. Saved results can regenerate reports on demand; temporary results do
not persist report files.

## Current limitations

- Progress jobs are process-local; an in-flight job is not recoverable after a
  Web UI process restart. Completed temporary and saved results remain on disk.
- Web UI v1.1 serializes background scans; additional submissions remain queued.
- Unsaved results expire after 24 hours; saved results require explicit deletion.
- Live capture is limited by the configured duration and may end before a very
  long active assessment completes.
- There is no authentication, TLS termination, access control, scheduler,
  database persistence, REST API, or multi-user isolation.
- Bootstrap and Chart.js are loaded from their CDNs; Gandiva-specific assets are
  served locally.
- There is no CSRF protection or authentication in this trusted-lab release;
  any client that can reach TCP/8834 can initiate an assessment.
