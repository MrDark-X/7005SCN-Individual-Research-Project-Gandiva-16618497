# Project Gandiva

Project Gandiva is an independent Python vulnerability-assessment prototype.
Milestone 4 implements Nmap discovery, network and HTTP detections, and
independent TLS certificate/protocol assessment for Nmap-discovered TLS
services. It contains no exploitation, CVE lookup, TShark, authentication
attacks, database storage, or GUI.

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

## Tests

```bash
python -m unittest discover -s tests -v
```
