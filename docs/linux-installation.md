# Project Gandiva v2.1 Linux installation

Ubuntu Linux is the primary designed and validated platform. Ubuntu 24.04 LTS
is the recommended production-style dissertation/lab deployment.
Project Gandiva was developed by **Yaswanth Surya Chalamalasetty**.

## Runtime inventory

Gandiva imports two third-party Python distributions: Flask (including its
Jinja2/Werkzeug dependencies) for the Web UI and `cryptography` for reliable
TLS certificate metadata. HTTP, XML, sockets, subprocess execution, parsing,
and report generation otherwise use Python's standard library. The exact
Python requirements are declared in `requirements.txt` and are installed only
inside `/opt/gandiva/runtime`.

System integrations are:

- Nmap: required for discovery and service/version assessment.
- TShark: required only for offline PCAP analysis and requested live capture.
- tcpdump: installed as a useful capture diagnostic; Gandiva does not invoke it.
- OpenSSL and standard compiler/SSL/FFI build libraries: support the private Python runtime and
  cryptography installation.
- SearchSploit: optional metadata-only enrichment. Its absence is non-fatal.
- NVD and CISA KEV: optional bounded network providers. `NVD_API_KEY` is not
  required. EPSS remains disabled/unavailable in v2.1.

Gandiva does not require Scapy, python-nmap, Beautiful Soup, lxml, or Requests.
Git, curl, wget, and libpcap development headers are not runtime dependencies
and are therefore not installed merely for Gandiva.

## Installation

Supported initial families are Debian, Ubuntu, Kali, Parrot OS, Fedora, Rocky
Linux, and AlmaLinux. From the repository root:

```bash
sudo ./install.sh
```

For a fresh interactive install, Gandiva asks whether to configure the optional
NVD API key. The key and confirmation are read with hidden prompts, validated
by the same canonical code as `gandiva config`, and written atomically to
`/etc/gandiva/gandiva.env`. It never appears in command arguments or installer
output. A non-interactive install skips the prompt, and declining is non-fatal.
An existing non-empty key is preserved without prompting; an existing blank
key may be configured during reinstall.

Ubuntu installation also attempts to install SearchSploit from the official
Exploit-DB repository at
`https://gitlab.com/exploit-database/exploitdb.git`. Its managed database is
stored at `/opt/exploitdb` and the launcher at `/usr/local/bin/searchsploit`.
Provider installation failure remains non-fatal. Gandiva uses SearchSploit only
for reference metadata and never executes, compiles, or copies exploit payloads.
The installer validates the installed command through the same bounded `-h`
health check used by Doctor and provider diagnostics. The official script may
return status 2 for requested help; Gandiva accepts that convention only when
the complete SearchSploit usage signature is present and no illegal-option
diagnostic is present.

The installer creates:

- application: `/opt/gandiva/app`
- isolated runtime: `/opt/gandiva/runtime`
- configuration: `/etc/gandiva/gandiva.env`
- scan data and reports: `/var/lib/gandiva`
- temporary Web UI assessments: `/var/lib/gandiva/temporary-scans` (24 hours)
- saved Web UI assessments: `/var/lib/gandiva/saved-scans` (until deleted)
- traffic workspace: `/var/lib/gandiva/traffic` (raw live captures are deleted
  after analysis)
- logs directory: `/var/log/gandiva`
- launcher: `/usr/local/bin/gandiva`
- service: `/etc/systemd/system/gandiva.service`

It never installs Python packages into the operating-system interpreter and
never requires virtual-environment activation. Reinstallation preserves the
environment file, reports, cache, and other persistent assessment data. The
administrator who invokes `sudo` is added to the `gandiva` group for CLI output
access. A narrowly scoped filesystem ACL provides immediate access in the
existing shell; the group membership applies normally after the next login.
The global launcher runs the private interpreter in isolated mode and cannot
import a same-named checkout from the current directory or an active unrelated
virtual environment. Installation also verifies the installed Python module
inventory and hashes against the repository before starting the service.

## Commands

```bash
gandiva --help
gandiva --version
gandiva 10.15.20.23 --verbose
gandiva scan 10.15.20.23 --verbose --report-format all
gandiva doctor
gandiva web
```

Manage the process-local Web UI with:

```bash
sudo systemctl start gandiva
sudo systemctl stop gandiva
sudo systemctl restart gandiva
sudo systemctl status gandiva
```

After offline self-tests pass, the service is enabled at boot and started. Its default listener
is `0.0.0.0:8834`; the installer verifies `http://127.0.0.1:8834` locally. Browse locally there or remotely to
`http://<SERVER-IP>:8834` when routing and firewall policy permit TCP/8834.

**Security warning:** the current Web UI has no authentication and listens on
all IPv4 interfaces. Use it only on trusted lab/demo networks. Apply host or
network firewall restrictions before starting the service.

## Configuration and capture permissions

Use `sudo gandiva config set nvd-api-key` for the optional NVD key; the prompt
does not echo and the value never enters process arguments. Other supported
settings can be changed through `gandiva config set`. The canonical installed
source of truth is `/etc/gandiva/gandiva.env`; atomic updates preserve its
owner, group, mode, ACL, comments, and unrelated settings. `gandiva doctor`
reports only whether the key is present and never prints its value. Restart the
service after changes so systemd reloads the environment file; `daemon-reload`
is not required for value-only changes.

Provider connectivity is deliberately not an installation gate. After saving
a key, optionally run `gandiva providers --check`; NVD rate limiting, temporary
server errors, and timeouts remain diagnostics rather than installation
failures.

Offline PCAP analysis needs no packet-capture capability beyond read access to
the file. Live capture prefers dumpcap, then tcpdump, then TShark, and needs permission on the requested
interface. The installer deliberately does not grant setuid, Linux capabilities,
membership in the `wireshark` capture group, or root execution. An administrator
may separately grant the distribution's least-privilege capture mechanism after
assessing the trusted-lab environment.

## Uninstallation

```bash
sudo ./uninstall.sh
```

This removes the service, launcher, application, and private runtime. It does
not remove shared packages, the system account, configuration, reports, cache,
logs, temporary scans, or saved scans. Unsaved scans may therefore remain for
up to 24 hours across uninstall/reinstall; saved scans remain until explicitly
deleted. The uninstaller prints the explicit manual purge command.
The independently useful `/opt/exploitdb` checkout and its
`/usr/local/bin/searchsploit` launcher are deliberately preserved.

Reinstalling recreates the account/runtime/unit/launcher as necessary, adds
only missing configuration keys, and reuses preserved configuration and data.
The complete management-command and manual clean-reinstall acceptance workflow
is documented in [Gandiva Management CLI](gandiva-cli.md).
