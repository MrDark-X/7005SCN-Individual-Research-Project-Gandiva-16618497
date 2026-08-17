# Gandiva Management CLI v1

Project Gandiva was developed by **Yaswanth Surya Chalamalasetty**.

The CLI and Web UI use the same `gandiva.core.scanner.discover_target()`
orchestration. Web UI progress comes from real stage callbacks on a serialized
background job and does not alter CLI scan behavior. Requested live capture is
bounded, starts before Nmap, uses the standard TShark analysis path, and is
deleted after analysis. Reports show one canonical traffic state with explicit
zero, unknown, or not-applicable values.

The installed `/usr/local/bin/gandiva` launcher transparently uses the private
runtime in `/opt/gandiva/runtime`. Users never activate that environment. The
launcher uses isolated Python mode, removes inherited `PYTHONPATH`,
`PYTHONHOME`, and `VIRTUAL_ENV`, and explicitly loads `/opt/gandiva/app`.
Consequently, an active development virtual environment or a checkout in the
current directory cannot shadow the installed application.

## Assessment and application commands

```bash
gandiva TARGET [scanner options]
gandiva scan TARGET [scanner options]
gandiva web
gandiva info
gandiva status
gandiva version
```

Both assessment forms call `gandiva.main`; the Web command calls the existing
Flask application. Management commands do not duplicate scanner logic.

## Configuration and providers

```bash
gandiva config
gandiva config show
sudo gandiva config set nvd-api-key
sudo gandiva config unset nvd-api-key
sudo gandiva config set bind 0.0.0.0
sudo gandiva config set port 8834
sudo gandiva config set report-dir /var/lib/gandiva/reports
sudo gandiva config set cache-dir /var/lib/gandiva/cache
gandiva providers
gandiva providers --check
```

The NVD key is read using a non-echoing prompt; it never appears in process
arguments or command history. Configuration replacement is atomic and retains
the file owner, group, and mode. `config show`, `providers`, `status`, and
`doctor` display only whether a key is configured. Configuration changes do not
restart the service automatically.

The interactive Ubuntu installer offers the same optional configuration on a
fresh install and reuses the canonical validator/writer. Existing configured
keys are retained silently. Blank configurations may be completed on reinstall,
while non-interactive installation always skips the prompt rather than hanging.

`providers` is local/offline by default. `--check` performs short, bounded NVD
and CISA endpoint checks. When configured, the NVD key is sent only in the
NVD `apiKey` request header and is never placed in the URL. Failure is
diagnostic and does not make Gandiva
unusable. SearchSploit remains optional, and EPSS remains disabled.
Local provider display distinguishes installation from usability.
`gandiva providers --check` and `gandiva doctor` run the canonical bounded
SearchSploit `-h` signature check; neither executes exploit content.

## Diagnostics and maintenance

```bash
gandiva doctor
gandiva self-test
gandiva self-test --localhost
gandiva benchmark
gandiva update-intelligence
gandiva update
gandiva update --development
```

The default self-test is offline. It validates imports, target parsing, all 120
matrix IDs, synthetic finding semantics, redaction, all report renderers, Flask
creation, and local Nmap/TShark executables. `--localhost` additionally requests
one bounded loopback assessment. Benchmarking exercises only local parsing,
detection, redaction, serialization, and reporting; it never changes scan rates.

No automatic signed release channel exists yet, so `update` reports that state.
Development mode checks for a clean Git checkout but deliberately performs no
pull, reset, force, or rebase operation.

`gandiva update-intelligence` updates `/opt/exploitdb` only when it is a clean
Git checkout whose origin is the official Exploit-DB GitLab repository. The
operation fetches and performs a fast-forward-only merge, then revalidates
SearchSploit. Wrong origins, local changes, timeouts, and non-fast-forward
histories are reported and preserved without destructive Git commands.

## Service management

```bash
sudo gandiva service start
sudo gandiva service stop
sudo gandiva service restart
gandiva service status
gandiva service logs
gandiva service logs --follow
```

These commands delegate directly to systemd/journald using argument-list
subprocesses. Gandiva does not implement a second process manager.

## Backup and restore

```bash
sudo gandiva backup
sudo gandiva backup ./named-backup.tar.gz
sudo gandiva restore ./gandiva-backup-YYYYMMDDTHHMMSSZ.tar.gz
```

Backups contain `/etc/gandiva` and `/var/lib/gandiva/reports`, are created with
mode `0600`, and can contain the NVD key. They exclude application/runtime
binaries, PCAPs, and general cache content.

Restore accepts only regular files/directories beneath the approved configuration
and report roots. Absolute paths, traversal, links, devices, unexpected roots,
excessive entry counts, and expansion beyond 1 GiB are rejected. Files are
restored manually and atomically rather than with `extractall()`. A rollback
backup is created first. A previously running service is restarted only after a
successful restore; a stopped service remains stopped.

## Clean reinstall acceptance workflow

```bash
sudo ./uninstall.sh
command -v gandiva                  # expected: no result
systemctl status gandiva            # expected: unit not found
ls /opt/gandiva                     # expected: removed
ls /etc/gandiva                     # expected: preserved
ls /var/lib/gandiva                 # expected: preserved

sudo ./install.sh
gandiva doctor
gandiva self-test
gandiva info
gandiva providers
gandiva status
sudo gandiva config set nvd-api-key
gandiva config show                 # displays Configured, never the key
sudo gandiva service restart
gandiva providers --check           # bounded connectivity check; never prints key
gandiva scan 127.0.0.1
```

After installation, browse to `http://127.0.0.1:8834`. The installer enables
and starts the service and checks its local HTTP listener. The UI binds to
`0.0.0.0` without authentication; use only trusted lab/demo networks and
restrict TCP/8834 with firewall policy.
