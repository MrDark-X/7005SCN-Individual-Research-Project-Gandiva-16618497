# Project Gandiva

Project Gandiva is an independent Python vulnerability-assessment prototype.
Milestone 1 implements **discovery only** through an Nmap service/version scan;
it contains no exploitation, CVE lookup, or TShark integration.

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
```

Exactly one IPv4 address, DNS hostname, or HTTP(S) URL is accepted. For a URL,
only its hostname is scanned. The fixed Nmap operation is equivalent to
`nmap -sV -oX - -- TARGET`, executed without a shell.

Each successful run prints a serialisable JSON result and writes timestamped raw
XML and parsed JSON files beneath `outputs/nmap/`. Use `--output-dir` to select a
different directory and `--timeout` to bound Nmap execution time.

## Tests

```bash
python -m unittest discover -s tests -v
```
