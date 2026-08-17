"""Command-line entry point for Project Gandiva network assessment."""

import argparse
from collections.abc import Sequence
import json
import logging
import os
from pathlib import Path
import sys

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.core.scanner import discover_target
from gandiva.core.target import InvalidTargetError
from gandiva.integrations.nmap_parser import NmapParseError
from gandiva.integrations.nmap_runner import NmapError
from gandiva.integrations.tshark_runner import MAX_CAPTURE_SECONDS
from gandiva.reporting.report_builder import ReportBuilder


def build_parser() -> argparse.ArgumentParser:
    """Build the Gandiva command-line argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            f"Project Gandiva Detection Matrix v{DETECTION_MATRIX_VERSION}: integrated active, passive, "
            "correlation, and reporting assessment."
        )
    )
    parser.add_argument("target", help="One IPv4 address, hostname, or HTTP(S) URL")
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Nmap timeout in seconds (default: 300)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(os.getenv("GANDIVA_OUTPUT_DIR", "outputs/nmap")),
        help="directory for XML and JSON output (default: outputs/nmap)",
    )
    parser.add_argument(
        "--verbose", action="store_true", help="enable informational logging"
    )
    parser.add_argument(
        "--network-check-timeout", type=float, default=3.0,
        help="timeout for each safe service-configuration check (default: 3)",
    )
    parser.add_argument(
        "--report-format",
        choices=("json", "html", "markdown", "csv", "all"),
        default="json",
        help="human-readable report format (default: json)",
    )
    parser.add_argument(
        "--report-dir",
        type=Path,
        default=Path(os.getenv("GANDIVA_REPORT_DIR", "outputs/reports")),
        help="directory for human-readable reports (default: outputs/reports)",
    )
    parser.add_argument(
        "--http-connect-timeout",
        type=float,
        default=5.0,
        help="HTTP connection timeout in seconds (default: 5)",
    )
    parser.add_argument(
        "--http-read-timeout",
        type=float,
        default=10.0,
        help="HTTP response read timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--http-redirects",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="follow redirects that remain on the discovered endpoint (default: enabled)",
    )
    parser.add_argument(
        "--http-user-agent",
        default="Project-Gandiva/0.3",
        help="User-Agent sent during HTTP assessment",
    )
    parser.add_argument(
        "--allow-untrusted-tls",
        action="store_true",
        help=(
            "after normal validation fails, permit a second unverified HTTPS "
            "connection for authorised HTTP evidence collection"
        ),
    )
    parser.add_argument(
        "--tls-timeout",
        type=float,
        default=5.0,
        help="timeout for each TLS connection in seconds (default: 5)",
    )
    parser.add_argument(
        "--tls-expiry-warning-days",
        type=int,
        default=30,
        help="certificate expiry warning threshold in days (default: 30)",
    )
    traffic_source = parser.add_mutually_exclusive_group()
    traffic_source.add_argument(
        "--pcap",
        type=Path,
        help="analyse an existing PCAP or PCAPNG file",
    )
    parser.add_argument(
        "--traffic-output-dir",
        type=Path,
        default=Path(os.getenv("GANDIVA_TRAFFIC_DIR", "outputs/traffic")),
        help="directory for bounded live-capture files (default: outputs/traffic)",
    )
    traffic_source.add_argument(
        "--capture-interface",
        help="explicit interface for an optional bounded live capture",
    )
    parser.add_argument(
        "--capture-seconds",
        type=int,
        default=30,
        help=f"live-capture duration in seconds (default: 30; maximum: {MAX_CAPTURE_SECONDS})",
    )
    parser.add_argument(
        "--traffic-reset-threshold",
        type=int,
        default=5,
        help="minimum repeated TCP resets for GDV-TRF-011 (default: 5)",
    )
    parser.add_argument(
        "--traffic-syn-port-threshold",
        type=int,
        default=20,
        help="minimum distinct SYN destination ports for GDV-TRF-012 (default: 20)",
    )
    parser.add_argument("--vulnerability-intelligence", action=argparse.BooleanOptionalAction,
                        default=True, help="enable dynamic vulnerability intelligence (default: enabled)")
    parser.add_argument("--nvd", action=argparse.BooleanOptionalAction, default=True,
                        help="enable bounded NVD enrichment (default: enabled)")
    parser.add_argument("--searchsploit", action=argparse.BooleanOptionalAction, default=True,
                        help="enable SearchSploit enrichment when installed (default: enabled)")
    parser.add_argument("--cisa-kev", action=argparse.BooleanOptionalAction, default=True,
                        help="enable CISA KEV enrichment (default: enabled)")
    parser.add_argument("--epss", action=argparse.BooleanOptionalAction, default=False,
                        help="enable EPSS provider when available (default: disabled)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit status."""
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    if args.network_check_timeout <= 0:
        parser.error("--network-check-timeout must be greater than zero")
    if args.http_connect_timeout <= 0:
        parser.error("--http-connect-timeout must be greater than zero")
    if args.http_read_timeout <= 0:
        parser.error("--http-read-timeout must be greater than zero")
    if not args.http_user_agent.strip():
        parser.error("--http-user-agent must not be empty")
    if args.tls_timeout <= 0:
        parser.error("--tls-timeout must be greater than zero")
    if args.tls_expiry_warning_days < 0:
        parser.error("--tls-expiry-warning-days must not be negative")
    if not 1 <= args.capture_seconds <= MAX_CAPTURE_SECONDS:
        parser.error(
            f"--capture-seconds must be between 1 and {MAX_CAPTURE_SECONDS}"
        )
    if args.traffic_reset_threshold < 2:
        parser.error("--traffic-reset-threshold must be at least 2")
    if args.traffic_syn_port_threshold < 10:
        parser.error("--traffic-syn-port-threshold must be at least 10")

    try:
        result = discover_target(
            args.target,
            timeout=args.timeout,
            output_dir=args.output_dir,
            http_connection_timeout=args.http_connect_timeout,
            http_read_timeout=args.http_read_timeout,
            http_follow_redirects=args.http_redirects,
            http_user_agent=args.http_user_agent,
            allow_untrusted_tls=args.allow_untrusted_tls,
            tls_timeout=args.tls_timeout,
            tls_expiry_warning_days=args.tls_expiry_warning_days,
            pcap=args.pcap,
            capture_interface=args.capture_interface,
            capture_seconds=args.capture_seconds,
            traffic_output_dir=args.traffic_output_dir,
            traffic_reset_threshold=args.traffic_reset_threshold,
            traffic_syn_port_threshold=args.traffic_syn_port_threshold,
            network_check_timeout=args.network_check_timeout,
            enable_vulnerability_intelligence=args.vulnerability_intelligence,
            enable_nvd=args.nvd, enable_searchsploit=args.searchsploit,
            enable_kev=args.cisa_kev, enable_epss=args.epss,
        )
    except (InvalidTargetError, NmapError, NmapParseError, PermissionError, OSError) as exc:
        logging.error("%s", exc)
        return 1
    report_failure = False
    if args.report_format != "json":
        generated = ReportBuilder(result).generate(
            [args.report_format], output_dir=args.report_dir
        )
        for name, path in generated.paths.items():
            logging.info("Generated %s report: %s", name, path)
        for name, error in generated.errors.items():
            logging.error("Could not generate %s report: %s", name, error)
        report_failure = bool(generated.errors) and args.report_format != "all"
    print(json.dumps(result, indent=2))
    return 1 if report_failure else 0


if __name__ == "__main__":
    sys.exit(main())
