"""Safe subprocess execution for offline and bounded live TShark analysis."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
import subprocess
import time
from typing import Final

from gandiva.models.traffic import TsharkOutput

LOGGER = logging.getLogger(__name__)

MAX_CAPTURE_SECONDS: Final[int] = 300
TSHARK_FIELDS: Final[tuple[str, ...]] = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.protocols",
    "_ws.col.Protocol",
    "tcp.flags",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "http.request.method",
    "ftp.request.command",
    "pop.request.command",
    "dns.qry.name",
    "tls.record.version",
    "tls.handshake.version",
    "tls.handshake.ciphersuite",
)


class TsharkError(RuntimeError):
    """Base class for non-fatal TShark traffic-analysis failures."""


class TsharkNotFoundError(TsharkError):
    """Raised when the TShark executable cannot be found."""


class TsharkExecutionError(TsharkError):
    """Raised for invalid sources, permissions, timeouts, or non-zero exits."""


@dataclass(frozen=True, slots=True)
class TsharkRunner:
    """Execute TShark with fixed structured-output arguments."""

    executable: str = "tshark"
    analysis_timeout: float = 120.0

    def analyse_file(self, source_file: Path) -> TsharkOutput:
        """Extract selected metadata and safe presence markers from a capture."""
        if not source_file.is_file():
            raise TsharkExecutionError(f"PCAP/PCAPNG file not found: {source_file}")
        if self.analysis_timeout <= 0:
            raise TsharkExecutionError("TShark analysis timeout must be greater than zero.")
        deadline = time.monotonic() + self.analysis_timeout
        base = [self.executable, "-r", str(source_file)]
        field_arguments = [
            *base,
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "quote=d",
            "-E",
            "occurrence=f",
        ]
        for field_name in TSHARK_FIELDS:
            field_arguments.extend(["-e", field_name])
        packet_fields = self._run(field_arguments, self._remaining(deadline))
        basic_frames = self._frame_numbers(
            base, 'http.authorization matches "(?i)^Basic\\s"', deadline
        )
        telnet_frames = self._frame_numbers(base, "telnet.data", deadline)
        smtp_auth_frames = self._frame_numbers(
            base, 'smtp.req.command == "AUTH"', deadline
        )
        markers = "".join(f"http_basic\t{frame}\n" for frame in basic_frames)
        markers += "".join(f"telnet_data\t{frame}\n" for frame in telnet_frames)
        markers += "".join(f"smtp_auth\t{frame}\n" for frame in smtp_auth_frames)
        presence_filters = {
            "ntlm_auth": "ntlmssp",
            "digest_auth": 'http.authorization matches "(?i)^Digest\\s"',
            "negotiate_auth": 'http.authorization matches "(?i)^Negotiate\\s"',
            "bearer_token": 'http.authorization matches "(?i)^Bearer\\s"',
            "jwt": 'http.authorization matches "(?i)^Bearer\\s+[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"',
            "api_key": 'http.request.line matches "(?i)^(X-API-Key|Api-Key):"',
            "private_key": 'tcp contains "BEGIN PRIVATE KEY" or tcp contains "BEGIN RSA PRIVATE KEY"',
        }
        for marker, display_filter in presence_filters.items():
            markers += "".join(
                f"{marker}\t{frame}\n"
                for frame in self._frame_numbers(base, display_filter, deadline)
            )
        markers += "".join(
            f"payment_card\t{frame}\n"
            for frame in self._payment_card_frames(base, deadline)
        )
        return TsharkOutput(packet_fields=packet_fields, sensitive_frame_markers=markers)

    def capture(
        self, interface: str, seconds: int, output_dir: Path
    ) -> Path:
        """Perform an explicitly requested duration-bounded live capture."""
        if not interface.strip():
            raise TsharkExecutionError("A non-empty capture interface is required.")
        if not 1 <= seconds <= MAX_CAPTURE_SECONDS:
            raise TsharkExecutionError(
                f"Capture duration must be between 1 and {MAX_CAPTURE_SECONDS} seconds."
            )
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise TsharkExecutionError(
                f"Could not create traffic output directory {output_dir}: {exc}"
            ) from exc
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output_file = output_dir / f"capture_{timestamp}.pcapng"
        arguments = [
            self.executable,
            "-i",
            interface,
            "-a",
            f"duration:{seconds}",
            "-w",
            str(output_file),
        ]
        self._run(arguments, seconds + 15)
        if not output_file.is_file():
            raise TsharkExecutionError(
                "TShark completed without creating the requested capture file."
            )
        return output_file

    def _frame_numbers(
        self, base: list[str], display_filter: str, deadline: float
    ) -> list[str]:
        """Return frame numbers only, never the matching sensitive field."""
        output = self._run(
            [
                *base,
                "-Y",
                display_filter,
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            self._remaining(deadline),
        )
        return [
            line.strip()
            for line in output.splitlines()
            if line.strip().isdigit()
        ]

    def _payment_card_frames(
        self, base: list[str], deadline: float
    ) -> list[str]:
        """Transiently inspect candidate data bytes and retain only Luhn-valid frame IDs."""
        output = self._run([*base, "-Y", 'data.data matches "[0-9][0-9 -]{11,21}[0-9]"',
                            "-T", "fields", "-E", "separator=\t", "-e", "frame.number", "-e", "data.data"],
                           self._remaining(deadline))
        frames = []
        for line in output.splitlines()[:10000]:
            frame, separator, hex_data = line.partition("\t")
            if not separator or not frame.isdigit():
                continue
            try:
                text = bytes.fromhex(hex_data.replace(":", "")).decode("ascii", errors="ignore")
            except ValueError:
                continue
            if _contains_luhn_card(text):
                frames.append(frame)
        return frames

    def _remaining(self, deadline: float) -> float:
        """Return remaining whole-analysis budget or raise a clear timeout."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TsharkExecutionError(
                f"TShark exceeded its bounded analysis timeout of "
                f"{self.analysis_timeout:g} seconds."
            )
        return remaining

    def _run(self, arguments: list[str], timeout: float) -> str:
        """Run one TShark command without a shell."""
        try:
            completed = subprocess.run(
                arguments,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise TsharkNotFoundError(
                f"TShark executable {self.executable!r} was not found."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise TsharkExecutionError(
                f"TShark exceeded its bounded timeout of {timeout:g} seconds."
            ) from exc
        except PermissionError as exc:
            raise TsharkExecutionError(
                f"Permission denied while executing {self.executable!r}."
            ) from exc
        except OSError as exc:
            raise TsharkExecutionError(f"Could not execute TShark: {exc}") from exc
        if completed.returncode != 0:
            detail = _safe_diagnostic(completed.stderr)
            raise TsharkExecutionError(
                f"TShark exited with status {completed.returncode}: {detail}"
            )
        return completed.stdout


def _safe_diagnostic(value: str) -> str:
    """Bound and redact authentication-shaped text before error reporting."""
    value = re.sub(
        r"(?i)\b(password|passwd|pass|authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*\S+",
        r"\1=[REDACTED]",
        value,
    )
    value = re.sub(r"(?i)\bAUTH\s+(LOGIN|PLAIN|CRAM-MD5)(?:\s+\S+)?", r"AUTH \1 [REDACTED]", value)
    compact = " ".join(value.split())
    return compact[:500] or "No error details were provided."


def _contains_luhn_card(value: str) -> bool:
    """Recognize contextual, Luhn-valid card-like material without returning it."""
    for match in re.finditer(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", value):
        digits = re.sub(r"\D", "", match.group())
        context = value[max(0, match.start() - 64):match.end() + 64].lower()
        payment_context = re.search(
            r"\b(?:payment|card|credit|debit|pan|cc[_ -]?(?:number|num|no))\b",
            context,
        )
        if payment_context and 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return True
    return False


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        number = int(character)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0
