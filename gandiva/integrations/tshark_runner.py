"""Safe subprocess execution for offline and bounded live TShark analysis."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
import shutil
import subprocess
from threading import Timer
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


class LiveCaptureSession:
    """Bounded, non-shell packet capture spanning the active assessment."""

    def __init__(self, interface: str, seconds: int, output_dir: Path) -> None:
        self.interface = interface.strip()
        self.seconds = seconds
        self.output_dir = output_dir
        self.output_file: Path | None = None
        self.error: str | None = None
        self.started_at: float | None = None
        self.duration: float | None = None
        self.capture_tool: str | None = None
        self.capture_started_at: str | None = None
        self.capture_stopped_at: str | None = None
        self._process: subprocess.Popen[bytes] | None = None
        self._timer: Timer | None = None

    def start(self) -> bool:
        if not self.interface or not 1 <= self.seconds <= MAX_CAPTURE_SECONDS:
            self.error = "Traffic capture unavailable: invalid interface or duration."
            return False
        executable = next((name for name in ("dumpcap", "tcpdump", "tshark")
                           if shutil.which(name)), None)
        if executable is None:
            self.error = "Traffic capture unavailable: dumpcap, tcpdump, and tshark were not found."
            return False
        self.capture_tool = executable
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            self.output_file = self.output_dir / f"capture_{stamp}.pcapng"
            arguments = ([executable, "-i", self.interface, "-w", str(self.output_file)]
                         if executable == "tcpdump" else
                         [executable, "-i", self.interface, "-a",
                          f"duration:{self.seconds}", "-w", str(self.output_file)])
            self._process = subprocess.Popen(
                arguments, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                shell=False,
            )
            self.started_at = time.monotonic()
            self.capture_started_at = datetime.now(timezone.utc).isoformat()
            self._timer = Timer(self.seconds, self._terminate)
            self._timer.daemon = True
            self._timer.start()
            return True
        except (OSError, PermissionError) as exc:
            self.error = f"Traffic capture unavailable: {_safe_diagnostic(str(exc))}"
            self._process = None
            return False

    def stop(self) -> Path | None:
        if self._timer is not None:
            self._timer.cancel()
        process = self._process
        if process is not None and process.poll() is None:
            self._terminate()
        if process is not None:
            try:
                _, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                _, stderr = process.communicate(timeout=2)
            if process.returncode not in (0, -2, -15) and not self.error:
                self.error = "Traffic capture unavailable: " + _safe_diagnostic(
                    (stderr or b"").decode("utf-8", errors="replace")
                )
        if self.started_at is not None:
            self.duration = max(0.0, time.monotonic() - self.started_at)
            self.capture_stopped_at = datetime.now(timezone.utc).isoformat()
        if (self.output_file is None or not self.output_file.is_file()
                or self.output_file.stat().st_size == 0):
            if not self.error:
                self.error = "Traffic capture unavailable: no capture file was produced."
            return None
        return self.output_file

    def cleanup(self) -> None:
        self.stop()
        if self.output_file is not None:
            try:
                self.output_file.unlink(missing_ok=True)
            except OSError:
                LOGGER.warning("Could not remove temporary live capture %s", self.output_file)

    def _terminate(self) -> None:
        process = self._process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass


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
