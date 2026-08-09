"""Safe subprocess integration for Nmap."""

from dataclasses import dataclass
import logging
import subprocess
import time

LOGGER = logging.getLogger(__name__)


class NmapError(RuntimeError):
    """Base class for actionable Nmap execution failures."""


class NmapNotFoundError(NmapError):
    """Raised when the Nmap executable is unavailable."""


class NmapTimeoutError(NmapError):
    """Raised when Nmap exceeds its configured timeout."""


class NmapPermissionError(NmapError):
    """Raised when the operating system refuses to execute Nmap."""


class NmapExecutionError(NmapError):
    """Raised when Nmap exits unsuccessfully."""


@dataclass(frozen=True, slots=True)
class NmapRunner:
    """Run an Nmap service/version scan and return its XML output."""

    executable: str = "nmap"
    timeout: float = 300.0

    def run(self, target: str) -> str:
        """Execute Nmap safely for one previously validated target."""
        if self.timeout <= 0:
            raise ValueError("Nmap timeout must be greater than zero.")
        arguments = [self.executable, "-sV", "-O", "--osscan-limit", "-oX", "-", "--", target]
        LOGGER.info("Starting Nmap service/version discovery for %s", target)
        started = time.monotonic()
        completed = self._execute(arguments, self.timeout)

        if completed.returncode != 0 and _os_permission_failure(completed.stderr):
            LOGGER.warning("Nmap OS fingerprinting unavailable without additional privileges; continuing service discovery")
            fallback = [self.executable, "-sV", "-oX", "-", "--", target]
            remaining = self.timeout - (time.monotonic() - started)
            if remaining <= 0:
                raise NmapTimeoutError(
                    f"Nmap exceeded the configured timeout of {self.timeout:g} seconds."
                )
            completed = self._execute(fallback, remaining)
        if completed.returncode != 0:
            detail = " ".join(completed.stderr.split())[:500] or "No error details were provided."
            raise NmapExecutionError(
                f"Nmap exited with status {completed.returncode}: {detail}"
            )
        if not completed.stdout.strip():
            raise NmapExecutionError("Nmap completed without producing XML output.")
        LOGGER.info("Nmap discovery completed for %s", target)
        return completed.stdout

    def _execute(
        self, arguments: list[str], timeout: float
    ) -> subprocess.CompletedProcess[str]:
        """Run one bounded Nmap process and normalize operating-system errors."""
        try:
            return subprocess.run(
                arguments, capture_output=True, text=True, timeout=timeout,
                check=False, shell=False,
            )
        except FileNotFoundError as exc:
            raise NmapNotFoundError(
                f"Nmap executable {self.executable!r} was not found. Install Nmap or check PATH."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise NmapTimeoutError(
                f"Nmap exceeded the configured timeout of {self.timeout:g} seconds."
            ) from exc
        except PermissionError as exc:
            raise NmapPermissionError(
                f"Permission denied while executing {self.executable!r}."
            ) from exc
        except OSError as exc:
            raise NmapExecutionError(f"Could not execute Nmap: {exc}") from exc


def _os_permission_failure(stderr: str) -> bool:
    """Recognise Nmap diagnostics where only OS fingerprinting needs privilege."""
    message = stderr.lower()
    return any(marker in message for marker in ("requires root", "root privileges", "permission denied", "privileged"))
