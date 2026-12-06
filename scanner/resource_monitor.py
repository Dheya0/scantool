"""Per-job CPU and memory monitoring for the isolated RQ scan process.

The worker service also has Docker cgroup limits. This monitor adds a per-job
budget on the worker process itself: CPU time is measured as a process-usage
delta, and memory is measured as the peak RSS increase above the baseline
captured when the scan job starts. Limits are cooperative; they signal the
scanner to stop at its next cancellation checkpoint.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable, Optional

try:
    import resource
except ImportError:  # pragma: no cover - worker production image is Linux
    resource = None

logger = logging.getLogger(__name__)
_MIB = 1024 * 1024


def _read_process_cpu_seconds() -> Optional[float]:
    if resource is None:
        return None
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return float(usage.ru_utime + usage.ru_stime)


def _read_process_rss_bytes() -> Optional[int]:
    """Read current RSS from procfs; fall back to the process high-water mark."""
    try:
        with open("/proc/self/status", "r", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    return int(parts[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass

    if resource is None:
        return None

    # Linux reports ru_maxrss in KiB; macOS reports bytes.
    high_water = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if os.name == "posix" and __import__("sys").platform == "darwin":
        return high_water
    return high_water * 1024


def _bounded_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return min(max(value, minimum), maximum)


class ScanResourceMonitor:
    """Sample one RQ job's process CPU-time and incremental peak RSS."""

    def __init__(
        self,
        scanner,
        *,
        max_cpu_seconds: int,
        max_memory_mb: int,
        sample_interval: float = 0.25,
        cpu_reader: Callable[[], Optional[float]] = _read_process_cpu_seconds,
        rss_reader: Callable[[], Optional[int]] = _read_process_rss_bytes,
    ):
        self.scanner = scanner
        self.max_cpu_seconds = max(1, int(max_cpu_seconds))
        self.max_memory_mb = max(64, int(max_memory_mb))
        self.sample_interval = max(0.05, float(sample_interval))
        self._cpu_reader = cpu_reader
        self._rss_reader = rss_reader

        self._baseline_cpu: Optional[float] = None
        self._baseline_rss: Optional[int] = None
        self._peak_rss_delta = 0
        self._latest_cpu_delta = 0.0
        self._latest_rss_delta = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._started = False
        self._stopped = False
        self._limit_reported = False

    @classmethod
    def from_options(cls, scanner, options: dict) -> "ScanResourceMonitor":
        hard_cpu = _bounded_int_env(
            "SCAN_HARD_MAX_CPU_SECONDS", 900, 1, 24 * 60 * 60
        )
        hard_memory = _bounded_int_env(
            "SCAN_HARD_MAX_MEMORY_MB", 1024, 64, 16 * 1024
        )
        default_cpu = min(
            _bounded_int_env("SCAN_DEFAULT_MAX_CPU_SECONDS", 600, 1, hard_cpu),
            hard_cpu,
        )
        default_memory = min(
            _bounded_int_env("SCAN_DEFAULT_MAX_MEMORY_MB", 512, 64, hard_memory),
            hard_memory,
        )

        try:
            requested_cpu = int(options.get("max_cpu_seconds", default_cpu))
        except (TypeError, ValueError):
            requested_cpu = default_cpu
        try:
            requested_memory = int(options.get("max_memory_mb", default_memory))
        except (TypeError, ValueError):
            requested_memory = default_memory

        return cls(
            scanner,
            max_cpu_seconds=min(max(requested_cpu, 1), hard_cpu),
            max_memory_mb=min(max(requested_memory, 64), hard_memory),
        )

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._baseline_cpu = self._safe_read(self._cpu_reader)
            self._baseline_rss = self._safe_read(self._rss_reader)

        if self._baseline_cpu is None or self._baseline_rss is None:
            self.scanner.logger.warning(
                "Per-job CPU/RSS telemetry is unavailable; Docker service limits remain active."
            )

        self._publish_sample(0.0, 0, 0)
        self._thread = threading.Thread(
            target=self._monitor_loop,
            name=f"resource-monitor-{self.scanner.scan_id[:8]}",
            daemon=True,
        )
        self._thread.start()

    @staticmethod
    def _safe_read(reader):
        try:
            return reader()
        except Exception:
            logger.exception("Unable to sample worker process resources.")
            return None

    def _monitor_loop(self) -> None:
        while not self._stop_event.wait(self.sample_interval):
            if not self.sample(enforce=True):
                return

    def sample(self, *, enforce: bool = True) -> bool:
        """Capture one sample. Returns False after a per-job limit is exceeded."""
        cpu_now = self._safe_read(self._cpu_reader)
        rss_now = self._safe_read(self._rss_reader)

        with self._lock:
            if self._baseline_cpu is not None and cpu_now is not None:
                self._latest_cpu_delta = max(0.0, float(cpu_now) - self._baseline_cpu)
            if self._baseline_rss is not None and rss_now is not None:
                self._latest_rss_delta = max(0, int(rss_now) - self._baseline_rss)
                self._peak_rss_delta = max(self._peak_rss_delta, self._latest_rss_delta)

            cpu_delta = self._latest_cpu_delta
            rss_delta = self._latest_rss_delta
            rss_peak_delta = self._peak_rss_delta

        self._publish_sample(cpu_delta, rss_delta, rss_peak_delta)
        if not enforce:
            return True

        if cpu_delta >= self.max_cpu_seconds:
            return self._report_limit("cpu_time", cpu_delta, rss_peak_delta)
        if rss_peak_delta >= self.max_memory_mb * _MIB:
            return self._report_limit("memory", cpu_delta, rss_peak_delta)
        return True

    def _publish_sample(self, cpu_seconds: float, rss_delta: int, rss_peak_delta: int) -> None:
        self.scanner._record_job_resource_usage(
            cpu_seconds=cpu_seconds,
            memory_delta_mb=rss_delta / _MIB,
            memory_peak_delta_mb=rss_peak_delta / _MIB,
            max_cpu_seconds=self.max_cpu_seconds,
            max_memory_mb=self.max_memory_mb,
        )

    def _report_limit(self, reason: str, cpu_seconds: float, rss_peak_delta: int) -> bool:
        with self._lock:
            if self._limit_reported:
                return False
            self._limit_reported = True

        self.scanner._stop_for_job_resource_budget(
            reason=reason,
            cpu_seconds=cpu_seconds,
            memory_peak_delta_mb=rss_peak_delta / _MIB,
            max_cpu_seconds=self.max_cpu_seconds,
            max_memory_mb=self.max_memory_mb,
        )
        return False

    def stop(self) -> None:
        """Stop sampling and take a final measurement before report finalization."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True

        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(1.0, self.sample_interval * 4))
        # Take an enforcing final sample before the scanner freezes its report.
        self.sample(enforce=True)
