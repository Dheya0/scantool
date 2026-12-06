"""Per-job CPU and memory monitoring for an isolated RQ scan process tree.

CPU time and resident memory are aggregated from the work-horse process and
its currently visible descendants (for example, Selenium/Chrome child
processes). RSS is summed conservatively and may count shared pages more than
once. Docker cgroup limits remain the hard aggregate backstop for the worker
container. Per-job limits signal cooperative cancellation at the next scanner
checkpoint.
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


def _read_process_tree_metrics(
    root_pid: Optional[int] = None,
    proc_root: str = "/proc",
) -> tuple[Optional[float], Optional[int]]:
    """Return aggregate CPU seconds and RSS bytes for root_pid and descendants.

    The Linux procfs stat format places the command name in parentheses; using
    the final closing parenthesis keeps parsing correct when a process name
    contains spaces or parentheses. Processes that exit while sampling are
    simply omitted from that sample.
    """
    if root_pid is None:
        root_pid = os.getpid()

    try:
        clock_ticks = float(os.sysconf("SC_CLK_TCK"))
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
    except (OSError, ValueError, TypeError):
        return None, None

    processes: dict[int, tuple[int, int, int]] = {}
    try:
        entries = os.scandir(proc_root)
    except OSError:
        return None, None

    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                pid = int(entry.name)
                with open(os.path.join(entry.path, "stat"), "r", encoding="ascii") as stream:
                    stat_line = stream.read()
                command_end = stat_line.rfind(")")
                if command_end < 0:
                    continue
                fields = stat_line[command_end + 2:].split()
                if len(fields) < 22:
                    continue

                parent_pid = int(fields[1])       # proc stat field 4
                user_ticks = int(fields[11])      # proc stat field 14
                system_ticks = int(fields[12])    # proc stat field 15
                resident_pages = max(0, int(fields[21]))  # proc stat field 24
                processes[pid] = (
                    parent_pid,
                    user_ticks + system_ticks,
                    resident_pages * page_size,
                )
            except (OSError, ValueError, IndexError):
                # A process can disappear between scandir() and stat read.
                continue

    children: dict[int, list[int]] = {}
    for pid, (parent_pid, _cpu_ticks, _rss_bytes) in processes.items():
        children.setdefault(parent_pid, []).append(pid)

    total_cpu_ticks = 0
    total_rss_bytes = 0
    process_count = 0
    pending = [int(root_pid)]
    visited: set[int] = set()
    while pending:
        pid = pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        metrics = processes.get(pid)
        if metrics is None:
            continue
        _parent_pid, cpu_ticks, rss_bytes = metrics
        total_cpu_ticks += cpu_ticks
        total_rss_bytes += rss_bytes
        process_count += 1
        pending.extend(children.get(pid, []))

    if process_count == 0:
        return None, None
    return total_cpu_ticks / clock_ticks, total_rss_bytes


def _read_process_cpu_seconds() -> Optional[float]:
    """Measure CPU time for the current worker process and its descendants."""
    cpu_seconds, _rss_bytes = _read_process_tree_metrics()
    if cpu_seconds is not None:
        return cpu_seconds
    if resource is None:
        return None
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return float(usage.ru_utime + usage.ru_stime)


def _read_process_rss_bytes() -> Optional[int]:
    """Measure aggregate descendant RSS; fall back to the current process high-water mark."""
    _cpu_seconds, rss_bytes = _read_process_tree_metrics()
    if rss_bytes is not None:
        return rss_bytes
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
