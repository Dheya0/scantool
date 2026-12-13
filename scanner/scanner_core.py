import json
import hashlib
import logging
import math
import os
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urljoin, urlparse, urlsplit

import requests
import urllib3

from . import db, redis_client
from .base_module import OOBInteractionManager
from .models import Scan, Vulnerability
from .utils import clean_for_json, redact_sensitive_text
from .finding_quality import (
    DEFAULT_CONFIDENCE, assess_evidence, merge_observation, normalize_confidence,
)
from .finding_intelligence import (
    build_finding_identity, build_evidence_reference, build_response_reference,
    rebuild_finding_collections,
)
from .scan_context import ScanContext
from .engine_contracts import (
    finalize_pipeline,
    initialize_pipeline,
    normalize_module_outcome,
    record_pipeline_stage,
    verify_finding_evidence,
)
from .network_policy import NetworkScopePolicy, ScopeViolation, PinnedScopeHTTPAdapter
from .scoped_browser_proxy import ScopedBrowserProxy
from .safe_assessment import (
    check_safe_request,
    is_critical_route_active_test_allowed,
    has_stateful_operation_parameters,
    has_method_override_headers,
    is_stateful_request_target,
    is_safe_assessment,
)

# إعدادات ثابتة
SCANNER_DIR = os.path.dirname(os.path.abspath(__file__))
PAYLOADS_FILE = os.path.join(SCANNER_DIR, '..', 'payloads', 'payloads.json')
SEVERITY_SCORES = {'Critical': 15, 'High': 10, 'Medium': 5, 'Low': 2, 'Info': 0}
HTTP_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
DEFAULT_HTTP_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
HTTP_JS_RESPONSE_MAX_BYTES = 1024 * 1024
HARD_HTTP_RESPONSE_MAX_BYTES = 8 * 1024 * 1024
HTTP_RESPONSE_CHUNK_BYTES = 64 * 1024

# [V8 — تقدير كمي] قيم CVSS تقريبية مشتقة من درجة الخطورة، تُرفق بكل ثغرة
# (في RBVM والتقارير) إلى أن يُدمج حاسِب CVSS v3.1 كامل في موجة لاحقة.
APPROX_CVSS_SCORES = {'Critical': 9.3, 'High': 7.5, 'Medium': 5.4, 'Low': 3.1, 'Info': 0.0}

# Atomic Redis token bucket shared by parallel workers, scans owned by the same
# tenant, and scans targeting the same host. All keys are checked before any
# bucket is consumed, preventing partial token consumption on a throttle event.
_NETWORK_RATE_LIMIT_LUA = """
local t = redis.call('TIME')
local now = tonumber(t[1]) + (tonumber(t[2]) / 1000000)
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local tokens = {}
local wait_for = 0

for i = 1, #KEYS do
    local stored = redis.call('HMGET', KEYS[i], 'tokens', 'updated')
    local available = tonumber(stored[1]) or burst
    local updated = tonumber(stored[2]) or now
    if now < updated then updated = now end
    available = math.min(burst, available + ((now - updated) * rate))
    tokens[i] = available
    if available < 1 then
        wait_for = math.max(wait_for, (1 - available) / rate)
    end
end

if wait_for > 0 then
    for i = 1, #KEYS do
        redis.call('HSET', KEYS[i], 'tokens', tokens[i], 'updated', now)
        redis.call('EXPIRE', KEYS[i], ttl)
    end
    return {0, wait_for}
end

for i = 1, #KEYS do
    redis.call('HSET', KEYS[i], 'tokens', tokens[i] - 1, 'updated', now)
    redis.call('EXPIRE', KEYS[i], ttl)
end
return {1, 0}
"""


class _ScopedSession(requests.Session):
    """Session that enforces scope and accounts for every followed redirect."""

    def __init__(
        self, is_in_scope, consume_operation=None, record_blocked=None,
        redirect_permitted=None, response_buffer=None, request_permitted=None,
        consume_request=None,
    ):
        super().__init__()
        self._scope_check = is_in_scope
        self._consume_operation = consume_operation
        self._record_blocked = record_blocked
        self._redirect_permitted = redirect_permitted
        self._response_buffer = response_buffer
        self._request_permitted = request_permitted
        self._consume_request = consume_request
        self.max_redirects = 8

    def request(self, method, url, **kwargs):
        """Low-level sessions never auto-follow; returned bodies are streamed and bounded."""
        skip_buffer = bool(kwargs.pop("_scoped_skip_buffer", False))
        internal_request = bool(kwargs.pop("_scoped_internal", False))
        kwargs["allow_redirects"] = False
        kwargs["stream"] = True
        if not internal_request:
            if self._request_permitted and not self._request_permitted(method, url, kwargs):
                return None
            if self._consume_request and not self._consume_request("session_http"):
                return None
        response = super().request(method, url, **kwargs)
        if not skip_buffer and self._response_buffer:
            return self._response_buffer(response, method)
        return response

    def get_redirect_target(self, resp):
        target = super().get_redirect_target(resp)
        if not target:
            return None
        absolute_target = urljoin(resp.url, target)
        if not self._scope_check(absolute_target):
            if self._record_blocked:
                self._record_blocked()
            return None
        method = str(getattr(getattr(resp, "request", None), "method", "GET") or "GET").upper()
        if self._redirect_permitted and not self._redirect_permitted(method, absolute_target):
            if self._record_blocked:
                self._record_blocked()
            return None
        # Requests follows redirects inside Session.send(); each redirect must
        # consume a new operation because it opens another outbound connection.
        if self._consume_operation and not self._consume_operation("http_redirect"):
            return None
        return target


class EthicalSecurityScannerV7:
    """المايسترو: المحرك المطور والمستقر لإدارة عمليات الفحص."""

    def __init__(self, app_context, target_url: str, scan_id: str, scan_options: Dict):
        self.app = app_context
        self.target_url = target_url if '://' in target_url else 'https://' + target_url
        self.domain = (urlparse(self.target_url).hostname or '').lower()
        self.scan_id = scan_id
        self.logger = logging.getLogger(f"ScannerCore-{scan_id[:8]}")

        # الإعدادات
        self.options = scan_options.copy()
        # Default to non-destructive assessment. Unknown modes never silently
        # activate state-changing or exploit-style request behavior.
        requested_mode = str(self.options.get("assessment_mode", "adaptive")).strip().lower()
        if requested_mode not in {"", "adaptive", "safe", "non_destructive", "non-destructive"}:
            self.logger.warning("Unsupported assessment mode '%s'; using adaptive.", requested_mode)
            requested_mode = "adaptive"
        self.options["assessment_mode"] = requested_mode or "adaptive"
        explicit_auth_state = str(
            self.options.get("authentication_context") or ""
        ).strip().casefold()
        allowed_auth_states = {
            "authenticated", "unauthenticated", "unknown",
            "authentication_configured_unverified",
            "authentication_attempted_unverified",
        }
        if explicit_auth_state in allowed_auth_states:
            self._authentication_context_state = explicit_auth_state
        elif self.options.get("authenticated") is True:
            self._authentication_context_state = "authenticated"
        elif any(self.options.get(key) for key in (
            "username_value", "username_value_2", "cookies",
            "victim_cookies", "authentication_headers",
        )):
            self._authentication_context_state = "authentication_configured_unverified"
        else:
            self._authentication_context_state = "unauthenticated"
        self.options['project_root'] = os.path.dirname(SCANNER_DIR)

        # Per-scan resource budget. Requested values may lower these limits,
        # but cannot raise them above operator-controlled hard ceilings.
        self._budget_lock = threading.Lock()
        self._cancel_event = threading.Event()
        # Set only when a module thread ignores cancellation beyond the bounded stop grace.
        # The RQ workhorse must then be terminated after the terminal report is persisted.
        self._force_worker_exit = False
        self._scan_monotonic_start = time.monotonic()
        self._network_operations = 0
        self._network_operations_by_type = {}
        self._budget_exhausted = False
        hard_ops = max(1, int(os.getenv("SCAN_HARD_MAX_NETWORK_OPERATIONS", "5000")))
        hard_duration = min(
            max(60, int(os.getenv("SCAN_HARD_MAX_DURATION_SECONDS", "5400"))),
            86100,
        )
        self._max_network_operations = min(
            max(1, int(self.options.get("max_network_operations", 2000))),
            hard_ops,
        )
        self._max_duration_seconds = min(
            max(60, int(self.options.get("max_duration_seconds", 3600))),
            hard_duration,
        )

        # Distributed rate ceilings: tenant + target + scan token buckets share
        # one atomic Redis operation. Local tests/development use a per-scan
        # in-process bucket when Redis is not configured.
        hard_rate = min(
            max(float(os.getenv("SCAN_HARD_MAX_NETWORK_RATE_PER_SECOND", "20")), 0.1),
            1000.0,
        )
        self._network_rate_per_second = min(
            max(float(os.getenv("SCAN_DEFAULT_NETWORK_RATE_PER_SECOND", "5")), 0.1),
            hard_rate,
        )
        max_burst = max(1, int(hard_rate * 5))
        self._network_rate_burst = min(
            max(1, int(os.getenv("SCAN_NETWORK_RATE_BURST", "10"))),
            max_burst,
        )
        tenant_id = str(self.options.get("rate_limit_tenant") or self.scan_id)
        tenant_hash = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:24]
        target_hash = hashlib.sha256(self.domain.encode("utf-8")).hexdigest()[:24]
        self._network_rate_keys = (
            f"scanner:rate:tenant:{tenant_hash}",
            f"scanner:rate:target:{target_hash}",
            f"scanner:rate:scan:{self.scan_id}",
        )
        self._local_rate_tokens = float(self._network_rate_burst)
        self._local_rate_updated = time.monotonic()
        self._rate_limit_waits = 0

        # [فحص 2026-12 — نتيجة H2] النطاق المسموح لكل الطلبات الصادرة عبر المحرك
        # (الهدف + scope_domains). أي طلب خارج النطاق يُحجب ويُحصى.
        base_host = (urlparse(self.target_url).hostname or '').lower()
        self.allowed_hosts = {base_host} if base_host else set()
        for entry in (self.options.get('scope_domains') or '').split(','):
            entry = entry.strip()
            if not entry:
                continue
            parsed_scope = urlparse(entry if '://' in entry else '//' + entry)
            scope_host = (parsed_scope.hostname or '').lower().rstrip('.')
            if scope_host:
                self.allowed_hosts.add(scope_host)

        # Policy shared by all target-facing network paths. DNS is resolved
        # and checked before a socket is opened; HTTP transport pins the socket
        # to the validated numeric address.
        self.network_policy = NetworkScopePolicy(
            target_url=self.target_url,
            allowed_hosts=self.allowed_hosts,
            scope_ports=self.options.get('scope_ports', []),
            port_scan_authorized=self.options.get('port_scan_authorized', False),
            scope_paths=self.options.get('scope_paths', []),
            exact_hosts_only=self.options.get('scope_hosts_exact', False),
        )

        # Third-party OAST callbacks are disabled by default. They require an
        # explicit per-scan opt-in and are not part of the normal safe profile.
        self.session = self._create_session()
        oob_url = self.options.get('oob_url', '').strip()
        # Supplying an OAST server is an explicit operator choice; no hidden
        # second switch is required to use harmless callback-based verification.
        self.oob_manager = OOBInteractionManager(oob_url) if oob_url else None

        # إدارة النتائج
        self.results = self._initialize_results()
        self.vulnerability_lock = threading.Lock()
        initialize_pipeline(self.results)
        self._application_graph = None
        self.payloads = self.load_payloads()

        # إدارة Selenium (Lazy Loading)
        self._selenium_driver = None
        self._browser_proxy = None
        self._driver_lock = threading.Lock()

        # Browser request bodies remain transient and are never serialized into report context.
        self._browser_replay_forms = []
        self._browser_replay_forms_lock = threading.Lock()

        # سياق الفحص والمراقبين
        self.context = ScanContext(self)
        authentication_contexts = [{
            "name": "primary",
            "state": self._authentication_context_state,
            "source": "scan_configuration",
            "explicitly_confirmed": self._authentication_context_state == "authenticated",
        }]
        if any(self.options.get(key) for key in (
            "username_value_2", "password_value_2", "victim_cookies",
        )):
            authentication_contexts.append({
                "name": "secondary",
                "state": "authentication_configured_unverified",
                "source": "secondary_identity_configuration",
                "explicitly_confirmed": False,
            })
        self.context.set_shared_data("authentication_contexts", authentication_contexts)
        if self.options.get("critical_route_test"):
            critical_inputs = self.options.get("critical_route_inputs", [])
            if isinstance(critical_inputs, list):
                target = urlparse(self.target_url)
                scoped_forms = []
                for form in critical_inputs[:25]:
                    if not isinstance(form, dict) or not form.get("url"):
                        continue
                    parsed_form = urlparse(str(form.get("url") or ""))
                    if (
                        parsed_form.scheme == target.scheme
                        and parsed_form.hostname == target.hostname
                        and parsed_form.port == target.port
                        and parsed_form.path == target.path
                    ):
                        scoped_forms.append(form)
                if scoped_forms:
                    self.context.set_shared_data("forms_found", scoped_forms)
        self.passive_instances = []

        # Cooperative lifecycle state. Only the orchestration thread finalizes;
        # workers merely observe cancellation and stop at safe checkpoints.
        self._fatal_error = None
        self._module_failures = []
        self._module_states = {}
        self._module_state_details = {}
        self._module_execution_records = {}
        self._site_baseline = None
        self._module_plan = {
            "selected_modules": [],
            "scheduled_modules": [],
            "auto_enabled_modules": [],
            "passive_observers": [],
            "rejected_modules": [],
        }
        self._module_lock = threading.Lock()
        self._finalize_lock = threading.Lock()
        self._finalized = False

    def _context_for_module(self, module_name: str, origin_stage: str = "detection"):
        """Return a module- and stage-scoped context with legacy adapter support."""
        factory = getattr(getattr(self, "context", None), "for_module", None)
        if not callable(factory):
            return self.context
        try:
            return factory(module_name, origin_stage=origin_stage)
        except TypeError:
            context = factory(module_name)
            try:
                context.origin_stage = origin_stage
            except Exception:
                pass
            return context

    def add_browser_replay_form(self, form: dict) -> bool:
        """Store a bounded browser-derived request body in worker memory only."""
        if not isinstance(form, dict):
            return False
        with self._browser_replay_forms_lock:
            if len(self._browser_replay_forms) >= 150:
                return False
            identity = (
                str(form.get("url", "")),
                str(form.get("method", "")).lower(),
                str(form.get("body_content_type", "")),
            )
            if any(
                (
                    str(item.get("url", "")),
                    str(item.get("method", "")).lower(),
                    str(item.get("body_content_type", "")),
                ) == identity
                for item in self._browser_replay_forms
            ):
                return False
            self._browser_replay_forms.append(form)
            return True

    def get_browser_replay_forms(self) -> list:
        """Return an isolated snapshot for bounded input-point collection."""
        with self._browser_replay_forms_lock:
            return list(self._browser_replay_forms)

    def clear_browser_replay_forms(self):
        """Erase transient request values after adaptive analysis or scan termination."""
        with self._browser_replay_forms_lock:
            self._browser_replay_forms.clear()

    def remaining_scan_seconds(self) -> float:
        """Wall-clock time remaining under the per-scan hard budget."""
        elapsed = time.monotonic() - self._scan_monotonic_start
        return max(0.0, self._max_duration_seconds - elapsed)

    def _check_resource_time_budget(self) -> bool:
        """Set a cooperative stop signal when the scan exceeds its wall-clock budget."""
        if self._cancel_event.is_set():
            return True
        if self.remaining_scan_seconds() > 0:
            return False

        with self._budget_lock:
            if not self._budget_exhausted:
                self._budget_exhausted = True
                self._fatal_error = TimeoutError(
                    f"Scan exceeded its {self._max_duration_seconds}-second wall-clock budget."
                )
                with self.vulnerability_lock:
                    stats = self.results.setdefault("scan_stats", {})
                    stats["resource_budget_exhausted"] = "wall_clock"
                    stats["max_duration_seconds"] = self._max_duration_seconds
                self._cancel_event.set()

        if redis_client:
            try:
                redis_client.hset(f"scan:{self.scan_id}", mapping={
                    "resource_budget_exhausted": "wall_clock",
                    "phase": "Resource Budget Exhausted",
                })
                redis_client.rpush(
                    f"scan_log:{self.scan_id}",
                    "[BUDGET] Wall-clock scan limit reached; cooperative cancellation requested."
                )
                redis_client.ltrim(f"scan_log:{self.scan_id}", -200, -1)
            except Exception:
                self.logger.exception("Unable to publish wall-clock budget event.")
        return True

    def _acquire_network_rate_token(self) -> bool:
        """Wait for tenant/target/scan token buckets before a target connection."""
        rate = self._network_rate_per_second
        burst = self._network_rate_burst

        while True:
            if self._check_if_aborted():
                return False

            if redis_client:
                ttl = max(60, int((burst / rate) * 10) + 30)
                try:
                    allowed, wait_seconds = redis_client.eval(
                        _NETWORK_RATE_LIMIT_LUA,
                        len(self._network_rate_keys),
                        *self._network_rate_keys,
                        rate,
                        burst,
                        ttl,
                    )
                except Exception as exc:
                    # A distributed quota cannot silently disappear when Redis
                    # becomes unavailable mid-scan. Stop target traffic safely.
                    self._fatal_error = RuntimeError(
                        f"Distributed network rate limiter unavailable: {type(exc).__name__}"
                    )
                    self._cancel_event.set()
                    self.logger.error("Network rate limiter unavailable; scan stopped safely: %s", exc)
                    return False
                if int(allowed) == 1:
                    return True
                wait_for = max(0.01, min(float(wait_seconds), 0.25))
            else:
                # Isolated development/test mode: enforce the same rate per scan.
                now = time.monotonic()
                with self._budget_lock:
                    elapsed = max(0.0, now - self._local_rate_updated)
                    self._local_rate_tokens = min(
                        float(burst),
                        self._local_rate_tokens + elapsed * rate,
                    )
                    self._local_rate_updated = now
                    if self._local_rate_tokens >= 1.0:
                        self._local_rate_tokens -= 1.0
                        return True
                    wait_for = max(0.01, min((1.0 - self._local_rate_tokens) / rate, 0.25))

            self._rate_limit_waits += 1
            with self.vulnerability_lock:
                stats = self.results.setdefault("scan_stats", {})
                stats["rate_limit_waits"] = self._rate_limit_waits
                stats["network_rate_per_second"] = rate
                stats["network_rate_burst"] = burst
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "rate_limit_waits", 1)
                except Exception:
                    self.logger.exception("Unable to publish network rate-limit wait counter.")
            time.sleep(wait_for)

    def _mark_network_budget_exhausted(self, operation_type: str) -> bool:
        with self._budget_lock:
            if not self._budget_exhausted:
                self._budget_exhausted = True
                self._fatal_error = RuntimeError(
                    f"Scan exceeded its {self._max_network_operations}-operation network budget."
                )
                self._cancel_event.set()
            count = self._network_operations
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["resource_budget_exhausted"] = "network_operations"
            stats["max_network_operations"] = self._max_network_operations
            stats["network_operations"] = count
        if redis_client:
            try:
                redis_client.hset(f"scan:{self.scan_id}", mapping={
                    "resource_budget_exhausted": "network_operations",
                    "phase": "Resource Budget Exhausted",
                    "network_operations": count,
                })
                redis_client.rpush(
                    f"scan_log:{self.scan_id}",
                    "[BUDGET] Network-operation limit reached; no further target connections are allowed."
                )
                redis_client.ltrim(f"scan_log:{self.scan_id}", -200, -1)
            except Exception:
                self.logger.exception("Unable to publish network budget event.")
        return False

    def consume_network_operation(self, operation_type: str = "http") -> bool:
        """Atomically consume one outbound operation from this scan's total budget.

        This is also the final cooperative-cancellation gate for direct network
        sinks (aiohttp, raw TCP/TLS, browser navigation and HTTP redirects).
        A user abort in Redis therefore blocks the next outbound operation even
        when a module does not call the Requests-based core transport.
        """
        if self._check_if_aborted():
            return False

        # Fast pre-check avoids sleeping for a token once the total operation
        # budget is already exhausted. Re-check under lock after token acquire
        # to handle races between parallel scanner modules.
        with self._budget_lock:
            if self._network_operations >= self._max_network_operations:
                exhausted_before_rate = True
            else:
                exhausted_before_rate = False
        if exhausted_before_rate:
            return self._mark_network_budget_exhausted(operation_type)

        if not self._acquire_network_rate_token():
            return False

        exhausted = False
        with self._budget_lock:
            if self._network_operations >= self._max_network_operations:
                if not self._budget_exhausted:
                    self._budget_exhausted = True
                    self._fatal_error = RuntimeError(
                        f"Scan exceeded its {self._max_network_operations}-operation network budget."
                    )
                    self._cancel_event.set()
                exhausted = True
                count = self._network_operations
                type_counts = dict(self._network_operations_by_type)
            else:
                self._network_operations += 1
                self._network_operations_by_type[operation_type] = (
                    self._network_operations_by_type.get(operation_type, 0) + 1
                )
                count = self._network_operations
                type_counts = dict(self._network_operations_by_type)

        if exhausted:
            with self.vulnerability_lock:
                stats = self.results.setdefault("scan_stats", {})
                stats["resource_budget_exhausted"] = "network_operations"
                stats["max_network_operations"] = self._max_network_operations
                stats["network_operations"] = self._network_operations
            if redis_client:
                try:
                    redis_client.hset(f"scan:{self.scan_id}", mapping={
                        "resource_budget_exhausted": "network_operations",
                        "phase": "Resource Budget Exhausted",
                        "network_operations": self._network_operations,
                    })
                    redis_client.rpush(
                        f"scan_log:{self.scan_id}",
                        "[BUDGET] Network-operation limit reached; no further target connections are allowed."
                    )
                    redis_client.ltrim(f"scan_log:{self.scan_id}", -200, -1)
                except Exception:
                    self.logger.exception("Unable to publish network budget event.")
            return False

        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["network_operations"] = count
            stats["network_operations_by_type"] = type_counts
            stats["max_network_operations"] = self._max_network_operations
            stats["max_duration_seconds"] = self._max_duration_seconds
            stats["network_rate_per_second"] = self._network_rate_per_second
            stats["network_rate_burst"] = self._network_rate_burst
            stats["rate_limit_waits"] = self._rate_limit_waits

        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "network_operations", 1)
            except Exception:
                self.logger.exception("Unable to update network-operation budget counter.")
        return True

    def consume_http_redirect(self, operation_type: str = "http_redirect") -> bool:
        """Count a Requests-managed redirect as a distinct HTTP attempt."""
        if not self.consume_network_operation(operation_type):
            return False
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["requests_made"] = stats.get("requests_made", 0) + 1
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "requests_made", 1)
            except Exception:
                self.logger.exception("Unable to update redirected HTTP request counter.")
        return True

    def _record_blocked_redirect(self):
        """Make an out-of-scope automatic redirect visible in scan accounting."""
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["requests_blocked"] = stats.get("requests_blocked", 0) + 1
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
            except Exception:
                self.logger.exception("Unable to update blocked redirect counter.")

    def _record_job_resource_usage(
        self,
        *,
        cpu_seconds: float,
        memory_delta_mb: float,
        memory_peak_delta_mb: float,
        max_cpu_seconds: int,
        max_memory_mb: int,
    ) -> None:
        """Publish per-job process CPU and incremental RSS measurements."""
        metrics = {
            "job_cpu_seconds": round(max(0.0, float(cpu_seconds)), 3),
            "job_memory_delta_mb": round(max(0.0, float(memory_delta_mb)), 2),
            "job_memory_peak_delta_mb": round(max(0.0, float(memory_peak_delta_mb)), 2),
            "max_job_cpu_seconds": int(max_cpu_seconds),
            "max_job_memory_mb": int(max_memory_mb),
        }
        with self.vulnerability_lock:
            self.results.setdefault("scan_stats", {}).update(metrics)

        if redis_client:
            try:
                redis_client.hset(
                    f"scan:{self.scan_id}",
                    mapping={key: value for key, value in metrics.items()},
                )
            except Exception:
                self.logger.exception("Unable to publish per-job resource measurements.")

    def _stop_for_job_resource_budget(
        self,
        *,
        reason: str,
        cpu_seconds: float,
        memory_peak_delta_mb: float,
        max_cpu_seconds: int,
        max_memory_mb: int,
    ) -> bool:
        """Request cooperative cancellation when a per-job CPU/RSS budget is exceeded."""
        # Preserve an explicit user abort if it arrived at the same time as a sample.
        if self._is_abort_requested():
            return False

        with self._budget_lock:
            if self._cancel_event.is_set():
                return False
            self._budget_exhausted = True
            self._fatal_error = RuntimeError(
                f"Per-job {reason} resource budget exceeded."
            )
            self._cancel_event.set()

        metrics = {
            "resource_budget_exhausted": f"job_{reason}",
            "job_resource_limit_exceeded": reason,
            "job_cpu_seconds": round(max(0.0, float(cpu_seconds)), 3),
            "job_memory_peak_delta_mb": round(max(0.0, float(memory_peak_delta_mb)), 2),
            "max_job_cpu_seconds": int(max_cpu_seconds),
            "max_job_memory_mb": int(max_memory_mb),
        }
        with self.vulnerability_lock:
            self.results.setdefault("scan_stats", {}).update(metrics)

        if redis_client:
            try:
                pipe = redis_client.pipeline()
                pipe.hset(f"scan:{self.scan_id}", mapping=metrics)
                pipe.rpush(
                    f"scan_log:{self.scan_id}",
                    f"[BUDGET] Per-job {reason} limit reached; cooperative cancellation requested."
                )
                pipe.ltrim(f"scan_log:{self.scan_id}", -200, -1)
                pipe.execute()
            except Exception:
                self.logger.exception("Unable to publish per-job resource-limit event.")

        self.logger.error(
            "Per-job %s resource budget exceeded for scan %s; stopping at the next cooperative checkpoint.",
            reason,
            self.scan_id,
        )
        return True

    def _bounded_http_timeout(self, supplied=None):
        """Clamp connect/read timeouts to the remaining per-scan wall-clock budget."""
        remaining = max(0.05, self.remaining_scan_seconds())
        default_read = float(self.options.get("timeout", 20))

        if supplied is None:
            connect_timeout, read_timeout = 5.0, default_read
        elif isinstance(supplied, (int, float)):
            connect_timeout, read_timeout = 5.0, float(supplied)
        elif isinstance(supplied, (tuple, list)) and len(supplied) == 2:
            connect_timeout = 5.0 if supplied[0] is None else float(supplied[0])
            read_timeout = default_read if supplied[1] is None else float(supplied[1])
        else:
            # Preserve supported Requests timeout objects while still having
            # already checked the scan's remaining budget at the call boundary.
            return supplied

        return (
            max(0.05, min(connect_timeout, remaining)),
            max(0.05, min(read_timeout, remaining)),
        )

    def _create_scoped_session(self) -> requests.Session:
        pool_size = min(max(4, int(self.options.get('thread_count', 20))), 32)
        session = _ScopedSession(
            self._is_in_scope,
            self.consume_http_redirect,
            self._record_blocked_redirect,
            self._redirect_request_permitted,
            self._buffer_http_response,
            self._safe_request_permitted,
            self.consume_network_operation,
        )
        session.trust_env = False
        adapter = PinnedScopeHTTPAdapter(
            self.network_policy,
            pool_connections=pool_size,
            pool_maxsize=pool_size,
            max_retries=0,
        )
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        session.headers.update({'User-Agent': os.getenv('SCANNER_USER_AGENT', 'EthicalScanner/12.0')})
        return session

    def _create_session(self) -> requests.Session:
        return self._create_scoped_session()

    def create_scoped_session(self) -> requests.Session:
        """Create an isolated cookie jar that retains the central scope policy."""
        return self._create_scoped_session()

    @property
    def selenium_driver(self):
        """Load Selenium lazily behind a per-scan scope-enforcing loopback proxy."""
        with self._driver_lock:
            if self._selenium_driver is None:
                try:
                    if self._browser_proxy is None:
                        self._browser_proxy = ScopedBrowserProxy(self).start()

                    from selenium import webdriver
                    from selenium.webdriver.chrome.service import Service

                    chrome_options = webdriver.ChromeOptions()
                    browser_binary = os.getenv("CHROME_BIN", "").strip()
                    driver_binary = os.getenv("CHROMEDRIVER_PATH", "").strip()
                    if browser_binary:
                        chrome_options.binary_location = browser_binary
                    chrome_options.add_argument("--headless=new")
                    chrome_options.add_argument("--no-sandbox")
                    chrome_options.add_argument("--disable-dev-shm-usage")

                    # Every browser HTTP request and HTTPS CONNECT goes through
                    # this scan's policy-aware loopback proxy. Remove Chromium's
                    # implicit loopback bypass, block direct DNS, and disable
                    # non-proxied UDP transports such as QUIC/WebRTC UDP.
                    chrome_options.add_argument(
                        f"--proxy-server={self._browser_proxy.proxy_url}"
                    )
                    chrome_options.add_argument("--proxy-bypass-list=<-loopback>")
                    chrome_options.add_argument(
                        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"
                    )
                    chrome_options.add_argument("--disable-quic")
                    chrome_options.add_argument(
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
                    )
                    chrome_options.set_capability(
                        "goog:loggingPrefs",
                        {"performance": "ALL"},
                    )

                    service = Service(executable_path=driver_binary) if driver_binary else Service()
                    self._selenium_driver = webdriver.Chrome(
                        service=service,
                        options=chrome_options,
                    )
                except Exception as exc:
                    self.logger.error("Selenium initialization failed: %s", type(exc).__name__)
                    if self._browser_proxy is not None:
                        self._browser_proxy.close()
                        self._browser_proxy = None
                    return None
            return self._selenium_driver

    def start(self):
        """Run the scan; only this orchestration path owns finalization."""
        terminal_status = "completed"
        try:
            record_pipeline_stage(self.results, "discovery", "running", {
                "target": self.domain,
                "network_scope_enforced": True,
            })
            with self.app.app_context():
                scan_record = db.session.get(Scan, self.scan_id)
                if scan_record is not None:
                    scan_record.status = "running"
                    if self.options.get("site_intelligence_enabled", True):
                        from .site_intelligence import load_site_baseline
                        self._site_baseline = load_site_baseline(
                            scan_record.user_id, self.target_url, self.options
                        )
                        with self.vulnerability_lock:
                            self.results["site_intelligence"] = {
                                "baseline": {
                                    key: value for key, value in self._site_baseline.items()
                                    if key != "asset_fingerprints"
                                },
                                "strategy": self._site_baseline.get(
                                    "strategy", "baseline_full_discovery"
                                ),
                            }
                db.session.commit()

            if redis_client:
                redis_client.hset(f"scan:{self.scan_id}", mapping={
                    "status": "running",
                    "phase": "Initialization",
                    "progress": 1,
                    "started_at_epoch": time.time(),
                    "finished_at_epoch": 0,
                })
            self._update_progress(1, "Engine started. Orchestrating modules...")

            from . import modules
            all_classes = {
                name: cls for name, cls in modules.__dict__.items()
                if isinstance(cls, type)
                and issubclass(cls, modules.ScannerModule)
                and cls is not modules.ScannerModule
            }
            registry_diagnostics = modules.get_registry_diagnostics()
            import_errors = {
                str(item.get("module")): item
                for item in registry_diagnostics.get("import_failures", [])
                if isinstance(item, dict) and item.get("module")
            }

            self._module_plan = {
                "selected_modules": [],
                "scheduled_modules": [],
                "auto_enabled_modules": [],
                "passive_observers": [],
                "rejected_modules": [],
                "module_registry": registry_diagnostics,
            }
            active_modules = []
            configured_modules = self.options.get("modules", []) or []
            if isinstance(configured_modules, str):
                configured_modules = [configured_modules]
            elif not isinstance(configured_modules, (list, tuple, set)):
                configured_modules = []
            for raw_name in configured_modules:
                name = str(raw_name or "").strip()
                if not name:
                    continue
                if name not in self._module_plan["selected_modules"]:
                    self._module_plan["selected_modules"].append(name)
                cls = all_classes.get(name)
                if cls is None:
                    import_error = import_errors.get(name)
                    rejection = {
                        "name": name,
                        "reason": "module_import_failed" if import_error else "module_not_registered",
                    }
                    if import_error:
                        rejection["error_type"] = str(import_error.get("error_type") or "ImportError")
                        self.logger.warning(
                            "Selected scan module %s could not be imported (%s).",
                            name,
                            rejection["error_type"],
                        )
                    else:
                        self.logger.warning("Unknown scan module selected and skipped: %s", name)
                    self._module_plan["rejected_modules"].append(rejection)
                    continue
                if getattr(cls, "IS_PASSIVE", False):
                    if not any(isinstance(item, cls) for item in self.passive_instances):
                        self.passive_instances.append(
                            cls(self._context_for_module(name, origin_stage="discovery"))
                        )
                    self._module_plan["passive_observers"].append({
                        "name": name, "source": "operator_selected",
                    })
                    if "run" in cls.__dict__:
                        active_modules.append(cls)
                else:
                    active_modules.append(cls)

            # Always observe technology fingerprints unless explicitly disabled.
            # This passive observer sends no requests and preserves only safe indicator metadata.
            if self.options.get("technology_fingerprinting", True):
                fingerprint_cls = all_classes.get("FingerprintModule")
                if fingerprint_cls is not None and not any(
                    isinstance(instance, fingerprint_cls) for instance in self.passive_instances
                ):
                    self.passive_instances.append(
                        fingerprint_cls(self._context_for_module("FingerprintModule", origin_stage="discovery"))
                    )
                    self._module_plan["passive_observers"].append({
                        "name": "FingerprintModule", "source": "automatic",
                    })
                    self._module_plan["auto_enabled_modules"].append({
                        "name": "FingerprintModule", "reason": "technology_fingerprinting",
                    })
                    self.logger.info("Passive technology fingerprinting enabled.")

            # Add a bounded, signature-independent behavior pass to every configured scan.
            # Operators can disable it explicitly; non-idempotent methods remain gated
            # inside the module and are never enabled by this default.
            if self.options.get("adaptive_discovery", True):
                adaptive_cls = all_classes.get("AdaptiveBehaviorModule")
                if adaptive_cls is not None and adaptive_cls not in active_modules:
                    active_modules.append(adaptive_cls)
                    self._module_plan["auto_enabled_modules"].append({
                        "name": "AdaptiveBehaviorModule", "reason": "adaptive_discovery",
                    })
                    self.logger.info("AdaptiveBehaviorModule enabled for bounded response-differential discovery.")

            # Run the unified contract mapper after all crawlers finish phase 3 and
            # before any phase-4 attack module is allowed to start.
            surface_cls = all_classes.get("UniversalApplicationSurfaceModule")
            surface_requested = bool(self.options.get("universal_surface_discovery", True))
            if surface_cls is not None and surface_cls in active_modules:
                surface_requested = True
                active_modules = [cls for cls in active_modules if cls is not surface_cls]
            post_crawl_modules = [surface_cls] if surface_cls is not None and surface_requested else []
            if (
                post_crawl_modules
                and surface_cls.__name__ not in self._module_plan["selected_modules"]
            ):
                self._module_plan["auto_enabled_modules"].append({
                    "name": "UniversalApplicationSurfaceModule",
                    "reason": "universal_surface_discovery",
                })

            # Reconstruct passive browser/API sequences after all detection phases.
            if self.options.get("browser_workflow_analysis", True):
                workflow_cls = all_classes.get("BrowserWorkflowAnalysisModule")
                if workflow_cls is not None and workflow_cls not in active_modules:
                    active_modules.append(workflow_cls)
                    self._module_plan["auto_enabled_modules"].append({
                        "name": "BrowserWorkflowAnalysisModule", "reason": "browser_workflow_analysis",
                    })
                    self.logger.info("BrowserWorkflowAnalysisModule enabled for passive multi-step workflow reconstruction.")

            phases = {1: [], 2: [], 3: [], 4: [], 5: []}
            unique_active_modules = []
            seen_module_classes = set()
            for cls in active_modules:
                if cls in seen_module_classes:
                    continue
                seen_module_classes.add(cls)
                unique_active_modules.append(cls)
            for cls in unique_active_modules:
                phase = getattr(cls, "PHASE", 4)
                if phase not in phases:
                    self.logger.error("Module %s has invalid phase %r and will be skipped.", cls.__name__, phase)
                    self._module_plan["rejected_modules"].append({
                        "name": cls.__name__, "reason": "invalid_phase", "phase": str(phase),
                    })
                    continue
                phases[phase].append(cls)

            scheduled_classes = [
                cls for phase in sorted(phases) for cls in phases[phase]
            ] + list(post_crawl_modules)
            scheduled_names = []
            for cls in scheduled_classes:
                if cls.__name__ not in scheduled_names:
                    scheduled_names.append(cls.__name__)
            self._module_plan["scheduled_modules"] = scheduled_names
            self._module_total = len(scheduled_names)
            for scheduled_name in scheduled_names:
                self._record_module_state(
                    scheduled_name,
                    "queued",
                    f"Module {scheduled_name} accepted by the scan scheduler.",
                    reason_code="scheduled",
                )
            if redis_client:
                redis_client.hset(f"scan:{self.scan_id}", mapping={
                    "modules_total": self._module_total,
                    "available_modules": json.dumps(
                        registry_diagnostics.get("registered_modules", []), ensure_ascii=False
                    ),
                    "scheduled_modules": json.dumps(scheduled_names, ensure_ascii=False),
                    "selected_modules": json.dumps(
                        self._module_plan.get("selected_modules", []), ensure_ascii=False
                    ),
                    "auto_enabled_modules": json.dumps(
                        self._module_plan.get("auto_enabled_modules", []), ensure_ascii=False
                    ),
                    "passive_observers": json.dumps(
                        self._module_plan.get("passive_observers", []), ensure_ascii=False
                    ),
                    "registry_import_failures": json.dumps(
                        registry_diagnostics.get("import_failures", []), ensure_ascii=False
                    ),
                    "registry_healthy": "1" if registry_diagnostics.get("healthy", False) else "0",
                    # Never publish free-form import error details to the live UI.
                    "rejected_modules": json.dumps([
                        {
                            "name": str(item.get("name", ""))[:128],
                            "reason": str(item.get("reason", "not_scheduled"))[:96],
                            "phase": str(item.get("phase", ""))[:24],
                        }
                        for item in self._module_plan.get("rejected_modules", [])
                        if isinstance(item, dict) and item.get("name")
                    ], ensure_ascii=False),
                })

            # Authentication must finish before modules that depend on its cookies start.
            if not self._check_if_aborted() and (
                self.options.get("username_value") or self.options.get("username_value_2")
            ):
                try:
                    self._perform_automated_logins()
                    self._update_progress(-1, "Automated authentication preparation finished.")
                except Exception as exc:
                    self.logger.warning("Automated authentication preparation failed: %s", exc)
                    self._record_runtime_error("authentication_setup", exc)

            worker_limit = min(max(int(self.options.get("thread_count", 20)), 1), 16)
            executor = ThreadPoolExecutor(
                max_workers=worker_limit,
                thread_name_prefix=f"scan-{self.scan_id[:8]}"
            )
            try:
                for phase_number in sorted(phases):
                    if self._check_if_aborted():
                        break

                    phase_name = {
                        1: "Recon",
                        2: "Discovery",
                        3: "Crawling",
                        4: "Attack",
                        5: "Enrichment",
                    }[phase_number]
                    if phase_number == 4:
                        record_pipeline_stage(self.results, "detection", "running", {
                            "scheduled_modules": [item.__name__ for item in phases[4]],
                        })
                    self._run_parallel_phase(
                        executor,
                        phases[phase_number],
                        phase_name,
                        5 + int(85 * (
                            (
                                sum(len(items) for number, items in phases.items() if number < phase_number)
                                + (len(post_crawl_modules) if phase_number > 3 else 0)
                            ) / max(self._module_total, 1)
                        )),
                    )
                    if phase_number == 4:
                        states = {
                            cls.__name__: self._module_states.get(cls.__name__, "unstarted")
                            for cls in phases[4]
                        }
                        completed_count = sum(value == "completed" for value in states.values())
                        partial_count = sum(value == "partial" for value in states.values())
                        failed_count = sum(value in {"failed", "timed_out"} for value in states.values())
                        skipped_count = sum(value == "skipped" for value in states.values())
                        unstarted_count = sum(value == "unstarted" for value in states.values())
                        detection_status = (
                            "skipped" if not states
                            else "failed" if failed_count and not completed_count and not partial_count
                            else "partial" if failed_count or partial_count or skipped_count or unstarted_count
                            else "completed"
                        )
                        record_pipeline_stage(self.results, "detection", detection_status, {
                            "scheduled": len(states),
                            "completed": completed_count,
                            "partial": partial_count,
                            "failed": failed_count,
                            "skipped": skipped_count,
                            "unstarted": unstarted_count,
                        })

                    if phase_number == 3 and not self._check_if_aborted():
                        for post_module in post_crawl_modules:
                            self._execute_module(post_module, origin_stage="discovery")

                        # Produce a planning-time browser map after crawler observations
                        # are complete. This preview preserves replay-form captures for
                        # AdaptiveBehaviorModule and is refreshed by the final phase-5 run.
                        workflow_cls = all_classes.get("BrowserWorkflowAnalysisModule")
                        if workflow_cls is not None and "BrowserWorkflowAnalysisModule" in self._module_plan.get("scheduled_modules", []):
                            try:
                                workflow_cls(self._context_for_module(
                                    "BrowserWorkflowAnalysisModule", origin_stage="discovery"
                                )).run_preview()
                                self.context.set_shared_data("browser_workflow_preview_status", "completed")
                            except Exception as preview_error:
                                self.context.set_shared_data("browser_workflow_preview_status", "failed")
                                self.logger.exception(
                                    "Browser workflow preview failed; disabling site-level module caching for this scan: %s",
                                    preview_error,
                                )

                        discovery_classes = (
                            list(phases.get(1, []))
                            + list(phases.get(2, []))
                            + list(phases.get(3, []))
                        )
                        discovery_states = [
                            self._module_states.get(cls.__name__, "unstarted")
                            for cls in discovery_classes
                        ]
                        discovery_failed = sum(
                            state in {"failed", "timed_out"} for state in discovery_states
                        )
                        discovery_partial = sum(state in {"partial", "skipped", "unstarted"} for state in discovery_states)
                        discovery_status = (
                            "skipped" if not discovery_states
                            else "failed" if discovery_failed and not any(
                                state == "completed" for state in discovery_states
                            )
                            else "partial" if discovery_failed or discovery_partial
                            else "completed"
                        )
                        record_pipeline_stage(self.results, "discovery", discovery_status, {
                            "scheduled_modules": len(discovery_states),
                            "completed_modules": discovery_states.count("completed"),
                            "partial_or_skipped_modules": discovery_partial,
                            "failed_or_timed_out_modules": discovery_failed,
                            "urls_discovered": len(self.context.get_shared_data("urls_found", set()) or set()),
                            "forms_discovered": len(self.context.get_shared_data("forms_found", []) or []),
                            "browser_observations": len(self.context.get_shared_data("browser_network_observations", []) or []),
                        })
                        if discovery_status in {"completed", "partial"}:
                            record_pipeline_stage(self.results, "application_graph", "running")
                            self._auto_route_surface_modules(all_classes, phases)
                            self._plan_site_delta_scan(phases)
                        else:
                            record_pipeline_stage(
                                self.results,
                                "application_graph",
                                "skipped",
                                {
                                    "reason_code": "discovery_not_complete",
                                    "reason": "Application graph construction was skipped because discovery did not reach a usable terminal state.",
                                    "discovery_status": discovery_status,
                                },
                            )
                    # Snapshot only after every module in this phase has reached a terminal state.
                    self._snapshot_results()
                    if self._cancel_event.is_set():
                        break

            finally:
                # Never let ThreadPoolExecutor's context-manager wait block terminalization
                # after a worker has ignored cooperative cancellation.
                executor.shutdown(
                    wait=not self._force_worker_exit,
                    cancel_futures=True,
                )

            self._check_resource_time_budget()
            if self._is_abort_requested():
                terminal_status = "aborted"
            elif self._fatal_error is not None or self._module_failures:
                terminal_status = "error"

        except Exception as exc:
            self._fatal_error = exc
            terminal_status = "error"
            self._cancel_event.set()
            safe_message = redact_sensitive_text(exc, max_length=500)
            self.logger.critical(
                "Fatal orchestration error (%s): %s",
                type(exc).__name__,
                safe_message,
            )
            self._update_progress(-1, f"Fatal orchestration error: {type(exc).__name__}")
        finally:
            # The executor context above has waited for running modules to leave.
            # Only after that point may passive observers and result persistence run.
            try:
                self.shutdown_selenium_driver()
            finally:
                self._finalize_scan(status_override=terminal_status)

    def _record_runtime_error(self, component: str, exc: Exception):
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["errors_encountered"] = stats.get("errors_encountered", 0) + 1
            stats.setdefault("runtime_errors", []).append({
                "component": component,
                "error_type": type(exc).__name__,
                "message": redact_sensitive_text(exc, max_length=500),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "errors_encountered", 1)
            except Exception:
                self.logger.exception("Unable to update Redis error counter.")

    def _record_module_state(
        self, name: str, state: str, detail: str = "", reason_code: str | None = None
    ):
        """Persist a monotonic module lifecycle record for audit and recovery."""
        terminal = {
            "completed", "partial", "cached", "failed", "skipped", "timed_out", "cancelled"
        }
        normalized_state = str(state or "").strip().lower()
        if normalized_state not in terminal | {"queued", "running"}:
            normalized_state = "failed"
            reason_code = reason_code or "invalid_module_state"

        now = datetime.now(timezone.utc).isoformat()
        safe_detail = redact_sensitive_text(detail, max_length=300) if detail else ""
        with self._module_lock:
            states = getattr(self, "_module_states", None)
            if states is None:
                self._module_states = {}
                states = self._module_states
            previous = states.get(name)
            if previous in terminal and normalized_state != previous:
                self.logger.warning(
                    "Ignoring illegal module state transition for %s: %s -> %s.",
                    name, previous, normalized_state,
                )
                return previous

            records = getattr(self, "_module_execution_records", None)
            if records is None:
                self._module_execution_records = {}
                records = self._module_execution_records
            record = records.setdefault(name, {
                "module": str(name)[:96],
                "status": "pending",
                "queued_at": None,
                "started_at": None,
                "finished_at": None,
            })
            if normalized_state == "queued" and not record.get("queued_at"):
                record["queued_at"] = now
            elif normalized_state == "running":
                record["started_at"] = record.get("started_at") or now
            elif normalized_state in terminal:
                record["finished_at"] = record.get("finished_at") or now
                started_at = record.get("started_at")
                if started_at:
                    try:
                        started = datetime.fromisoformat(started_at)
                        finished = datetime.fromisoformat(now)
                        record["duration_seconds"] = max(
                            0.0, round((finished - started).total_seconds(), 3)
                        )
                    except (TypeError, ValueError):
                        record["duration_seconds"] = None

            record["status"] = normalized_state
            if reason_code:
                record["reason_code"] = str(reason_code)[:96]
            if safe_detail:
                record["reason"] = safe_detail
            states[name] = normalized_state

            details = getattr(self, "_module_state_details", None)
            if details is None:
                self._module_state_details = {}
                details = self._module_state_details
            if safe_detail:
                details[name] = safe_detail

            safe_states = dict(states)
            safe_details = dict(details)
            safe_records = {key: dict(value) for key, value in records.items()}
            total = getattr(self, "_module_total", 0)
            finished_count = sum(1 for value in states.values() if value in terminal)
            completed = sum(1 for value in states.values() if value == "completed")
            failed = sum(1 for value in states.values() if value in {"failed", "timed_out"})
            partial = sum(1 for value in states.values() if value == "partial")
            cached = sum(1 for value in states.values() if value == "cached")
            active = sum(1 for value in states.values() if value == "running")
            queued = sum(1 for value in states.values() if value == "queued")
            progress = min(95, 5 + int(90 * finished_count / max(total, 1)))

        if redis_client:
            try:
                pipe = redis_client.pipeline()
                pipe.hset(f"scan:{self.scan_id}", mapping={
                    "progress": progress,
                    "modules_completed": completed,
                    "modules_failed": failed,
                    "modules_partial": partial,
                    "modules_cached": cached,
                    "modules_active": active,
                    "modules_queued": queued,
                    "module_states": json.dumps(safe_states, ensure_ascii=False),
                    "module_state_details": json.dumps(safe_details, ensure_ascii=False),
                    "module_execution_records": json.dumps(safe_records, ensure_ascii=False),
                })
                if safe_detail:
                    pipe.rpush(
                        f"scan_log:{self.scan_id}",
                        f"[{datetime.now().strftime('%H:%M:%S')}] {safe_detail}"
                    )
                    pipe.ltrim(f"scan_log:{self.scan_id}", -200, -1)
                pipe.execute()
            except Exception:
                self.logger.exception("Unable to publish module state to Redis.")

    def _execute_module(self, module_class, origin_stage: str = "detection"):
        name = module_class.__name__
        if self._check_if_aborted():
            self._record_module_state(
                name, "skipped", f"Module {name} skipped after cancellation.",
                reason_code="scan_cancelled_before_module_start",
            )
            return "skipped"

        self._record_module_state(name, "running", f"Module {name} started.")
        try:
            module_context = self._context_for_module(name, origin_stage=origin_stage)
            outcome = module_class(module_context).run()
            contract = normalize_module_outcome(outcome)
            marker = contract["module_status"]
            detail = contract["reason"] or contract["reason_code"]
            if marker == "failed":
                raise RuntimeError(detail or f"{name} returned an explicit failure outcome.")
            if marker in {"skipped", "partial", "timed_out"}:
                state = marker
                self._record_module_state(
                    name, state,
                    f"Module {name} {state}" + (f": {detail}" if detail else "."),
                    reason_code=contract.get("reason_code") or state,
                )
                return state
            state = "skipped" if self._check_if_aborted() else "completed"
            self._record_module_state(
                name,
                state,
                f"Module {name} {state}.",
                reason_code="scan_cancelled_during_module" if state == "skipped" else "module_completed",
            )
            return state
        except Exception as exc:
            self._module_failures.append({
                "module": name,
                "error": redact_sensitive_text(exc, max_length=500),
            })
            self._record_runtime_error(name, exc)
            self._record_module_state(
                name,
                "failed",
                f"Module {name} failed: {type(exc).__name__}.",
                reason_code="module_execution_exception",
            )
            self.logger.error(
                "Module %s failed (%s): %s",
                name,
                type(exc).__name__,
                redact_sensitive_text(exc, max_length=500),
            )
            return "failed"

    def _site_discovery_incomplete(self) -> bool:
        """Return True when this scan cannot establish a trustworthy surface baseline."""
        plan = getattr(self, "_module_plan", {}) or {}
        scheduled = set(plan.get("scheduled_modules", []) or [])
        states = dict(getattr(self, "_module_states", {}) or {})
        # The crawler and unified surface mapper are required for any reusable
        # site baseline. Other discovery enrichers are required only when selected.
        required = {"UniversalCrawlerModule", "UniversalApplicationSurfaceModule"}
        required.update({
            name for name in ("APIDiscoveryModule", "DeepDiscoveryModule", "ModernAttackSurfaceModule")
            if name in scheduled
        })
        if any(name not in scheduled or states.get(name) != "completed" for name in required):
            return True
        if "BrowserWorkflowAnalysisModule" in scheduled:
            preview_status = self.context.get_shared_data("browser_workflow_preview_status")
            if preview_status != "completed":
                return True

        stats = getattr(self, "results", {}).get("scan_stats", {})
        stats = stats if isinstance(stats, dict) else {}
        if stats.get("resource_budget_exhausted"):
            return True
        if getattr(self, "_fatal_error", None) is not None:
            return True
        cancel_event = getattr(self, "_cancel_event", None)
        if cancel_event is not None and cancel_event.is_set():
            return True
        return False

    def _plan_site_delta_scan(self, phases: dict) -> dict:
        """Build site-delta hints without suppressing detection modules.

        The previous module-status cache did not replay that module's findings into
        the new scan report. Until per-module finding snapshots are implemented,
        prior execution memory is advisory only and every scheduled detector runs.
        """
        from .site_intelligence import build_application_graph

        baseline = getattr(self, "_site_baseline", None) or {"exists": False}
        def store_plan():
            setter = getattr(getattr(self, "context", None), "set_shared_data", None)
            if callable(setter):
                setter("site_delta_plan", plan)

        plan = {
            "mode": "baseline_full",
            "surface_changed": True,
            "new_assets": 0,
            "changed_assets": 0,
            "cached_modules": [],
            "modules_due": [],
            "cache_hours": self.options.get("site_scan_cache_hours", 24),
            "reason": "No prior completed site profile is available.",
        }
        try:
            target_url = getattr(self, "target_url", None) or baseline.get("canonical_origin")
            if not target_url:
                raise ValueError("Target URL is unavailable for site comparison.")
            graph = getattr(self, "_application_graph", None)
            if not isinstance(graph, dict):
                graph = build_application_graph(target_url, self.options, self.results)
            self._application_graph = graph
        except Exception as graph_error:
            self.logger.exception("Unable to build the sanitized application graph.")
            record_pipeline_stage(self.results, "application_graph", "failed", {
                "error_type": type(graph_error).__name__,
            })
            plan.update({
                "mode": "full_scan",
                "reason": "Application graph construction failed; all selected modules will run.",
            })
            store_plan()
            return plan

        graph_completeness = graph.get("completeness", {})
        graph_summary = graph.get("summary", {})
        graph_status = (
            "completed"
            if isinstance(graph_completeness, dict) and graph_completeness.get("complete") is True
            else "partial"
        )
        record_pipeline_stage(self.results, "application_graph", graph_status, {
            "fingerprint": str(graph.get("fingerprint") or "")[:64],
            "nodes": int(graph_summary.get("node_count", len(graph.get("nodes", [])) or 0) or 0),
            "edges": int(graph_summary.get("edge_count", len(graph.get("edges", [])) or 0) or 0),
            "complete": graph_status == "completed",
            "omitted": graph_completeness.get("omitted", {}) if isinstance(graph_completeness, dict) else {},
        })

        if not self.options.get("site_intelligence_enabled", True):
            plan.update({
                "mode": "full_scan",
                "surface_changed": True,
                "reason": "Persistent site memory is disabled; the in-memory application graph remains available for correlation.",
            })
            store_plan()
            return plan

        if (
            not isinstance(graph_completeness, dict)
            or graph_completeness.get("complete") is not True
        ):
            plan.update({
                "mode": "graph_incomplete_full_scan",
                "surface_changed": True,
                "graph_completeness": graph_completeness,
                "reason": "The application graph exceeded a node/edge limit or contains incomplete relationships; cached module results are disabled.",
            })
            store_plan()
            return plan

        # Build an evidence-driven recommendation queue from the same authorized,
        # sanitized graph used by the delta planner. This component is strictly
        # non-executing; it never sends requests or enables additional modules.
        try:
            from .adaptive_test_planner import build_adaptive_test_plan

            adaptive_test_plan = build_adaptive_test_plan(
                graph,
                baseline=baseline,
                options=self.options,
            )
        except Exception as planner_error:
            self.logger.exception("Adaptive test planning failed; preserving the conservative scan plan.")
            adaptive_test_plan = {
                "version": 1,
                "status": "planner_error",
                "execution_performed": False,
                "reason": type(planner_error).__name__,
                "tasks": [],
                "summary": {"tasks": 0, "approval_required": 0, "read_only_candidates": 0},
                "module_priority_scores": {},
            }

        plan["adaptive_test_plan"] = adaptive_test_plan
        plan["adaptive_test_plan_summary"] = adaptive_test_plan.get("summary", {})
        site_intelligence = self.results.setdefault("site_intelligence", {})
        site_intelligence["adaptive_test_plan"] = adaptive_test_plan
        setter = getattr(getattr(self, "context", None), "set_shared_data", None)
        if callable(setter):
            setter("adaptive_test_plan", adaptive_test_plan)

        # Reorder only modules already selected by the operator or existing
        # orchestration policy. The planner must never auto-enable an attack module.
        module_scores = adaptive_test_plan.get("module_priority_scores", {})
        module_scores = module_scores if isinstance(module_scores, dict) else {}
        if module_scores and phases.get(4):
            original_order = list(phases[4])
            phases[4] = [
                module_class
                for _index, module_class in sorted(
                    enumerate(original_order),
                    key=lambda pair: (
                        -int(module_scores.get(pair[1].__name__, 0) or 0),
                        pair[0],
                    ),
                )
            ]
            plan["adaptive_module_order"] = [
                module_class.__name__ for module_class in phases[4]
            ]

        current_fingerprint = graph.get("fingerprint", "")
        previous_fingerprint = str(baseline.get("previous_graph_fingerprint") or "")
        same_surface = bool(
            baseline.get("exists")
            and previous_fingerprint
            and current_fingerprint == previous_fingerprint
        )
        previous_assets = baseline.get("asset_fingerprints", {})
        previous_assets = previous_assets if isinstance(previous_assets, dict) else {}
        current_assets = {
            item.get("key"): item.get("fingerprint")
            for item in graph.get("nodes", [])
            if isinstance(item, dict) and item.get("key")
        }
        new_keys = [key for key in current_assets if key not in previous_assets]
        changed_keys = [
            key for key, fingerprint in current_assets.items()
            if key in previous_assets and previous_assets[key] != fingerprint
        ]
        plan.update({
            "surface_changed": not same_surface,
            "surface_fingerprint": current_fingerprint,
            "previous_surface_fingerprint": previous_fingerprint,
            "new_assets": len(new_keys),
            "changed_assets": len(changed_keys),
            "new_asset_keys": new_keys[:100],
            "changed_asset_keys": changed_keys[:100],
        })

        force_full = bool(self.options.get("site_force_full_scan", False))
        safe_mode = is_safe_assessment(self.options)
        volatile_auth_context = any(
            self.options.get(key)
            for key in (
                "cookies", "victim_cookies", "username_value", "password_value",
                "username_value_2", "password_value_2",
            )
        )
        try:
            cache_hours = max(1, min(int(plan["cache_hours"]), 168))
        except (TypeError, ValueError):
            cache_hours = 24
        plan["cache_hours"] = cache_hours

        if force_full:
            plan.update({
                "mode": "forced_full_scan",
                "reason": "The operator requested a full revalidation.",
            })
        elif not safe_mode:
            plan.update({
                "mode": "full_scan",
                "reason": "Adaptive module caching is only applied in the non-destructive assessment profile.",
            })
        elif volatile_auth_context:
            plan.update({
                "mode": "authenticated_full_scan",
                "reason": "Operator-supplied identities or session material are volatile; role-dependent checks will run again.",
            })
        elif (
            self._site_discovery_incomplete()
        ):
            plan.update({
                "mode": "discovery_incomplete_full_scan",
                "reason": "Crawler, contract mapping, or scan resource budget is incomplete; prior module results cannot safely suppress this assessment.",
            })
        elif not baseline.get("exists"):
            plan.update({
                "mode": "baseline_full",
                "reason": "First scan for this authorized site scope.",
            })
        elif not same_surface:
            plan.update({
                "mode": "surface_changed_full_assessment",
                "reason": "The discovered application topology or structural fingerprints changed.",
            })
        else:
            memories = baseline.get("module_memories", {})
            memories = memories if isinstance(memories, dict) else {}
            due_modules = []
            recent_module_memory_candidates = []
            now = datetime.now(timezone.utc)

            # Module execution status and the sanitized site graph do not contain
            # the prior module's full finding evidence. Reusing that status as a
            # cache hit would silently omit previously discovered findings from
            # the new scan report. Therefore every scheduled detection module is
            # re-run until per-module finding snapshots can be safely replayed.
            always_revalidate = {
                "AccessControlModule",
                "BusinessLogicModule",
                "RaceConditionModule",
                "JWTSecurityModule",
                "CSRFModule",
                "ThreatIntelModule",
                "AIReconModule",
                "AdaptiveBehaviorModule",
            }
            for module_class in list(phases.get(4, [])):
                module_name = module_class.__name__
                due_modules.append(module_name)
                if module_name in always_revalidate:
                    continue

                memory = memories.get(module_name)
                if not isinstance(memory, dict):
                    continue
                if memory.get("result_state") != "completed":
                    continue
                if memory.get("target_fingerprint") != current_fingerprint:
                    continue

                # Recent module memory remains useful as a prioritization and
                # reporting hint, but it is never permission to suppress a run.
                tested_at_value = memory.get("last_tested_at")
                review_at = memory.get("next_review_at")
                try:
                    tested_at = (
                        datetime.fromisoformat(tested_at_value)
                        if tested_at_value else None
                    )
                    if tested_at is not None and tested_at.tzinfo is None:
                        tested_at = tested_at.replace(tzinfo=timezone.utc)
                    if tested_at is not None:
                        review_time = tested_at + timedelta(hours=cache_hours)
                    else:
                        review_time = datetime.fromisoformat(review_at) if review_at else None
                        if review_time is not None and review_time.tzinfo is None:
                            review_time = review_time.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    review_time = None
                if review_time is not None and review_time > now:
                    recent_module_memory_candidates.append(module_name)

            plan.update({
                "mode": "unchanged_surface_revalidation",
                "cached_modules": [],
                "recent_module_memory_candidates": recent_module_memory_candidates,
                "modules_due": due_modules,
                "module_result_reuse_enabled": False,
                "cache_suppression_reason": "per_module_findings_are_not_replayed_into_new_reports",
                "reason": (
                    "The application topology is unchanged, but all scheduled detection modules "
                    "remain active. Prior module status is advisory only because per-module finding "
                    "evidence is not yet replayed into the current report."
                ),
            })

        self.results.setdefault("site_intelligence", {})["delta_plan"] = plan
        store_plan()
        self.logger.info(
            "Site delta plan: mode=%s cached=%s due=%s new_assets=%s changed_assets=%s",
            plan["mode"], len(plan["cached_modules"]), len(plan["modules_due"]),
            plan["new_assets"], plan["changed_assets"],
        )
        return plan

    def _auto_route_surface_modules(self, all_classes: dict, phases: dict):
        """Schedule narrowly scoped protocol modules from the discovered application surface.

        Automatic routing is restricted to the adaptive, non-destructive profile.
        It never enables legacy payload catalogs. GraphQL uses read-only query and
        schema probes; SOAP/XXE is routed only when an operator-owned OAST service
        was explicitly configured for this scan.
        """
        if not is_safe_assessment(getattr(self, "options", {}) or {}):
            return []

        routing = self.context.get_shared_data("surface_routing_plan", {}) or {}
        protocols = {
            str(item).strip().lower()
            for item in (routing.get("detected_protocols", []) if isinstance(routing, dict) else [])
            if str(item).strip()
        }
        candidates = []
        if "graphql" in protocols:
            candidates.append(("GraphQLSecurityModule", "surface_protocol_detected:graphql"))
        if "soap" in protocols and getattr(self, "oob_manager", None) is not None:
            if getattr(self.oob_manager, "enabled", False):
                candidates.append(("XXEModule", "surface_protocol_detected:soap_with_operator_oast"))

        plan = getattr(self, "_module_plan", None)
        if not isinstance(plan, dict):
            plan = {
                "selected_modules": [], "scheduled_modules": [],
                "auto_enabled_modules": [], "passive_observers": [],
                "rejected_modules": [],
            }
            self._module_plan = plan
        scheduled = plan.setdefault("scheduled_modules", [])
        auto_enabled = plan.setdefault("auto_enabled_modules", [])
        already_scheduled = set(scheduled)
        added = []

        for module_name, reason in candidates:
            if module_name in already_scheduled:
                continue
            module_class = all_classes.get(module_name)
            if module_class is None:
                continue
            phase = getattr(module_class, "PHASE", 4)
            if phase != 4 or phase not in phases:
                plan.setdefault("rejected_modules", []).append({
                    "name": module_name,
                    "reason": "surface_route_module_has_invalid_phase",
                    "phase": str(phase),
                })
                continue
            phases[phase].append(module_class)
            scheduled.append(module_name)
            self._record_module_state(
                module_name,
                "queued",
                f"Module {module_name} dynamically scheduled: {reason}.",
                reason_code="surface_route_scheduled",
            )
            auto_enabled.append({"name": module_name, "reason": reason})
            already_scheduled.add(module_name)
            added.append(module_name)

        if added:
            self._module_total = len(set(scheduled))
            if redis_client:
                try:
                    redis_client.hset(f"scan:{self.scan_id}", mapping={
                        "modules_total": self._module_total,
                        "scheduled_modules": json.dumps(scheduled, ensure_ascii=False),
                        "auto_enabled_modules": json.dumps(auto_enabled, ensure_ascii=False),
                        "rejected_modules": json.dumps([
                            {
                                "name": str(item.get("name", ""))[:128],
                                "reason": str(item.get("reason", "not_scheduled"))[:96],
                                "phase": str(item.get("phase", ""))[:24],
                            }
                            for item in plan.get("rejected_modules", [])
                            if isinstance(item, dict) and item.get("name")
                        ], ensure_ascii=False),
                    })
                except Exception:
                    self.logger.exception("Unable to publish dynamically routed module plan.")
            self.logger.info("Surface-driven adaptive modules scheduled: %s", ", ".join(added))
        return added

    def _run_parallel_phase(self, executor, module_classes, phase_name, progress):
        """Submit a phase durably and account for every queued, running, or stopped module."""
        if not module_classes:
            return
        if self._check_if_aborted():
            for module_class in module_classes:
                name = module_class.__name__
                if self._module_states.get(name) not in {
                    "completed", "partial", "cached", "failed", "skipped", "timed_out", "cancelled"
                }:
                    self._record_module_state(
                        name,
                        "skipped",
                        f"Module {name} was not started because the scan had already stopped.",
                        reason_code="scan_stopped_before_phase",
                    )
            return

        self._update_progress(progress, f"Starting Phase: {phase_name}")
        if redis_client:
            try:
                redis_client.hset(f"scan:{self.scan_id}", "phase", phase_name)
            except Exception:
                self.logger.exception("Unable to publish current scan phase.")

        origin_stage = (
            "discovery"
            if phase_name in {"Recon", "Discovery", "Crawling"}
            else "detection"
        )
        futures = {}
        for module_class in module_classes:
            name = module_class.__name__
            if self._module_states.get(name) not in {"queued", "running"}:
                self._record_module_state(
                    name, "queued", f"Module {name} entered phase queue.", reason_code="phase_queued"
                )
            try:
                futures[executor.submit(
                    self._execute_module, module_class, origin_stage
                )] = name
            except Exception as submit_error:
                safe_error = redact_sensitive_text(submit_error, max_length=500)
                self._module_failures.append({
                    "module": name,
                    "error": safe_error,
                    "reason_code": "scheduler_submit_failed",
                })
                self._record_runtime_error(f"scheduler:{name}", submit_error)
                self._record_module_state(
                    name,
                    "failed",
                    f"Module {name} could not be submitted to the worker pool: {type(submit_error).__name__}.",
                    reason_code="scheduler_submit_failed",
                )

        if not futures:
            return

        try:
            phase_timeout = min(900.0, self.remaining_scan_seconds())
            if phase_timeout <= 0:
                self._check_resource_time_budget()
                if self._fatal_error is None:
                    self._fatal_error = FuturesTimeoutError("Scan wall-clock budget exhausted.")
                self._cancel_event.set()
            else:
                pending = set(futures)
                phase_deadline = time.monotonic() + phase_timeout
                try:
                    while pending:
                        if self._check_if_aborted():
                            self.logger.warning(
                                "Cancellation or resource limit requested during phase %s.", phase_name
                            )
                            break

                        remaining = phase_deadline - time.monotonic()
                        if remaining <= 0:
                            raise FuturesTimeoutError("Module phase timeout expired.")

                        completed, pending = wait(
                            pending,
                            timeout=min(0.25, remaining),
                            return_when=FIRST_COMPLETED,
                        )
                        for future in completed:
                            name = futures[future]
                            try:
                                future.result()
                            except Exception as future_error:
                                safe_error = redact_sensitive_text(future_error, max_length=500)
                                self._module_failures.append({
                                    "module": name,
                                    "error": safe_error,
                                    "reason_code": "unhandled_future_exception",
                                })
                                self._record_runtime_error(f"future:{name}", future_error)
                                self._record_module_state(
                                    name,
                                    "failed",
                                    f"Module future {name} failed outside its execution boundary.",
                                    reason_code="unhandled_future_exception",
                                )
                except FuturesTimeoutError as timeout_error:
                    if self.remaining_scan_seconds() <= 0:
                        self._check_resource_time_budget()
                    if self._fatal_error is None:
                        self._fatal_error = timeout_error
                    self._cancel_event.set()
                    self.logger.error(
                        "Phase %s exceeded its phase timeout or the scan wall-clock budget.",
                        phase_name,
                    )
                    for future in pending:
                        future.cancel()
                    self._update_progress(-1, f"Phase {phase_name} timed out; cancellation requested.")

        finally:
            if self._cancel_event.is_set():
                for future in futures:
                    if not future.done():
                        future.cancel()

            # A running Python thread cannot be safely force-killed. Wait only for a
            # bounded cooperative-stop window, then persist an explicit timeout state.
            pending = {
                future for future in futures
                if not future.done() and not future.cancelled()
            }
            if pending:
                try:
                    stop_grace = float(os.getenv("SCAN_MODULE_STOP_GRACE_SECONDS", "10"))
                except (TypeError, ValueError):
                    stop_grace = 10.0
                stop_grace = min(max(stop_grace, 0.0), 60.0)
                _, pending = wait(pending, timeout=stop_grace)
                # A worker may finish at the grace-period boundary. Re-read the
                # futures before classifying them as unresponsive to avoid turning
                # a just-completed module into a false timeout.
                pending = {
                    future for future in pending
                    if not future.done() and not future.cancelled()
                }

            if pending:
                self._force_worker_exit = True
                self._cancel_event.set()
                for future, name in futures.items():
                    if future not in pending:
                        continue
                    reason = (
                        f"Module {name} did not stop within {stop_grace:.1f} seconds "
                        "after cancellation; its worker process will be terminated."
                    )
                    self._module_failures.append({
                        "module": name,
                        "error": reason,
                        "reason_code": "module_unresponsive_after_cancel",
                    })
                    self._record_runtime_error(
                        f"scheduler_unresponsive:{name}",
                        FuturesTimeoutError(reason),
                    )
                    self._record_module_state(
                        name,
                        "timed_out",
                        reason,
                        reason_code="module_unresponsive_after_cancel",
                    )

            # Inspect only settled futures. Calling result() on a still-running future
            # would reintroduce an unbounded wait and leave the scan stuck in Running.
            for future, name in futures.items():
                if future.cancelled():
                    if self._module_states.get(name) not in {
                        "completed", "partial", "cached", "failed", "skipped", "timed_out", "cancelled"
                    }:
                        self._record_module_state(
                            name,
                            "skipped",
                            f"Module {name} was cancelled before a worker started it.",
                            reason_code="scheduler_cancelled_before_start",
                        )
                    continue

                if not future.done():
                    continue

                try:
                    future.result()
                except Exception as future_error:
                    if self._module_states.get(name) not in {
                        "completed", "partial", "cached", "failed", "skipped", "timed_out", "cancelled"
                    }:
                        safe_error = redact_sensitive_text(future_error, max_length=500)
                        self._module_failures.append({
                            "module": name,
                            "error": safe_error,
                            "reason_code": "future_finalization_failed",
                        })
                        self._record_runtime_error(f"future_finalization:{name}", future_error)
                        self._record_module_state(
                            name,
                            "failed",
                            f"Module {name} failed while the scheduler was joining its worker.",
                            reason_code="future_finalization_failed",
                        )

                if self._module_states.get(name) in {"queued", "running"}:
                    self._module_failures.append({
                        "module": name,
                        "error": "Worker completed without recording a terminal module state.",
                        "reason_code": "missing_terminal_module_state",
                    })
                    self._record_module_state(
                        name,
                        "failed",
                        f"Module {name} worker exited without a terminal state.",
                        reason_code="missing_terminal_module_state",
                    )

    def _is_in_scope(self, url: str) -> bool:
        """Return True only when host, scheme, port and resolved IP are approved."""
        return self.network_policy.is_url_allowed(url)

    def resolve_outbound_endpoint(self, host: str, port: int, scheme: str = "https",
                                  purpose: str = "http"):
        """Resolve a socket destination through the same policy used by HTTP."""
        return self.network_policy.resolve_endpoint(host, port, scheme, purpose)

    def _safe_request_permitted(
        self, method: str, url: str, kwargs: dict, *,
        assessment_read_only: bool = False,
        assessment_probe_kind: str | None = None,
        assessment_oast_host: str | None = None,
        assessment_read_only_explicit: bool = False,
    ) -> bool:
        # Critical routes require the separately audited, exact-path consent
        # workflow in every scan profile, not just inside individual modules.
        if not is_critical_route_active_test_allowed(url, self.options):
            reason = "critical_route_requires_explicit_scoped_approval"
            with self.vulnerability_lock:
                stats = self.results.setdefault("scan_stats", {})
                stats["requests_blocked"] = stats.get("requests_blocked", 0) + 1
                stats["critical_route_policy_blocks"] = (
                    stats.get("critical_route_policy_blocks", 0) + 1
                )
                reasons = stats.setdefault("safe_policy_block_reasons", {})
                reasons[reason] = reasons.get(reason, 0) + 1
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
                except Exception:
                    self.logger.debug("Unable to publish critical-route block counter.", exc_info=True)
            self.logger.warning(
                "Blocked %s request to a critical route without exact-path consent.",
                str(method).upper(),
            )
            return False

        # Explicit state-transition routes are blocked centrally in every
        # scan mode, including legacy GET endpoints and action query parameters.
        if is_stateful_request_target(url):
            reason = "stateful_route_not_probeable_by_default"
            with self.vulnerability_lock:
                stats = self.results.setdefault("scan_stats", {})
                stats["requests_blocked"] = stats.get("requests_blocked", 0) + 1
                stats["stateful_route_policy_blocks"] = (
                    stats.get("stateful_route_policy_blocks", 0) + 1
                )
                reasons = stats.setdefault("safe_policy_block_reasons", {})
                reasons[reason] = reasons.get(reason, 0) + 1
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
                except Exception:
                    self.logger.debug("Unable to publish stateful-route block counter.", exc_info=True)
            self.logger.warning(
                "Blocked %s request to a state-changing route.",
                str(method).upper(),
            )
            return False

        # Mutation-bearing structured inputs are forbidden in every scan
        # profile. General target authorization is not consent to alter records.
        if (
            any(
                has_stateful_operation_parameters(kwargs.get(field))
                for field in ("params", "data", "json")
            )
            or has_method_override_headers(kwargs.get("headers"))
        ):
            reason = "stateful_operation_parameter_not_probeable"
            with self.vulnerability_lock:
                stats = self.results.setdefault("scan_stats", {})
                stats["requests_blocked"] = stats.get("requests_blocked", 0) + 1
                stats["stateful_operation_parameter_blocks"] = (
                    stats.get("stateful_operation_parameter_blocks", 0) + 1
                )
                reasons = stats.setdefault("safe_policy_block_reasons", {})
                reasons[reason] = reasons.get(reason, 0) + 1
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
                except Exception:
                    self.logger.debug("Unable to publish stateful-input block counter.", exc_info=True)
            self.logger.warning(
                "Blocked %s request containing a state-changing operation field.",
                str(method).upper(),
            )
            return False

        if not is_safe_assessment(self.options):
            return True
        allowed, reason = check_safe_request(
            method,
            url,
            kwargs,
            assessment_read_only=assessment_read_only,
            assessment_probe_kind=assessment_probe_kind,
            assessment_oast_host=assessment_oast_host,
            require_explicit_read_only=bool(self.options.get("require_explicit_read_only_post", False)),
            assessment_read_only_explicit=assessment_read_only_explicit,
        )
        if allowed:
            return True
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["requests_blocked"] = stats.get("requests_blocked", 0) + 1
            stats["safe_policy_blocks"] = stats.get("safe_policy_blocks", 0) + 1
            reasons = stats.setdefault("safe_policy_block_reasons", {})
            reasons[reason] = reasons.get(reason, 0) + 1
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
            except Exception:
                self.logger.debug("Unable to publish safe-policy block counter.", exc_info=True)
        parsed = urlparse(str(url or ""))
        self.logger.info(
            "Non-destructive policy blocked %s request to %s%s (%s).",
            str(method).upper(), parsed.netloc, parsed.path, reason,
        )
        return False

    def _redirect_request_permitted(self, method: str, url: str) -> bool:
        """Reapply active route and assessment policy to redirects from any scoped session."""
        return self._safe_request_permitted(method, url, {})

    def _response_size_limit(self, response) -> int:
        """Choose a bounded decoded-body ceiling; operator settings can only lower/raise to hard cap."""
        requested = self.options.get("max_http_response_bytes", DEFAULT_HTTP_RESPONSE_MAX_BYTES)
        try:
            configured = int(requested)
        except (TypeError, ValueError, OverflowError):
            configured = DEFAULT_HTTP_RESPONSE_MAX_BYTES
        limit = max(16 * 1024, min(configured, HARD_HTTP_RESPONSE_MAX_BYTES))
        headers = getattr(response, "headers", {}) or {}
        content_type = str(headers.get("Content-Type", headers.get("content-type", ""))).split(";", 1)[0].strip().lower()
        textual = (
            content_type.startswith("text/")
            or content_type in {
                "application/javascript", "application/x-javascript", "application/json",
                "application/xml", "application/graphql", "application/yaml",
            }
            or content_type.endswith(("+json", "+xml", "+yaml"))
        )
        response_url = str(getattr(response, "url", "") or "").lower().split("?", 1)[0]
        if "javascript" in content_type or response_url.endswith((".js", ".mjs", ".cjs")):
            limit = min(limit, HTTP_JS_RESPONSE_MAX_BYTES)
        elif not textual:
            limit = min(limit, 1024 * 1024)
        return limit

    def _record_response_size_limit(self, limit: int):
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["responses_size_limited"] = stats.get("responses_size_limited", 0) + 1
            stats["max_http_response_bytes"] = limit

    def _sanitize_response_url_metadata(self, response):
        """Redact sensitive URL values from responses before modules/reporting can observe them."""
        sanitizer = getattr(getattr(self, "network_policy", None), "sanitize_discovery_url", None)
        if not callable(sanitizer) or response is None:
            return
        fallback = sanitizer(str(getattr(self, "target_url", "") or "")) or ""
        response_url = str(getattr(response, "url", "") or "")
        safe_response_url = sanitizer(response_url) if response_url else None
        response.url = safe_response_url or fallback
        request = getattr(response, "request", None)
        request_url = str(getattr(request, "url", "") or "")
        safe_request_url = sanitizer(request_url) if request_url else None
        if request is not None:
            try:
                request.url = safe_request_url or safe_response_url or fallback
            except Exception:
                pass

    def _buffer_http_response(self, response, method: str = "GET"):
        """Consume a response incrementally, cap decoded bytes, then expose a buffered Requests response."""
        if response is None:
            return None
        limit = self._response_size_limit(response)
        headers = getattr(response, "headers", {}) or {}
        try:
            declared = int(headers.get("Content-Length", headers.get("content-length", "0")) or "0")
        except (TypeError, ValueError, OverflowError):
            declared = 0
        if declared > limit:
            try:
                response.close()
            except Exception:
                pass
            self._record_response_size_limit(limit)
            return None

        body = bytearray()
        try:
            status = int(getattr(response, "status_code", 0) or 0)
            if str(method).upper() != "HEAD" and status not in {204, 304}:
                iterator = getattr(response, "iter_content", None)
                if callable(iterator):
                    for chunk in iterator(chunk_size=HTTP_RESPONSE_CHUNK_BYTES):
                        if not chunk:
                            continue
                        if len(body) + len(chunk) > limit:
                            try:
                                response.close()
                            except Exception:
                                pass
                            self._record_response_size_limit(limit)
                            return None
                        body.extend(chunk)
                else:
                    raw = getattr(response, "content", None)
                    if raw is None:
                        raw = str(getattr(response, "text", "") or "").encode("utf-8", "replace")
                    raw = bytes(raw)
                    if len(raw) > limit:
                        try:
                            response.close()
                        except Exception:
                            pass
                        self._record_response_size_limit(limit)
                        return None
                    body.extend(raw)

            response._content = bytes(body)
            response._content_consumed = True

            # URLs are consumed by modules and reports; expose sanitized metadata only.
            self._sanitize_response_url_metadata(response)

            try:
                response.close()
            except Exception:
                pass
            return response
        except (requests.RequestException, OSError, ValueError, TypeError) as exc:
            try:
                response.close()
            except Exception:
                pass
            self._record_runtime_error("http_response_read", exc)
            return None

    def _discard_redirect_response(self, response, history, safe_location=None):
        """Close a redirect without reading its body and redact its Location metadata."""
        try:
            response.close()
        except Exception:
            pass
        try:
            response._content = b""
            response._content_consumed = True
            if safe_location:
                response.headers["Location"] = safe_location
            else:
                response.headers.pop("Location", None)
            response.history = list(history)
            self._sanitize_response_url_metadata(response)
        except Exception:
            pass
        return response

    @staticmethod
    def _session_has_credentials_for_url(session, method: str, url: str) -> bool:
        """Fail closed when session-level auth or cookies would cross an origin boundary."""
        if getattr(session, "auth", None) is not None:
            return True
        headers = getattr(session, "headers", {}) or {}
        if any(
            str(key).casefold() in {"authorization", "proxy-authorization", "cookie"}
            and value
            for key, value in headers.items()
        ):
            return True
        cookie_jar = getattr(session, "cookies", None)
        if cookie_jar is None:
            return False
        try:
            prepared = requests.Request(str(method).upper(), url).prepare()
            cookie_header = requests.cookies.get_cookie_header(cookie_jar, prepared)
            return bool(cookie_header)
        except Exception:
            # If cookie applicability cannot be established, do not forward it.
            return True

    def _request_with_scoped_redirects(
        self, session, method: str, url: str, kwargs: dict, *,
        assessment_read_only: bool = False,
        assessment_probe_kind: str | None = None,
        assessment_oast_host: str | None = None,
        assessment_read_only_explicit: bool = False,
    ):
        """Follow redirects manually so redirect bodies are never drained unboundedly."""
        follow_redirects = bool(kwargs.pop("allow_redirects", True))
        try:
            requested_redirects = int(self.options.get("max_http_redirects", 8))
        except (TypeError, ValueError, OverflowError):
            requested_redirects = 8
        max_redirects = min(max(0, requested_redirects), 10)
        current_method = str(method).upper()
        current_url = str(url)
        current_kwargs = dict(kwargs)
        current_kwargs["stream"] = True
        history = []

        for hop in range(max_redirects + 1):
            request_kwargs = dict(current_kwargs)
            request_kwargs["allow_redirects"] = False
            if isinstance(session, _ScopedSession):
                request_kwargs["_scoped_skip_buffer"] = True
                request_kwargs["_scoped_internal"] = True
            response = session.request(current_method, current_url, **request_kwargs)
            if response is None:
                return None

            status = int(getattr(response, "status_code", 0) or 0)
            if not follow_redirects or status not in HTTP_REDIRECT_STATUSES:
                response.history = list(history)
                return self._buffer_http_response(response, current_method)

            location = str((getattr(response, "headers", {}) or {}).get("Location", "") or "").strip()
            if not location:
                response.history = list(history)
                return self._buffer_http_response(response, current_method)

            response_url = str(getattr(response, "url", "") or current_url)
            candidate = urljoin(response_url, location)
            safe_candidate = self.network_policy.sanitize_discovery_url(candidate, response_url)

            if hop >= max_redirects:
                self._record_blocked_redirect()
                return self._discard_redirect_response(response, history, safe_candidate)

            # Scope/DNS authorization and route safety are re-evaluated at each hop.
            old_scheme = urlsplit(current_url).scheme.lower()
            new_scheme = urlsplit(candidate).scheme.lower()
            if old_scheme == "https" and new_scheme != "https":
                self._record_blocked_redirect()
                return self._discard_redirect_response(response, history, safe_candidate)
            if not self._is_in_scope(candidate):
                self._record_blocked_redirect()
                return self._discard_redirect_response(response, history, safe_candidate)

            next_method = current_method
            if status in {302, 303} and current_method != "HEAD":
                next_method = "GET"
            elif status == 301 and current_method == "POST":
                next_method = "GET"

            next_kwargs = dict(current_kwargs)
            if not self._safe_request_permitted(
                next_method,
                candidate,
                next_kwargs,
                assessment_read_only=assessment_read_only,
                assessment_probe_kind=assessment_probe_kind,
                assessment_oast_host=assessment_oast_host,
                assessment_read_only_explicit=assessment_read_only_explicit,
            ):
                return self._discard_redirect_response(response, history, safe_candidate)

            old_parts = urlsplit(current_url)
            new_parts = urlsplit(candidate)
            old_origin = (old_parts.scheme.lower(), (old_parts.hostname or "").lower(), old_parts.port)
            new_origin = (new_parts.scheme.lower(), (new_parts.hostname or "").lower(), new_parts.port)
            cross_origin = old_origin != new_origin
            # Never forward credential-bearing auth/cookie/param objects across
            # origins; do not relay non-safe request bodies to a different host.
            if cross_origin and (
                next_method not in {"GET", "HEAD"}
                or self._session_has_credentials_for_url(session, next_method, candidate)
            ):
                self._record_blocked_redirect()
                return self._discard_redirect_response(response, history, safe_candidate)
            if not self.consume_http_redirect():
                return self._discard_redirect_response(response, history, safe_candidate)

            if cross_origin:
                headers = dict(next_kwargs.get("headers") or {})
                for key in list(headers):
                    if str(key).casefold() in {"authorization", "proxy-authorization", "cookie", "host"}:
                        headers.pop(key, None)
                if headers:
                    next_kwargs["headers"] = headers
                else:
                    next_kwargs.pop("headers", None)
                for key in ("auth", "cookies", "params"):
                    next_kwargs.pop(key, None)

            if next_method != current_method:
                for key in ("data", "json", "files"):
                    next_kwargs.pop(key, None)
                headers = dict(next_kwargs.get("headers") or {})
                for key in list(headers):
                    if str(key).casefold() in {"content-length", "content-type", "transfer-encoding"}:
                        headers.pop(key, None)
                if headers:
                    next_kwargs["headers"] = headers
                else:
                    next_kwargs.pop("headers", None)

            history.append(self._discard_redirect_response(response, history, safe_candidate))
            current_url = candidate
            current_method = next_method
            current_kwargs = next_kwargs

        return None

    @staticmethod
    def _request_input_names(url: str, kwargs: dict) -> list[dict]:
        """Extract parameter names only; never retain submitted values or bodies."""
        sensitive = re.compile(
            r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|"
            r"api[_-]?key|private[_-]?key|csrf|xsrf|otp|totp|email|phone|address|ssn|signature)"
        )
        found = {}
        try:
            for name, _value in parse_qsl(urlsplit(str(url or "")).query, keep_blank_values=True, max_num_fields=120):
                name = str(name or "").strip()[:100]
                if name and not sensitive.search(name):
                    found[(name.casefold(), "query")] = {"name": name, "location": "query"}
        except (TypeError, ValueError):
            pass

        for key, location in (("params", "query"), ("data", "body"), ("json", "body")):
            value = kwargs.get(key)
            if not isinstance(value, dict):
                if key == "params" and isinstance(value, (list, tuple)):
                    pairs = value[:120]
                else:
                    continue
            else:
                pairs = [(name, child) for name, child in list(value.items())[:120]]
            for name, child in pairs:
                name = str(name or "").strip()[:100]
                if not name or sensitive.search(name):
                    continue
                found[(name.casefold(), location)] = {"name": name, "location": location}
                if key == "json" and isinstance(child, dict):
                    for nested_name in list(child.keys())[:40]:
                        nested_name = str(nested_name or "").strip()[:100]
                        if nested_name and not sensitive.search(nested_name):
                            qualified = f"{name}.{nested_name}"[:100]
                            found[(qualified.casefold(), "body")] = {
                                "name": qualified, "location": "body"
                            }
        return [found[key] for key in sorted(found)][:80]

    def _record_asset_request_observation(
        self,
        method: str,
        url: str,
        module_name: str,
        origin_stage: str,
        input_names: list[dict],
        outcome: str,
        response=None,
        probe_kind=None,
        authentication_context=None,
    ) -> None:
        """Persist a bounded, value-free request observation for asset coverage."""
        try:
            from .site_intelligence import sanitise_url

            safe = sanitise_url(
                str(url or ""),
                self.target_url,
                getattr(self, "allowed_hosts", set()) or set(),
                set(getattr(getattr(self, "network_policy", None), "allowed_http_ports", (80, 443)) or (80, 443)),
            )
            locator = str((safe or {}).get("locator") or "")
            if not locator:
                return
            stage = str(origin_stage or "detection").strip().casefold()
            if stage not in {"discovery", "detection"}:
                stage = "detection"
            status_code = getattr(response, "status_code", None) if response is not None else None
            if isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599:
                status_code = None
            normalized_module = str(module_name or "").strip()[:96]
            if stage == "detection" and normalized_module.casefold() in {
                "", "orchestration", "scoped-session", "unknown-module",
            }:
                # A framework/bootstrap request is not attributable to an
                # assessment engine and must not inflate detection coverage.
                return
            record = {
                "asset_locator": locator[:2048],
                "method": str(method or "GET").upper()[:12],
                "module": normalized_module or "orchestration",
                "stage": stage,
                "authentication_context": str(
                    authentication_context
                    or getattr(self, "_authentication_context_state", "unknown")
                )[:64],
                "input_names": [
                    {"name": str(item.get("name", ""))[:100], "location": str(item.get("location", "unknown"))[:24]}
                    for item in (input_names or [])[:80]
                    if isinstance(item, dict) and item.get("name")
                ],
                "outcome": str(outcome or "unknown")[:40],
                "status_code": status_code,
                "probe_kind": (
                    str(probe_kind)[:48]
                    if isinstance(probe_kind, str)
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,47}", probe_kind)
                    else None
                ),
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "attempt_count": 1,
                "successful_attempt_count": (
                    1 if outcome == "response_received" and status_code is not None else 0
                ),
                "failed_attempt_count": (
                    0 if outcome == "response_received" and status_code is not None else 1
                ),
            }
            material = {
                key: record.get(key) for key in (
                    "asset_locator", "method", "module", "stage",
                    "authentication_context", "input_names", "probe_kind",
                )
            }
            fingerprint = hashlib.sha256(
                json.dumps(material, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            record["observation_id"] = fingerprint[:24]
            with self.vulnerability_lock:
                observations = self.results.setdefault("request_test_observations", [])
                if not isinstance(observations, list):
                    observations = []
                    self.results["request_test_observations"] = observations
                existing = next((
                    item for item in observations
                    if isinstance(item, dict) and item.get("observation_id") == record["observation_id"]
                ), None)
                if existing is not None:
                    existing["attempt_count"] = min(
                        10000, int(existing.get("attempt_count", 1) or 1) + 1
                    )
                    existing["successful_attempt_count"] = min(
                        10000,
                        int(existing.get("successful_attempt_count", 0) or 0)
                        + record["successful_attempt_count"],
                    )
                    existing["failed_attempt_count"] = min(
                        10000,
                        int(existing.get("failed_attempt_count", 0) or 0)
                        + record["failed_attempt_count"],
                    )
                    existing["last_observed_at"] = record["observed_at"]
                    if record["successful_attempt_count"]:
                        # Preserve positive evidence even if a later retry fails.
                        existing["outcome"] = "response_received"
                        existing["status_code"] = status_code
                        existing["last_successful_at"] = record["observed_at"]
                    elif not existing.get("successful_attempt_count"):
                        existing["outcome"] = record["outcome"]
                        existing["status_code"] = status_code
                    if record["failed_attempt_count"]:
                        existing["last_failed_outcome"] = record["outcome"]
                else:
                    observations.append(record)
                if len(observations) > 5000:
                    del observations[:-5000]
        except Exception:
            self.logger.debug("Unable to record a sanitized asset request observation.", exc_info=True)

    def make_scoped_session_request(self, session: requests.Session, method: str,
                                    url: str, **kwargs) -> Optional[requests.Response]:
        """Run an isolated-auth request through scan accounting and the pinned adapter."""
        module_name = str(kwargs.pop("_scanner_module_name", "") or "scoped-session")[:96]
        origin_stage = str(kwargs.pop("_scanner_origin_stage", "detection") or "detection")[:24]
        input_names = self._request_input_names(url, kwargs)
        # Scoped sessions can be labelled by the module with an account role
        # and state, without exposing any session identifier or cookie value.
        authentication_context = str(
            getattr(session, "_scanner_auth_context", "")
            or getattr(self, "_authentication_context_state", "unknown")
        )[:64]
        assessment_read_only = bool(kwargs.pop("assessment_read_only", False))
        assessment_read_only_explicit = bool(kwargs.pop("assessment_read_only_explicit", False))
        assessment_probe_kind = kwargs.pop("assessment_probe_kind", None)
        assessment_oast_host = kwargs.pop("assessment_oast_host", None)
        if not self._safe_request_permitted(
            method,
            url,
            kwargs,
            assessment_read_only=assessment_read_only,
            assessment_probe_kind=assessment_probe_kind,
            assessment_oast_host=assessment_oast_host,
            assessment_read_only_explicit=assessment_read_only_explicit,
        ):
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "policy_blocked", probe_kind=assessment_probe_kind, authentication_context=authentication_context)
            return None
        if self._check_if_aborted() or not self.consume_network_operation("authenticated_http"):
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "aborted_or_budget", probe_kind=assessment_probe_kind, authentication_context=authentication_context)
            return None
        with self.vulnerability_lock:
            self.results['scan_stats']['requests_made'] += 1
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "requests_made", 1)
            except Exception:
                self.logger.exception("Unable to update Redis request counter.")
        try:
            kwargs['timeout'] = self._bounded_http_timeout(kwargs.get('timeout'))
            response = self._request_with_scoped_redirects(
                session, method, url, kwargs,
                assessment_read_only=assessment_read_only,
                assessment_probe_kind=assessment_probe_kind,
                assessment_oast_host=assessment_oast_host,
                assessment_read_only_explicit=assessment_read_only_explicit,
            )
            if response is not None:
                self._observe_response(response)
            self._record_asset_request_observation(
                method, url, module_name, origin_stage, input_names,
                "response_received" if response is not None else "request_failed",
                response=response, probe_kind=assessment_probe_kind,
                authentication_context=authentication_context,
            )
            return response
        except ScopeViolation as exc:
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "scope_blocked", probe_kind=assessment_probe_kind, authentication_context=authentication_context)
            with self.vulnerability_lock:
                self.results['scan_stats']['requests_blocked'] += 1
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
                except Exception:
                    self.logger.exception("Unable to update Redis blocked-request counter.")
            self.logger.warning("Blocked scoped-session request: %s", exc)
            return None
        except requests.RequestException as exc:
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "request_failed", probe_kind=assessment_probe_kind, authentication_context=authentication_context)
            self._record_runtime_error("scoped_http_request", exc)
            self.logger.debug("Scoped-session request failed: %s", exc)
            return None

    def _observe_response(self, response):
        if response is None or response.status_code == 0:
            return
        for passive_module in self.passive_instances:
            try:
                passive_module.analyze_response(response)
            except Exception:
                self.logger.exception("Passive response observer failed: %s",
                                      type(passive_module).__name__)

    def make_request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Central target request path with DNS-pinned transport and scan accounting."""
        module_name = str(kwargs.pop("_scanner_module_name", "") or "orchestration")[:96]
        origin_stage = str(kwargs.pop("_scanner_origin_stage", "detection") or "detection")[:24]
        input_names = self._request_input_names(url, kwargs)
        observe_passive = bool(kwargs.pop("observe_passive", True))
        assessment_read_only = bool(kwargs.pop("assessment_read_only", False))
        assessment_read_only_explicit = bool(kwargs.pop("assessment_read_only_explicit", False))
        assessment_probe_kind = kwargs.pop("assessment_probe_kind", None)
        assessment_oast_host = kwargs.pop("assessment_oast_host", None)
        if not self._safe_request_permitted(
            method,
            url,
            kwargs,
            assessment_read_only=assessment_read_only,
            assessment_probe_kind=assessment_probe_kind,
            assessment_oast_host=assessment_oast_host,
            assessment_read_only_explicit=assessment_read_only_explicit,
        ):
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "policy_blocked", probe_kind=assessment_probe_kind)
            return None
        if self._check_if_aborted() or not self.consume_network_operation("http"):
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "aborted_or_budget", probe_kind=assessment_probe_kind)
            return None

        with self.vulnerability_lock:
            self.results['scan_stats']['requests_made'] += 1
        if redis_client:
            try:
                redis_client.hincrby(f"scan:{self.scan_id}", "requests_made", 1)
            except Exception:
                self.logger.exception("Unable to update Redis request counter.")

        try:
            timeout = self._bounded_http_timeout(kwargs.pop('timeout', None))
            kwargs["timeout"] = timeout
            response = self._request_with_scoped_redirects(
                self.session, method, url, kwargs,
                assessment_read_only=assessment_read_only,
                assessment_probe_kind=assessment_probe_kind,
                assessment_oast_host=assessment_oast_host,
                assessment_read_only_explicit=assessment_read_only_explicit,
            )
            if observe_passive and response is not None:
                self._observe_response(response)
            self._record_asset_request_observation(
                method, url, module_name, origin_stage, input_names,
                "response_received" if response is not None else "request_failed",
                response=response, probe_kind=assessment_probe_kind,
            )
            return response
        except ScopeViolation as exc:
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "scope_blocked", probe_kind=assessment_probe_kind)
            with self.vulnerability_lock:
                self.results['scan_stats']['requests_blocked'] += 1
            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "requests_blocked", 1)
                except Exception:
                    self.logger.exception("Unable to update Redis blocked-request counter.")
            parsed = urlparse(str(url or ""))
            safe_location = f"{parsed.netloc}{parsed.path or '/'}"
            self.logger.warning("Blocked out-of-scope request to %s: %s", safe_location, exc)
            return None
        except requests.RequestException as exc:
            self._record_asset_request_observation(method, url, module_name, origin_stage, input_names, "request_failed", probe_kind=assessment_probe_kind)
            self._record_runtime_error("http_request", exc)
            parsed = urlparse(str(url or ""))
            self.logger.debug(
                "HTTP request failed for %s%s: %s",
                parsed.netloc, parsed.path or "/", type(exc).__name__,
            )
            return None

    def _snapshot_results(self):
        """[فحص 2026-12 — نتيجة H9] حفظ وسيط للنتائج في قاعدة البيانات بعد كل مرحلة."""
        try:
            with self.vulnerability_lock:
                payload = json.dumps(clean_for_json(self.results))
            with self.app.app_context():
                db.session.query(Scan).filter_by(id=self.scan_id).update({"results": payload})
                db.session.commit()
        except Exception as e:
            self.logger.error(f"Snapshot save failed: {e}")

    def _is_abort_requested(self) -> bool:
        """Read only an explicit user cancellation request; never finalize here."""
        try:
            if redis_client:
                status = redis_client.hget(f"scan:{self.scan_id}", "status")
                if status == "aborted":
                    self._cancel_event.set()
                    return True
        except Exception:
            self.logger.exception("Unable to read cancellation state from Redis.")

        try:
            with self.app.app_context():
                scan = db.session.get(Scan, self.scan_id)
                if scan and scan.status == "aborted":
                    self._cancel_event.set()
                    return True
        except Exception:
            self.logger.exception("Unable to read cancellation state from the database.")
        return False

    def _check_if_aborted(self) -> bool:
        """Return true for user cancellation, wall-clock expiry or internal stop signal."""
        return (
            self._cancel_event.is_set()
            or self._check_resource_time_budget()
            or self._is_abort_requested()
        )

    def _build_module_coverage_report(self) -> dict:
        """Describe exactly which planned modules ran, were skipped, or never started.

        This is execution coverage, not a claim that every possible weakness was tested.
        Unselected registry modules are intentionally excluded from the denominator.
        """
        plan = getattr(self, "_module_plan", {}) or {}
        with getattr(self, "_module_lock", threading.Lock()):
            states = dict(getattr(self, "_module_states", {}) or {})
            details = dict(getattr(self, "_module_state_details", {}) or {})
        scheduled = list(dict.fromkeys(plan.get("scheduled_modules", []) or []))
        scheduled_set = set(scheduled)
        unstarted = [
            name for name in scheduled
            if states.get(name) in {None, "queued", "unstarted"}
        ]
        counts = {
            "scheduled": len(scheduled),
            "completed": sum(1 for state in states.values() if state == "completed"),
            "partial": sum(1 for state in states.values() if state == "partial"),
            "cached": sum(1 for state in states.values() if state == "cached"),
            "skipped": sum(1 for state in states.values() if state == "skipped"),
            "failed": sum(1 for state in states.values() if state == "failed"),
            "timed_out": sum(1 for state in states.values() if state == "timed_out"),
            "unstarted": len(unstarted),
        }
        gaps = []
        for item in plan.get("rejected_modules", []) or []:
            if isinstance(item, dict):
                gaps.append(dict(item))
        for name, state in states.items():
            if state in {"partial", "skipped", "failed", "timed_out"}:
                gaps.append({
                    "category": "module_execution",
                    "name": name,
                    "reason": f"module_{state}",
                    "detail": details.get(name, ""),
                })
        lifecycle = getattr(self, "_module_execution_records", {}) or {}
        for name in unstarted:
            record = lifecycle.get(name, {}) if isinstance(lifecycle, dict) else {}
            state = states.get(name)
            gaps.append({
                "category": "module_execution",
                "name": name,
                "reason": (
                    "remained_queued_at_scan_termination"
                    if state == "queued"
                    else "not_started_before_scan_termination"
                ),
                "reason_code": str(record.get("reason_code") or "module_never_started")[:96],
                "detail": details.get(name, record.get("reason", "")),
            })

        routing = {}
        context = getattr(self, "context", None)
        get_shared_data = getattr(context, "get_shared_data", None)
        if callable(get_shared_data):
            candidate = get_shared_data("surface_routing_plan", {})
            routing = candidate if isinstance(candidate, dict) else {}
        protocol_gaps = []
        for item in routing.get("coverage_gaps", []) or []:
            if isinstance(item, dict):
                gap = dict(item)
                gap["category"] = "protocol_coverage"
                protocol_gaps.append(gap)
                gaps.append(gap)

        surface_route_gaps = []
        for route in routing.get("routes", []) or []:
            if not isinstance(route, dict):
                continue
            recommended = [
                str(name) for name in route.get("recommended_modules", []) or []
                if str(name)
            ]
            missing = [name for name in recommended if name not in scheduled_set]
            if missing:
                gap = {
                    "category": "surface_route",
                    "surface": str(route.get("surface", "unknown")),
                    "reason": "recommended_modules_not_scheduled",
                    "missing_modules": missing,
                    "execution_policy": str(route.get("execution_policy", "")),
                }
                surface_route_gaps.append(gap)
                gaps.append(gap)

        counts["protocol_coverage_gaps"] = len(protocol_gaps)
        counts["surface_route_gaps"] = len(surface_route_gaps)

        module_execution_gaps = [
            item for item in gaps
            if item.get("category") == "module_execution"
            or item.get("reason") in {
                "module_not_registered", "module_import_failed", "invalid_phase"
            }
        ]
        module_execution_completeness = (
            "complete" if not module_execution_gaps else "partial"
        )

        # Coverage is reconciled against actual detector-stage HTTP responses,
        # not merely successful module lifecycle states. Discovery-only requests
        # and requests blocked before reaching the target do not count as tests.
        try:
            from .coverage_intelligence import build_asset_coverage

            application_graph = getattr(self, "_application_graph", None)
            if not isinstance(application_graph, dict):
                application_graph = {}
            asset_coverage = build_asset_coverage(
                application_graph,
                self.results.get("request_test_observations", []),
                {
                    "module_states": states,
                    "module_state_details": details,
                    "module_execution_records": lifecycle,
                    "scheduled_modules": scheduled,
                },
            )
        except Exception as coverage_error:
            self.logger.exception("Unable to build asset-level test coverage.")
            asset_coverage = {
                "version": 1,
                "status": "unavailable",
                "error_type": type(coverage_error).__name__,
                "counts": {
                    "graph_assets": 0, "testable_assets": 0,
                    "tested_assets": 0, "partially_tested_assets": 0,
                    "untested_assets": 0, "testable_input_fields": 0,
                    "tested_input_fields": 0, "inventory_only_assets": 0,
                },
                "assets": [],
                "module_gaps": [],
            }
        pipeline_stages = self.results.get("pipeline", {}).get("stages", {})
        pipeline_stages = pipeline_stages if isinstance(pipeline_stages, dict) else {}
        graph_stage = pipeline_stages.get("application_graph", {})
        graph_stage = graph_stage if isinstance(graph_stage, dict) else {}
        graph_stage_status = str(graph_stage.get("status") or "")
        asset_coverage["application_graph_stage_status"] = graph_stage_status or "not_recorded"
        if graph_stage_status in {"failed", "skipped", "pending", "running"}:
            asset_coverage["status"] = "unavailable"
        elif graph_stage_status == "partial" and asset_coverage.get("status") == "complete":
            asset_coverage["status"] = "partial"
        asset_coverage_completeness = str(asset_coverage.get("status") or "unavailable")
        if asset_coverage_completeness not in {"complete", "not_assessed"}:
            gaps.append({
                "category": "asset_test_coverage",
                "reason": "discovered_assets_not_fully_tested",
                "reason_code": "asset_test_coverage_incomplete",
                "detail": "Review scan_coverage.asset_coverage.assets for untested assets, input fields, authentication contexts, and module gaps.",
                "counts": dict(asset_coverage.get("counts", {})),
                "application_graph_stage_status": graph_stage_status or "not_recorded",
            })

        surface_coverage_completeness = (
            "complete"
            if not protocol_gaps and not surface_route_gaps
            and asset_coverage_completeness in {"complete", "not_assessed"}
            else "partial"
        )
        overall_coverage_completeness = (
            "complete"
            if module_execution_completeness == "complete"
            and surface_coverage_completeness == "complete"
            else "partial"
        )
        delta_plan = {}
        get_delta_plan = getattr(getattr(self, "context", None), "get_shared_data", None)
        if callable(get_delta_plan):
            candidate_delta_plan = get_delta_plan("site_delta_plan", {})
            delta_plan = candidate_delta_plan if isinstance(candidate_delta_plan, dict) else {}
        return {
            "version": 1,
            "scope": "scheduled_modules_plus_detected_surface",
            "selected_modules": list(plan.get("selected_modules", []) or []),
            "scheduled_modules": scheduled,
            "auto_enabled_modules": list(plan.get("auto_enabled_modules", []) or []),
            "passive_observers": list(plan.get("passive_observers", []) or []),
            "module_registry": plan.get("module_registry", {}) or {},
            "detected_protocols": list(routing.get("detected_protocols", []) or []),
            "delta_plan": delta_plan if isinstance(delta_plan, dict) else {},
            "module_states": states,
            "module_state_details": details,
            "module_execution_records": lifecycle,
            "executed_modules": sorted(
                name for name, state in states.items()
                if state in {"completed", "partial", "cached", "failed", "timed_out"}
            ),
            "skipped_modules": sorted(
                name for name, state in states.items()
                if state in {"skipped", "cancelled"}
            ),
            "not_started_modules": list(unstarted),
            "counts": counts,
            "unstarted_modules": unstarted,
            "protocol_coverage_gaps": protocol_gaps,
            "surface_route_gaps": surface_route_gaps,
            "asset_coverage": asset_coverage,
            "asset_coverage_completeness": asset_coverage_completeness,
            "request_test_observations": [
                item for item in self.results.get("request_test_observations", [])
                if isinstance(item, dict)
            ][:5000],
            "coverage_gaps": gaps,
            "module_execution_completeness": module_execution_completeness,
            "surface_coverage_completeness": surface_coverage_completeness,
            "overall_coverage_completeness": overall_coverage_completeness,
            "execution_completeness": overall_coverage_completeness,
        }

    def _finalize_scan(self, status_override: Optional[str] = None):
        """Persist results once, after orchestration has stopped all module workers."""
        with self._finalize_lock:
            if self._finalized:
                self.logger.warning("Double finalization attempt detected.")
                return
            self._finalized = True

        # Stop the per-job sampler before freezing the final report so its
        # last CPU/RSS sample is included in the PostgreSQL snapshot.
        resource_monitor = getattr(self, "_resource_monitor", None)
        if resource_monitor is not None:
            try:
                resource_monitor.stop()
            except Exception:
                self.logger.exception("Unable to stop per-job resource monitor.")

        # Defense in depth: never retain browser request bodies after scan termination.
        try:
            self.clear_browser_replay_forms()
        except Exception:
            self.logger.exception("Unable to clear transient browser replay data during finalization.")

        self._finalize_passive()

        pipeline = initialize_pipeline(self.results)
        stage_ledger = pipeline.get("stages", {})
        required_correlation_stages = ("discovery", "application_graph", "detection")
        correlation_prerequisites = {
            name: str(stage_ledger.get(name, {}).get("status") or "pending")
            for name in required_correlation_stages
        }
        correlation_ready = all(
            value in {"completed", "partial"}
            for value in correlation_prerequisites.values()
        )

        if correlation_ready:
            try:
                record_pipeline_stage(self.results, "correlation", "running", {
                    "prerequisites": correlation_prerequisites,
                })
                correlation_summary = self._correlate_findings_with_application_graph()
                record_pipeline_stage(
                    self.results, "correlation", "completed", correlation_summary
                )
            except Exception as correlation_error:
                self.logger.exception("Finding correlation stage failed.")
                record_pipeline_stage(self.results, "correlation", "partial", {
                    "error_type": type(correlation_error).__name__,
                    "reason_code": "correlation_execution_error",
                })
        else:
            record_pipeline_stage(self.results, "correlation", "skipped", {
                "reason_code": "upstream_stage_incomplete",
                "reason": "Correlation was not run because discovery, application graph, and detection were not all completed or partial.",
                "prerequisites": correlation_prerequisites,
            })

        correlation_status = str(
            initialize_pipeline(self.results)["stages"]["correlation"].get("status") or "pending"
        )
        if correlation_status in {"completed", "partial"}:
            try:
                record_pipeline_stage(self.results, "verification", "running", {
                    "correlation_status": correlation_status,
                })
                verification_summary = self._verify_findings()
                record_pipeline_stage(
                    self.results, "verification", "completed", verification_summary
                )
            except Exception as verification_error:
                self.logger.exception("Finding evidence verification stage failed.")
                record_pipeline_stage(self.results, "verification", "partial", {
                    "error_type": type(verification_error).__name__,
                    "reason_code": "evidence_integrity_validation_error",
                    "active_verification_performed": False,
                })
        else:
            record_pipeline_stage(self.results, "verification", "skipped", {
                "reason_code": "correlation_not_completed",
                "reason": "Evidence integrity validation was not run because correlation did not complete.",
                "correlation_status": correlation_status,
            })

        # Explain modules that were accepted into the queue but never reached a worker.
        for module_name, module_state in dict(self._module_states).items():
            if module_state == "queued":
                self._record_module_state(
                    module_name,
                    "queued",
                    f"Module {module_name} remained queued when the scan terminated.",
                    reason_code="scan_terminated_before_module_start",
                )

        coverage_report = None
        try:
            coverage_report = self._build_module_coverage_report()
            with self.vulnerability_lock:
                self.results["scan_coverage"] = coverage_report
                stats = self.results.setdefault("scan_stats", {})
                stats["module_execution_completeness"] = coverage_report["module_execution_completeness"]
                stats["surface_coverage_completeness"] = coverage_report["surface_coverage_completeness"]
                stats["overall_coverage_completeness"] = coverage_report["overall_coverage_completeness"]
                module_counts = coverage_report["counts"]
                stats["modules_scheduled"] = module_counts["scheduled"]
                stats["modules_total"] = module_counts["scheduled"]
                stats["modules_completed"] = module_counts["completed"]
                stats["modules_failed"] = module_counts["failed"] + module_counts["timed_out"]
                stats["modules_partial"] = module_counts["partial"]
                stats["modules_cached"] = module_counts["cached"]
                stats["modules_skipped"] = module_counts["skipped"]
                stats["modules_unstarted"] = module_counts["unstarted"]
        except Exception:
            self.logger.exception("Unable to build module execution coverage report.")

        pipeline = initialize_pipeline(self.results)
        stage_states = {
            name: str(pipeline["stages"][name].get("status") or "pending")
            for name in pipeline["flow"]
        }
        pipeline_failed = any(value == "failed" for value in stage_states.values())
        operator_cancelled = self._is_abort_requested() or status_override in {"aborted", "cancelled"}

        reason_code = ""
        termination_reason = ""
        if operator_cancelled:
            final_outcome = "cancelled"
            status = "aborted"
            reason_code = "operator_cancelled"
            termination_reason = "The scan was cancelled by an explicit operator request."
        elif (
            status_override == "error"
            or self._fatal_error is not None
            or bool(self._module_failures)
            or pipeline_failed
        ):
            final_outcome = "failed"
            status = "error"
            if self._fatal_error is not None:
                reason_code = "orchestration_failure"
                termination_reason = (
                    f"{type(self._fatal_error).__name__}: "
                    f"{redact_sensitive_text(self._fatal_error, max_length=240)}"
                )
            elif pipeline_failed:
                reason_code = "pipeline_stage_failed"
                failed_stages = [
                    name for name, value in stage_states.items() if value == "failed"
                ]
                termination_reason = "Pipeline stage failure: " + ", ".join(failed_stages)
            elif self._module_failures:
                reason_code = "module_execution_failure"
                termination_reason = (
                    f"{len(self._module_failures)} module execution failure(s) were recorded."
                )
            else:
                reason_code = "orchestration_failure"
                termination_reason = (
                    "The scan orchestration ended with an error status without a retained exception detail."
                )
        else:
            coverage_is_complete = bool(
                isinstance(coverage_report, dict)
                and coverage_report.get("overall_coverage_completeness") == "complete"
            )
            stages_are_complete = all(
                value == "completed" for value in stage_states.values()
            )
            if status_override == "partial" or not coverage_is_complete or not stages_are_complete:
                final_outcome = "partial"
                status = "partial"
                reason_code = "incomplete_execution_coverage"
                termination_reason = (
                    "The scan reached a terminal state with incomplete module execution "
                    "or pipeline coverage. Unstarted and skipped work is listed in scan_coverage."
                )
            else:
                final_outcome = "completed"
                status = "completed"
                reason_code = "scan_completed"
                termination_reason = "All required pipeline stages and scheduled modules completed."

        pipeline = finalize_pipeline(
            self.results,
            final_outcome,
            reason_code=reason_code,
            reason=termination_reason,
        )
        final_outcome = str(pipeline.get("terminal_outcome") or final_outcome)
        if final_outcome == "partial" and status == "completed":
            status = "partial"

        # The report JSON and the Scan.status column must agree. The additional
        # terminal_outcome field distinguishes failed/cancelled from legacy UI labels.
        with self.vulnerability_lock:
            stats = self.results.setdefault("scan_stats", {})
            stats["status"] = status
            stats["terminal_outcome"] = final_outcome
            stats["termination"] = {
                "reason_code": reason_code,
                "reason": redact_sensitive_text(termination_reason, max_length=300),
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }
            stats["module_failure_count"] = len(self._module_failures)

        # Persist the cross-scan site graph and evidence-free test memory only
        # after all modules/passive observers have stopped. This is a separate
        # tenant-owned record; a failure must not destroy the primary scan report.
        if self.options.get("site_intelligence_enabled", True):
            try:
                from .site_intelligence import persist_site_intelligence
                with self.app.app_context():
                    site_summary = persist_site_intelligence(
                        self.scan_id, self.target_url, self.options, self.results
                    )
                with self.vulnerability_lock:
                    self.results["site_intelligence"] = {
                        **self.results.get("site_intelligence", {}),
                        **site_summary,
                    }
            except Exception as exc:
                try:
                    with self.app.app_context():
                        db.session.rollback()
                except Exception:
                    pass
                self.logger.exception("Persistent site intelligence update failed.")
                with self.vulnerability_lock:
                    self.results.setdefault("site_intelligence", {})["persisted"] = False
                    self.results["site_intelligence"]["persistence_error"] = type(exc).__name__

        # تجميد البيانات داخل القفل لضمان سلامتها من الضياع
        with self.vulnerability_lock:
            self.results["scan_stats"]["end_time"] = time.time()
            duration = self.results["scan_stats"]["end_time"] - self.results["scan_stats"]["start_time"]
            self.results["scan_stats"]["duration"] = f"{duration:.2f} seconds"

            # تنظيف البيانات
            ctx = self.results.get('context', {})
            for key in ['urls_found', 'interesting_paths', 'js_endpoints', 'apis_found', 'asset_references']:
                if key in ctx and isinstance(ctx[key], set):
                    ctx[key] = list(ctx[key])

            final_data_json = json.dumps(clean_for_json(self.results))
            vuln_count = len(self.results.get('vulnerabilities', []))
            # [V8 — RBVM] نسخة مجمّدة من النتائج لتفادي سباق البيانات أثناء الحفظ الجدولي
            findings_snapshot = list(self.results.get('vulnerabilities', []))

        # التحديث في قاعدة البيانات (Atomic Update) مع إعادة المحاولة
        save_success = False
        for attempt in range(3):
            with self.app.app_context():
                try:
                    db.session.query(Scan).filter_by(id=self.scan_id).update({
                        "status": status,
                        "results": final_data_json
                    })
                    db.session.commit()
                    self.logger.info(f"DB: Saved {vuln_count} findings successfully (attempt {attempt+1}).")
                    save_success = True
                    break
                except Exception as e:
                    db.session.rollback()
                    self.logger.error(f"DB Error (attempt {attempt+1}): {e}")
                    time.sleep(1.0)

        if not save_success:
            # Never advertise success when the authoritative report commit failed.
            # Make one bounded fallback attempt with an explicit error status and
            # preserve the latest in-memory findings for the report if the DB recovers.
            status = "error"
            try:
                with self.vulnerability_lock:
                    stats = self.results.setdefault("scan_stats", {})
                    stats["status"] = "error"
                    stats["terminal_outcome"] = "failed"
                    stats["termination"] = {
                        "reason_code": "final_report_commit_failed",
                        "reason": "The authoritative report could not be committed after bounded retries.",
                        "recorded_at": datetime.now(timezone.utc).isoformat(),
                    }
                    stats["persistence_error"] = "final_report_commit_failed"
                    pipeline_state = self.results.setdefault("pipeline", {})
                    pipeline_state["status"] = "failed"
                    pipeline_state["terminal_outcome"] = "failed"
                    pipeline_state["termination_reason_code"] = "final_report_commit_failed"
                    fallback_data_json = json.dumps(clean_for_json(self.results))
                with self.app.app_context():
                    db.session.query(Scan).filter_by(id=self.scan_id).update({
                        "status": "error",
                        "results": fallback_data_json,
                    })
                    db.session.commit()
                    save_success = True
                    self.logger.warning(
                        "Final report persisted with error status after the original commit attempts failed."
                    )
            except Exception as fallback_exc:
                with self.app.app_context():
                    db.session.rollback()
                self.logger.critical(
                    "Final report persistence failed, including fallback error-state commit: %s",
                    fallback_exc,
                    exc_info=True,
                )

        # [V8 — RBVM] Persist individual finding rows only after the report is committed.
        if save_success:
            self._persist_vulnerabilities(findings_snapshot)

        if redis_client:
            try:
                pipe = redis_client.pipeline()
                pipe.hset(f"scan:{self.scan_id}", mapping={
                    "status": status,
                    "phase": "Finalized",
                    "finished_at_epoch": time.time(),
                    "report_persisted": "1" if save_success else "0",
                })
                if status in {"completed", "partial", "error", "aborted"} and save_success:
                    pipe.hset(f"scan:{self.scan_id}", "progress", 100)
                pipe.rpush(
                    f"scan_log:{self.scan_id}",
                    f"[{datetime.now().strftime('%H:%M:%S')}] Scan finalized as {status}; "
                    f"{vuln_count} findings detected; report_persisted={save_success}."
                )
                pipe.ltrim(f"scan_log:{self.scan_id}", -200, -1)
                pipe.execute()
            except Exception:
                self.logger.exception("Unable to publish final scan status.")

    def _persist_vulnerabilities(self, findings: List[dict]):
        """[V8 — RBVM] حفظ الثغرات المكتشفة كصفوف قابلة للتتبع في جدول vulnerability.

        كان التقرير يُحفظ JSON خاماً داخل scan.results وحسب؛ الآن كل ثغرة تُستنسخ
        أيضاً كصف مستقل (name/severity/cwe/cvss/confidence/evidence) بدعم
        first_seen/last_seen/status — أساس إدارة المخاطر والفروق الزمنية بين الفحوصات.
        """
        try:
            with self.app.app_context():
                try:
                    # إعادة حفظ نظيفة (idempotent): نحذف صفوف هذا الفحص أولاً إن وُجدت
                    Vulnerability.query.filter_by(scan_id=self.scan_id).delete()
                    for f in findings:
                        evidence_record = f.get("evidence", {})
                        evidence_record = dict(evidence_record) if isinstance(evidence_record, dict) else {
                            "legacy_evidence": clean_for_json(evidence_record)
                        }
                        # Keep original proof intact while adding safe, structured
                        # references for cross-engine and asset-level traceability.
                        evidence_record["_finding_intelligence"] = {
                            "identity_version": f.get("identity_version"),
                            "finding_id": f.get("finding_id"),
                            "identity_key": f.get("identity_key"),
                            "asset_locator": f.get("asset_locator"),
                            "asset_linkage": f.get("asset_linkage", {}),
                            "request_reference": f.get("request_reference"),
                            "request_linkage": f.get("request_linkage", {}),
                            "evidence_fingerprint": f.get("evidence_fingerprint"),
                            "evidence_refs": f.get("evidence_refs", []),
                            "evidence_provenance": f.get("evidence_provenance", {}),
                            "verification": f.get("verification", {}),
                            "correlation": f.get("correlation", {}),
                            "source_modules": f.get("source_modules", []),
                            "detection_origin": f.get("detection_origin"),
                            "origin_stage": f.get("origin_stage"),
                            "finding_state": f.get("finding_state", "candidate"),
                            "finding_state_detail": f.get("finding_state_detail", ""),
                            "verification_status": f.get("verification_status"),
                            "corroboration_confidence_adjustment": f.get("corroboration_confidence_adjustment", {}),
                            "observation_origins": f.get("observation_origins", []),
                            "aliases": f.get("aliases", []),
                            "priority_score": f.get("priority_score"),
                            "priority_band": f.get("priority_band"),
                        }
                        db.session.add(Vulnerability(
                            name=str(f.get('name', 'Finding'))[:200],
                            severity=str(f.get('severity', 'Info')),
                            cwe=f.get('cwe'),
                            description=str(f.get('description', '')),
                            remediation=str(f.get('remediation', '')),
                            evidence=json.dumps(clean_for_json(evidence_record), ensure_ascii=False),
                            cvss_score=f.get('cvss_score'),
                            confidence=f.get('confidence'),
                            scan_id=self.scan_id,
                        ))
                    db.session.commit()
                    self.logger.info(f"RBVM: persisted {len(findings)} findings into the vulnerability table.")
                except Exception:
                    db.session.rollback()
                    raise
        except Exception as e:
            self.logger.error(f"RBVM persist failed (JSON report remains intact): {e}")

    def _finalize_passive(self):
        """[فحص 2026-12] يمنح المراقبين السلبيين قراراً نهائياً بعد اكتمال الفحص
        (مثل أمان الرؤوس: التمييز بين "مفقود" و"غائب على بعض الاستجابات" فقط)."""
        for p_mod in self.passive_instances:
            finalize = getattr(p_mod, 'finalize', None)
            if callable(finalize):
                try:
                    finalize()
                except Exception as e:
                    self.logger.error(f"Passive finalize failed for {type(p_mod).__name__}: {e}")

    @staticmethod
    def _normalize_severity(severity: Any) -> str:
        """Map module labels to the scanner's canonical severity vocabulary."""
        value = str(severity or "").strip().casefold()
        aliases = {
            "critical": "Critical",
            "crit": "Critical",
            "high": "High",
            "medium": "Medium",
            "moderate": "Medium",
            "low": "Low",
            "info": "Info",
            "informational": "Info",
            "none": "Info",
        }
        return aliases.get(value, "Info")


    def _correlate_findings_with_application_graph(self) -> dict:
        """Attach findings to tested endpoints, source assets, input fields, and requests."""
        from .site_intelligence import sanitise_url

        graph = getattr(self, "_application_graph", None)
        if not isinstance(graph, dict):
            graph = {}
        nodes = [item for item in graph.get("nodes", []) if isinstance(item, dict)]
        edges = [item for item in graph.get("edges", []) if isinstance(item, dict)]
        graph_fingerprint = str(graph.get("fingerprint") or "")[:64]
        endpoint_types = {"route", "api_endpoint", "rpc_endpoint", "websocket_endpoint", "event_stream"}
        source_types = {"javascript_asset", "static_resource", "stylesheet", "script_asset"}
        endpoints_by_locator, sources_by_locator, nodes_by_key = {}, {}, {}
        for node in nodes:
            key, locator = str(node.get("key") or ""), str(node.get("locator") or "")
            if not key:
                continue
            nodes_by_key[key] = node
            if not locator:
                continue
            if node.get("type") in endpoint_types:
                endpoints_by_locator.setdefault(locator, []).append(node)
            elif node.get("type") in source_types:
                sources_by_locator.setdefault(locator, []).append(node)

        outgoing = {}
        for edge in edges:
            outgoing.setdefault(str(edge.get("source_key") or ""), []).append(edge)

        allowed_hosts = getattr(self, "allowed_hosts", set()) or set()
        policy = getattr(self, "network_policy", None)
        allowed_ports = set(getattr(policy, "allowed_http_ports", (80, 443)) or (80, 443))

        def safe_locator(raw):
            if not isinstance(raw, str) or not raw:
                return None
            try:
                return sanitise_url(raw, self.target_url, allowed_hosts, allowed_ports)
            except Exception:
                return None

        findings = self.results.get("vulnerabilities", [])
        findings = findings if isinstance(findings, list) else []
        linked = source_linked = unmapped = multi_engine = request_linked = 0

        for finding in findings:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence", {})
            evidence = evidence if isinstance(evidence, dict) else {}

            raw_request = next((
                evidence.get(key) for key in (
                    "url", "vulnerable_url", "endpoint_url", "request_url",
                    "checked_url", "original_url",
                )
                if isinstance(evidence.get(key), str) and evidence.get(key).strip()
            ), "")
            if not raw_request and finding.get("request_reference"):
                raw_request = str(finding.get("request_locator") or "")
            safe_request = safe_locator(raw_request)
            request_locator = str((safe_request or {}).get("locator") or "")
            endpoint_candidates = endpoints_by_locator.get(request_locator, [])
            endpoint = endpoint_candidates[0] if endpoint_candidates else None
            endpoint_key = str(endpoint.get("key") or "") if endpoint else None

            # Source-code location is a separate asset relationship, not an endpoint fallback.
            raw_source = evidence.get("source_url") or evidence.get("script_url") or ""
            safe_source = safe_locator(raw_source)
            source_locator = str((safe_source or {}).get("locator") or "")
            source_candidates = sources_by_locator.get(source_locator, [])
            source_asset = source_candidates[0] if source_candidates else None

            relationship_types, field_keys, form_keys = [], set(), set()
            field_names = {}
            if endpoint_key:
                for edge in outgoing.get(endpoint_key, []):
                    relation = str(edge.get("type") or "")
                    if relation in {"accepts_input", "receives_browser_form"}:
                        relationship_types.append(relation)
                        form_key = str(edge.get("target_key") or "")
                        if form_key:
                            form_keys.add(form_key)
                for form_key in form_keys:
                    for edge in outgoing.get(form_key, []):
                        if edge.get("type") != "contains_input":
                            continue
                        field_key = str(edge.get("target_key") or "")
                        field_node = nodes_by_key.get(field_key, {})
                        if not field_key or not field_node:
                            continue
                        field_keys.add(field_key)
                        relationship_types.append("contains_input")
                        attributes = field_node.get("attributes", {})
                        attributes = attributes if isinstance(attributes, dict) else {}
                        name = str(
                            attributes.get("name") or attributes.get("parameter")
                            or attributes.get("field_name") or field_node.get("label") or ""
                        ).casefold()
                        if name:
                            field_names[field_key] = name

            parameter = str(
                finding.get("parameter") or evidence.get("parameter")
                or evidence.get("param") or evidence.get("input_name") or ""
            ).casefold()
            matched_fields = sorted(
                key for key, value in field_names.items() if parameter and value == parameter
            )
            method = str(
                finding.get("request_method") or evidence.get("method")
                or evidence.get("http_method") or evidence.get("request_method") or "ANY"
            ).upper()[:12]

            finding["asset_linkage"] = {
                "status": "linked" if endpoint_key else "unmapped",
                "asset_key": endpoint_key,
                "asset_type": str(endpoint.get("type") or "")[:48] if endpoint else None,
                "locator": request_locator[:2048] if endpoint else "",
                "asset_fingerprint": str(endpoint.get("fingerprint") or "")[:64] if endpoint else "",
                "graph_fingerprint": graph_fingerprint,
            }
            finding["request_linkage"] = {
                "reference": str(finding.get("request_reference") or "")[:40],
                "locator": request_locator[:2048],
                "method": method,
                "parameter": str(finding.get("parameter") or parameter)[:200],
                "input_location": str(finding.get("input_location") or evidence.get("input_location") or "")[:24],
                "related_input_field_keys": matched_fields[:20],
                "request_body_retained": False,
                "query_values_retained": False,
            }
            prior_provenance = finding.get("evidence_provenance", {})
            prior_provenance = prior_provenance if isinstance(prior_provenance, dict) else {}
            finding["evidence_provenance"] = {
                **prior_provenance,
                "evidence_refs": [
                    item for item in (finding.get("evidence_refs", []) or [])
                    if isinstance(item, dict)
                ][:20],
                "source_asset_key": str(source_asset.get("key") or "") if source_asset else None,
                "source_asset_type": str(source_asset.get("type") or "")[:48] if source_asset else None,
                "source_locator": source_locator[:2048] if source_asset else "",
                "source_asset_fingerprint": str(source_asset.get("fingerprint") or "")[:64] if source_asset else "",
                "source_reference_status": "linked" if source_asset else (
                    "observed_unmapped" if safe_source else "not_provided"
                ),
            }
            finding["correlation"] = {
                "status": "linked" if endpoint_key else "unmapped",
                "application_graph_fingerprint": graph_fingerprint,
                "application_asset_key": endpoint_key,
                "endpoint_type": str(endpoint.get("type") or "")[:48] if endpoint else None,
                "endpoint_locator": str(endpoint.get("locator") or "")[:2048] if endpoint else None,
                "relationship_types": sorted(set(relationship_types))[:8],
                "related_input_field_keys": sorted(field_keys)[:20],
                "matched_input_field_keys": matched_fields[:20],
            }

            sources = finding.get("source_modules", [])
            source_count = len(set(
                str(item) for item in sources if isinstance(item, str) and item
            )) if isinstance(sources, list) else 0
            if source_count >= 2:
                multi_engine += 1
                finding["multi_source_corroboration_status"] = "pending_evidence_verification"
            else:
                finding["multi_source_corroboration_status"] = "single_engine"
            if endpoint_key:
                linked += 1
            elif not source_asset:
                unmapped += 1
            if source_asset:
                source_linked += 1
            if request_locator:
                request_linked += 1

        return {
            "findings_considered": len([item for item in findings if isinstance(item, dict)]),
            "linked_to_application_assets": linked,
            "linked_to_source_assets": source_linked,
            "linked_to_original_requests": request_linked,
            "unmapped_findings": unmapped,
            "multi_engine_source_candidates": multi_engine,
            "corroborated_by_multiple_engines": 0,
            "graph_fingerprint": graph_fingerprint,
        }

    def _verify_findings(self) -> dict:
        """Validate finding/evidence integrity; never send a verification request."""
        findings = self.results.get("vulnerabilities", [])
        findings = findings if isinstance(findings, list) else []
        counts = {
            "evidence_supported": 0,
            "manual_review_required": 0,
            "invalid_record": 0,
            "cross_engine_corroborated": 0,
        }
        for finding in findings:
            if not isinstance(finding, dict):
                counts["invalid_record"] += 1
                continue
            verification = verify_finding_evidence(finding)
            finding["verification"] = verification
            state = verification.get("verification_status", "invalid_record")
            finding["verification_status"] = state
            counts[state] = counts.get(state, 0) + 1
            corroborated = verification.get("cross_engine_corroborated") is True
            if corroborated:
                counts["cross_engine_corroborated"] += 1
            sources = finding.get("source_modules", [])
            try:
                baseline_confidence = float(
                    finding.get(
                        "confidence_before_corroboration",
                        finding.get("confidence", DEFAULT_CONFIDENCE),
                    )
                )
            except (TypeError, ValueError, OverflowError):
                baseline_confidence = DEFAULT_CONFIDENCE
            if not math.isfinite(baseline_confidence) or not 0.0 <= baseline_confidence <= 1.0:
                baseline_confidence = DEFAULT_CONFIDENCE
            finding["confidence_before_corroboration"] = round(baseline_confidence, 2)
            independent_source_count = len(
                verification.get("corroboration_basis", {}).get("source_modules_with_proof", [])
                if isinstance(verification.get("corroboration_basis"), dict) else []
            )
            confidence_bonus = (
                min(0.08, 0.04 * max(0, independent_source_count - 1))
                if corroborated else 0.0
            )
            confidence_cap = verification.get(
                "confidence_cap",
                (finding.get("evidence_assessment") or {}).get("confidence_cap", 0.45),
            )
            try:
                confidence_cap = min(1.0, max(0.0, float(confidence_cap)))
            except (TypeError, ValueError, OverflowError):
                confidence_cap = 0.45
            finding["confidence"] = round(
                min(confidence_cap, baseline_confidence + confidence_bonus), 2
            )
            finding["corroboration_confidence_adjustment"] = {
                "base_confidence": round(baseline_confidence, 2),
                "bonus": round(confidence_bonus, 2),
                "independent_source_count": independent_source_count,
                "applied": bool(corroborated and confidence_bonus > 0),
                "reason": verification.get("corroboration_reason", "not_corroborated"),
            }
            source_count = len(set(
                str(item) for item in sources if isinstance(item, str) and item
            )) if isinstance(sources, list) else 0
            finding["multi_source_corroboration_status"] = (
                "independent_multi_engine" if corroborated
                else "unverified_multi_source_claim" if source_count >= 2
                else "single_engine"
            )
            finding["corroboration_reason"] = verification.get(
                "corroboration_reason", "not_corroborated"
            )
            correlation = finding.get("correlation", {})
            if isinstance(correlation, dict):
                correlation["cross_engine_corroborated"] = corroborated
                correlation["corroboration_status"] = finding[
                    "multi_source_corroboration_status"
                ]

        finding_summary = rebuild_finding_collections(self.results)
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            # Confidence changes affect prioritisation; keep the score consistent.
            severity = self._normalize_severity(finding.get("severity"))
            weight = {"Info": 10, "Low": 30, "Medium": 55, "High": 80, "Critical": 100}[severity]
            finding["priority_score"] = round(
                weight * (0.5 + 0.5 * float(finding.get("confidence", DEFAULT_CONFIDENCE)))
            )
            finding["priority_band"] = (
                "critical" if finding["priority_score"] >= 85
                else "high" if finding["priority_score"] >= 65
                else "medium" if finding["priority_score"] >= 40
                else "low"
            )

        pipeline = initialize_pipeline(self.results)
        claims = pipeline.setdefault("claims", {})
        claims["evidence_integrity_validation_performed"] = True
        claims["active_verification_performed"] = False

        # Correlation is executed immediately before verification. Update its
        # summary only after the evidence gate has decided what is corroborated.
        pipeline = self.results.get("pipeline", {})
        stages = pipeline.get("stages", {}) if isinstance(pipeline, dict) else {}
        correlation_stage = stages.get("correlation", {}) if isinstance(stages, dict) else {}
        correlation_summary = correlation_stage.get("summary", {}) if isinstance(correlation_stage, dict) else {}
        if isinstance(correlation_summary, dict):
            source_candidates = max(
                0, int(correlation_summary.get("multi_engine_source_candidates", 0) or 0)
            )
            correlation_summary["corroborated_by_multiple_engines"] = counts[
                "cross_engine_corroborated"
            ]
            correlation_summary["multi_source_without_independent_proof"] = max(
                0, source_candidates - counts["cross_engine_corroborated"]
            )

        return {
            "findings_considered": sum(
                1 for item in findings if isinstance(item, dict)
            ),
            **counts,
            "multi_source_without_independent_proof": sum(
                1 for item in findings
                if isinstance(item, dict)
                and item.get("multi_source_corroboration_status") == "unverified_multi_source_claim"
            ),
            "verification_mode": "offline_evidence_integrity",
            "active_verification_performed": False,
            "finding_intelligence": finding_summary,
        }

    def add_vulnerability(
        self, name, severity, description, cwe, remediation, evidence,
        cve=None, confidence=None, source_module=None, source_stage=None,
    ):
        """Publish one stable finding identity and merge independent engine observations.

        Display titles are not identities: two engines describing the same CWE,
        endpoint, method, and input are consolidated into one finding. Different
        methods, parameters, or CWE classes remain distinct.
        """
        finding_name = str(name or "Unclassified finding").strip()[:200]
        if not finding_name:
            finding_name = "Unclassified finding"

        raw_severity = str(severity or "").strip()
        normalized_severity = self._normalize_severity(raw_severity)
        if raw_severity and raw_severity.casefold() not in {
            "critical", "crit", "high", "medium", "moderate", "low",
            "info", "informational", "none",
        }:
            self.logger.warning(
                "Unknown finding severity %r from a module; normalizing to Info.",
                raw_severity,
            )

        cwe_value = str(cwe)[:32] if cwe is not None else None
        normalized_evidence = clean_for_json(evidence if evidence is not None else {})
        if not isinstance(normalized_evidence, dict):
            normalized_evidence = {"raw_evidence": normalized_evidence}

        source_value = str(source_module)[:96] if source_module else None
        stage_value = str(source_stage or "detection").strip().casefold()
        origin_stage = (
            stage_value if stage_value in {"discovery", "detection"} else "detection"
        )
        detection_origin = (
            "passive_discovery_observation"
            if origin_stage == "discovery"
            else "detection_engine"
        )
        identity = build_finding_identity(
            finding_name, cwe_value, normalized_evidence, source_value
        )
        response_reference = build_response_reference(normalized_evidence)
        evidence_location = {
            "endpoint_locator": identity.get("request_locator") or "",
            "source_locator": identity.get("source_locator") or "",
            "method": identity.get("request_method"),
            "parameter": identity.get("parameter") or "",
            "input_location": identity.get("input_location") or "",
        }
        code_reference = normalized_evidence.get("code_reference") or normalized_evidence.get("source_location")
        if isinstance(code_reference, str) and code_reference.strip():
            evidence_location["code_reference"] = redact_sensitive_text(
                code_reference, max_length=256
            )
        line_value = normalized_evidence.get("line")
        try:
            line_number = int(line_value) if line_value is not None else None
        except (TypeError, ValueError, OverflowError):
            line_number = None
        if line_number is not None and 0 < line_number <= 10000000:
            evidence_location["line"] = line_number
        dom_path = (
            normalized_evidence.get("dom_path")
            or normalized_evidence.get("xpath")
            or normalized_evidence.get("selector")
        )
        if isinstance(dom_path, str) and dom_path.strip():
            evidence_location["dom_path"] = redact_sensitive_text(
                dom_path, max_length=500
            )
        confidence_claim, confidence_source = normalize_confidence(confidence)
        evidence_assessment = assess_evidence(normalized_evidence)
        effective_confidence = round(
            min(confidence_claim, evidence_assessment["confidence_cap"]), 2
        )
        review_thresholds = {
            "Critical": 0.70, "High": 0.65, "Medium": 0.55,
            "Low": 0.45, "Info": 0.30,
        }
        needs_review = (
            evidence_assessment["strength"] in {"limited", "insufficient"}
            or effective_confidence < review_thresholds[normalized_severity]
        )
        severity_rank = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        priority_weight = {"Info": 10, "Low": 30, "Medium": 55, "High": 80, "Critical": 100}

        with self.vulnerability_lock:
            # A timed-out module may eventually return from an uninterruptible
            # call after the scheduler has finalized its execution record. Do
            # not let that late worker mutate the durable finding set.
            module_states = getattr(self, "_module_states", {})
            if source_value and module_states.get(source_value) == "timed_out":
                self.logger.warning(
                    "Discarding late finding from timed-out module %s.",
                    source_value,
                )
                return

            vulnerabilities = self.results.setdefault("vulnerabilities", [])
            self.results.setdefault("risk_score", 0)

            for existing in vulnerabilities:
                if not isinstance(existing, dict):
                    continue
                existing_identity = existing.get("identity_key")
                if not existing_identity:
                    legacy_identity = build_finding_identity(
                        existing.get("name"),
                        existing.get("cwe"),
                        existing.get("evidence", {}),
                        existing.get("source_module"),
                    )
                    existing_identity = legacy_identity["identity_key"]
                    existing.update({
                        "identity_version": legacy_identity["identity_version"],
                        "identity_key": existing_identity,
                        "finding_id": legacy_identity["finding_id"],
                        "identity_components": legacy_identity["identity_components"],
                        "asset_locator": legacy_identity["asset_locator"],
                        "request_locator": legacy_identity["request_locator"],
                        "source_locator": legacy_identity["source_locator"],
                        "request_reference": legacy_identity["request_reference"],
                        "request_method": legacy_identity["request_method"],
                        "parameter": legacy_identity["parameter"],
                        "input_location": legacy_identity["input_location"],
                    })

                if existing_identity != identity["identity_key"]:
                    continue

                existing_evidence = existing.get("evidence")
                if not isinstance(existing_evidence, dict):
                    existing_evidence = {}
                merged_evidence = merge_observation(
                    existing_evidence, normalized_evidence
                )
                merged_assessment = assess_evidence(merged_evidence)

                prior_claim = existing.get(
                    "confidence_before_evidence_cap",
                    existing.get("confidence", DEFAULT_CONFIDENCE),
                )
                try:
                    prior_claim = float(prior_claim)
                except (TypeError, ValueError, OverflowError):
                    prior_claim = DEFAULT_CONFIDENCE
                if not math.isfinite(prior_claim) or not 0.0 <= prior_claim <= 1.0:
                    prior_claim = DEFAULT_CONFIDENCE
                if confidence_claim > prior_claim:
                    best_claim = confidence_claim
                    best_source = confidence_source
                else:
                    best_claim = prior_claim
                    best_source = existing.get("confidence_source", confidence_source)

                merged_confidence = round(
                    min(best_claim, merged_assessment["confidence_cap"]), 2
                )
                existing["evidence"] = merged_evidence
                existing["evidence_assessment"] = merged_assessment
                existing["confidence_before_evidence_cap"] = round(best_claim, 2)
                existing["confidence_source"] = best_source
                existing["confidence"] = merged_confidence
                existing["corroboration_count"] = merged_assessment["observation_count"]

                old_severity = self._normalize_severity(existing.get("severity"))
                if severity_rank[normalized_severity] > severity_rank[old_severity]:
                    existing["severity"] = normalized_severity
                    self.results["risk_score"] = max(
                        0,
                        int(self.results.get("risk_score", 0))
                        + SEVERITY_SCORES[normalized_severity]
                        - SEVERITY_SCORES[old_severity],
                    )
                effective_severity = self._normalize_severity(existing.get("severity"))
                existing["cvss_score"] = APPROX_CVSS_SCORES[effective_severity]
                existing["cvss_is_estimate"] = True
                existing["cvss_estimate_method"] = "severity_bucket_not_official_cvss"
                existing["evidence_review_required"] = (
                    merged_assessment["strength"] in {"limited", "insufficient"}
                    or merged_confidence < review_thresholds[effective_severity]
                )
                existing["priority_score"] = round(
                    priority_weight[effective_severity] * (0.5 + 0.5 * merged_confidence)
                )
                existing["priority_band"] = (
                    "critical" if existing["priority_score"] >= 85
                    else "high" if existing["priority_score"] >= 65
                    else "medium" if existing["priority_score"] >= 40
                    else "low"
                )

                aliases = existing.get("aliases", [])
                if not isinstance(aliases, list):
                    aliases = []
                if finding_name != existing.get("name") and finding_name not in aliases:
                    aliases.append(finding_name)
                existing["aliases"] = list(dict.fromkeys(
                    str(item)[:200] for item in aliases if item
                ))[:12]

                prior_sources = existing.get("source_modules", [])
                if not isinstance(prior_sources, list):
                    prior_sources = []
                if existing.get("source_module"):
                    prior_sources.append(existing["source_module"])
                if source_value:
                    prior_sources.append(source_value)
                sources = sorted({
                    str(item).strip()[:96]
                    for item in prior_sources
                    if isinstance(item, str) and item.strip()
                })[:12]
                if sources:
                    existing["source_modules"] = sources
                    existing.setdefault("source_module", sources[0])

                observed_at = datetime.now(timezone.utc).isoformat()
                evidence_ref = build_evidence_reference(
                    existing.get("finding_id") or identity["finding_id"],
                    source_value,
                    identity["evidence_fingerprint"],
                    observed_at,
                    source_stage=origin_stage,
                    request_reference=identity.get("request_reference"),
                    response_reference=response_reference,
                    asset_locator=identity.get("asset_locator"),
                    location=evidence_location,
                )
                evidence_refs = existing.get("evidence_refs", [])
                if not isinstance(evidence_refs, list):
                    evidence_refs = []
                if not any(
                    isinstance(item, dict) and item.get("id") == evidence_ref["id"]
                    for item in evidence_refs
                ):
                    evidence_refs.append(evidence_ref)
                existing["evidence_refs"] = evidence_refs[-20:]
                provenance = existing.get("evidence_provenance", {})
                provenance = provenance if isinstance(provenance, dict) else {}
                observations = provenance.get("observations", [])
                observations = list(observations) if isinstance(observations, list) else []
                observation = {
                    "evidence_reference": evidence_ref["id"],
                    "source_module": source_value or "unknown-engine",
                    "source_stage": origin_stage,
                    "observed_at": observed_at,
                    "asset_locator": identity.get("asset_locator") or "",
                    "request_reference": identity.get("request_reference"),
                    "response_reference": response_reference,
                    "location": evidence_location,
                }
                if not any(
                    isinstance(item, dict)
                    and item.get("evidence_reference") == evidence_ref["id"]
                    for item in observations
                ):
                    observations.append(observation)
                provenance["observations"] = observations[-20:]
                provenance["evidence_refs"] = evidence_refs[-20:]
                existing["evidence_provenance"] = provenance
                origins = existing.get("observation_origins", [])
                if not isinstance(origins, list):
                    origins = []
                origin_record = {
                    "module": source_value or "unknown-engine",
                    "origin": detection_origin,
                }
                if origin_record not in origins:
                    origins.append(origin_record)
                existing["observation_origins"] = origins[-20:]
                origin_kinds = {
                    item.get("origin") for item in origins if isinstance(item, dict)
                }
                existing["detection_origin"] = (
                    "mixed_observation_and_detection"
                    if origin_kinds == {
                        "passive_discovery_observation", "detection_engine"
                    }
                    else detection_origin
                )
                existing["origin_stage"] = (
                    "discovery_and_detection"
                    if len(origin_kinds) > 1
                    else origin_stage
                )
                existing["last_observed_at"] = observed_at
                rebuild_finding_collections(self.results)
                return

            detected_at = datetime.now(timezone.utc).isoformat()
            finding_id = identity["finding_id"]
            evidence_ref = build_evidence_reference(
                finding_id,
                source_value,
                identity["evidence_fingerprint"],
                detected_at,
                source_stage=origin_stage,
                request_reference=identity.get("request_reference"),
                response_reference=response_reference,
                asset_locator=identity.get("asset_locator"),
                location=evidence_location,
            )
            observation_provenance = {
                "evidence_reference": evidence_ref["id"],
                "source_module": source_value or "unknown-engine",
                "source_stage": origin_stage,
                "observed_at": detected_at,
                "asset_locator": identity.get("asset_locator") or "",
                "request_reference": identity.get("request_reference"),
                "response_reference": response_reference,
                "location": evidence_location,
            }
            self.results["vulnerabilities"].append({
                "name": finding_name,
                "severity": normalized_severity,
                "description": str(description or ""),
                "cwe": cwe_value,
                "remediation": str(remediation or ""),
                "evidence": normalized_evidence,
                "cve": str(cve)[:64] if cve is not None else None,
                "identity_version": identity["identity_version"],
                "identity_key": identity["identity_key"],
                "finding_id": finding_id,
                "identity_components": identity["identity_components"],
                "asset_locator": identity["asset_locator"],
                "request_locator": identity["request_locator"],
                "source_locator": identity["source_locator"],
                "request_reference": identity["request_reference"],
                "request_method": identity["request_method"],
                "parameter": identity["parameter"],
                "input_location": identity["input_location"],
                "evidence_fingerprint": identity["evidence_fingerprint"],
                "evidence_refs": [evidence_ref],
                "evidence_provenance": {
                    "observations": [observation_provenance],
                    "evidence_refs": [evidence_ref],
                },
                "confidence": effective_confidence,
                "confidence_before_evidence_cap": round(confidence_claim, 2),
                "confidence_source": confidence_source,
                "evidence_assessment": evidence_assessment,
                "corroboration_count": 1,
                "evidence_review_required": needs_review,
                "priority_score": round(
                    priority_weight[normalized_severity] * (0.5 + 0.5 * effective_confidence)
                ),
                "priority_band": (
                    "critical" if round(priority_weight[normalized_severity] * (0.5 + 0.5 * effective_confidence)) >= 85
                    else "high" if round(priority_weight[normalized_severity] * (0.5 + 0.5 * effective_confidence)) >= 65
                    else "medium" if round(priority_weight[normalized_severity] * (0.5 + 0.5 * effective_confidence)) >= 40
                    else "low"
                ),
                "cvss_score": APPROX_CVSS_SCORES[normalized_severity],
                "cvss_is_estimate": True,
                "cvss_estimate_method": "severity_bucket_not_official_cvss",
                "detected_at": detected_at,
                "last_observed_at": detected_at,
                "source_module": source_value,
                "source_modules": [source_value] if source_value else [],
                "detection_origin": detection_origin,
                "origin_stage": origin_stage,
                "observation_origins": ([{
                    "module": source_value,
                    "origin": detection_origin,
                }] if source_value else []),
            })
            self.results["risk_score"] += SEVERITY_SCORES[normalized_severity]
            rebuild_finding_collections(self.results)

            if redis_client:
                try:
                    redis_client.hincrby(f"scan:{self.scan_id}", "vulnerabilities_found", 1)
                except Exception:
                    self.logger.exception("Unable to update Redis finding counter.")

    @staticmethod
    def _coerce_confidence(confidence, name: str = "") -> float:
        """Compatibility wrapper; confidence is no longer inferred from titles."""
        return normalize_confidence(confidence)[0]

    @staticmethod
    def _estimate_confidence(name: str) -> float:
        """Conservative fallback retained for callers of the previous API."""
        return normalize_confidence(None)[0]

    def _update_progress(self, progress: int, message: str):
        if not redis_client:
            return
        try:
            pipe = redis_client.pipeline()
            if progress > -1:
                pipe.hset(f"scan:{self.scan_id}", "progress", min(max(progress, 0), 100))
            log_msg = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
            pipe.rpush(f"scan_log:{self.scan_id}", log_msg)
            pipe.ltrim(f"scan_log:{self.scan_id}", -200, -1)
            pipe.execute()
        except Exception:
            self.logger.exception("Unable to publish scan progress.")

    def shutdown_selenium_driver(self):
        with self._driver_lock:
            if self._selenium_driver:
                try:
                    self._selenium_driver.quit()
                except Exception:
                    self.logger.exception("Unable to close Selenium driver cleanly.")
                self._selenium_driver = None

            if self._browser_proxy is not None:
                try:
                    self._browser_proxy.close()
                except Exception:
                    self.logger.exception("Unable to stop the scoped browser proxy cleanly.")
                self._browser_proxy = None

    def _set_authentication_context_record(
        self, name: str, state: str, source: str, explicitly_confirmed: bool = False,
    ) -> None:
        """Update safe authentication metadata without retaining session material."""
        allowed_states = {
            "authenticated", "unauthenticated", "unknown",
            "authentication_configured_unverified",
            "authentication_attempted_unverified",
        }
        safe_state = state if state in allowed_states else "unknown"
        records = self.context.get_shared_data("authentication_contexts", [])
        records = [item for item in records if isinstance(item, dict)] if isinstance(records, list) else []
        records = [item for item in records if item.get("name") != name]
        records.append({
            "name": name if name in {"primary", "secondary"} else "primary",
            "state": safe_state,
            "source": str(source or "scan_configuration")[:48],
            "explicitly_confirmed": bool(explicitly_confirmed and safe_state == "authenticated"),
        })
        self.context.set_shared_data("authentication_contexts", records[:12])

    def _perform_automated_logins(self):
        """تسجيل الدخول للمستخدم والضحية لتفعيل فحص IDOR."""
        u1, p1 = self.options.get('username_value'), self.options.get('password_value')
        if u1 and p1:
            cookies = self._execute_selenium_login(u1, p1)
            if cookies:
                self.options['cookies'] = cookies
                if self._authentication_context_state != "authenticated":
                    self._authentication_context_state = "authentication_attempted_unverified"
                    self._set_authentication_context_record(
                        "primary", self._authentication_context_state,
                        "automated_login",
                    )
                for c in cookies: self.session.cookies.set(c['name'], c['value'], domain=c.get('domain'))

        u2, p2 = self.options.get('username_value_2'), self.options.get('password_value_2')
        if u2 and p2:
            victim_cookies = self._execute_selenium_login(u2, p2)
            self.options['victim_cookies'] = victim_cookies
            self._set_authentication_context_record(
                "secondary",
                "authentication_attempted_unverified",
                "secondary_automated_login",
            )

    def _execute_selenium_login(self, username, password) -> List[Dict]:
        """دالة تسجيل دخول احترافية عبر Selenium."""
        login_url = self.options.get('login_url')
        u_sel = self.options.get('username_field')
        p_sel = self.options.get('password_field')
        btn_sel = self.options.get('submit_button')

        if not all([login_url, u_sel, p_sel, btn_sel]): return []

        driver = self.selenium_driver  # استخدام الـ Lazy Loader
        if not driver: return []

        try:
            driver.get(login_url)
            time.sleep(2)
            driver.find_element("css selector", u_sel).send_keys(username)
            driver.find_element("css selector", p_sel).send_keys(password)
            driver.find_element("css selector", btn_sel).click()
            time.sleep(4)
            return driver.get_cookies()
        except:
            return []

    def _initialize_results(self) -> dict:
        return {
            "scan_id": self.scan_id, "target": self.target_url,
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "vulnerabilities": [],
            "discovery_observations": [],
            "candidate_findings": [],
            "verified_findings": [],
            "request_test_observations": [],
            "risk_score": 0,
            "scan_stats": {
                "start_time": time.time(),
                "requests_made": 0,
                "requests_blocked": 0,
                "errors_encountered": 0,
                "network_operations": 0,
                "network_operations_by_type": {},
                "max_network_operations": self._max_network_operations,
                "max_duration_seconds": self._max_duration_seconds,
            },
            "context": {"urls_found": set(), "forms_found": [], "technologies": {}, "interesting_paths": set()}
        }

    def load_payloads(self) -> dict:
        try:
            with open(PAYLOADS_FILE, 'r', encoding="utf-8") as f:
                return json.load(f)
        except:
            return {}
