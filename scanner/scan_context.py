"""Thread-safe shared context exposed to scanner modules.

The scan context is the stable boundary between modules and the orchestration
engine. Shared values remain JSON-friendly where possible and mutations are
serialized through the scanner's existing lock.
"""
from __future__ import annotations

from copy import deepcopy
from threading import RLock
from typing import TYPE_CHECKING, Any, Dict, List, Optional

import requests

if TYPE_CHECKING:
    from .scanner_core import EthicalSecurityScannerV7
    from .base_module import OOBInteractionManager
    from redis import Redis


class ScanContext:
    """Narrow module-facing façade over a single scan's runtime state."""

    def __init__(
        self,
        scanner_instance: "EthicalSecurityScannerV7",
        module_name: Optional[str] = None,
    ):
        self._scanner = scanner_instance
        self.module_name = (
            str(module_name).strip()[:96]
            if isinstance(module_name, str) and module_name.strip()
            else None
        )
        results = self._scanner.results
        self.shared_data: Dict[str, Any] = results.setdefault("context", {})
        # Use the existing orchestration lock when available. A local lock keeps
        # isolated unit fixtures and partially constructed contexts safe.
        self._shared_lock = getattr(
            self._scanner, "vulnerability_lock", None
        ) or RLock()

    def for_module(self, module_name: str) -> "ScanContext":
        """Create a module-scoped facade sharing the same scan runtime and lock.

        The facade carries immutable engine identity so findings can be traced
        back to the module that emitted them, even when modules execute in
        parallel. Shared discovery state remains common to the scan.
        """
        return ScanContext(self._scanner, module_name=module_name)

    @property
    def target_url(self) -> str:
        return self._scanner.target_url

    @property
    def domain(self) -> str:
        return self._scanner.domain

    @property
    def payloads(self) -> Dict[str, List[str]]:
        return self._scanner.payloads

    @property
    def selenium_driver(self) -> Optional[Any]:
        return self._scanner.selenium_driver

    @property
    def oob_manager(self) -> Optional["OOBInteractionManager"]:
        return self._scanner.oob_manager

    @property
    def options(self) -> Dict[str, Any]:
        # Callers may change their copy without mutating the active scan policy.
        return deepcopy(self._scanner.options)

    @property
    def vulnerabilities(self) -> List[dict]:
        return self._scanner.results.get("vulnerabilities", [])

    @property
    def is_in_scope(self):
        return self._scanner._is_in_scope

    @property
    def port_scan_ports(self) -> tuple[int, ...]:
        return self._scanner.network_policy.port_scan_ports

    def resolve_outbound_endpoint(
        self, host: str, port: int, scheme: str = "https", purpose: str = "http"
    ):
        return self._scanner.resolve_outbound_endpoint(host, port, scheme, purpose)

    def consume_network_operation(self, operation_type: str = "module_network") -> bool:
        return self._scanner.consume_network_operation(operation_type)

    @property
    def remaining_scan_seconds(self) -> float:
        return self._scanner.remaining_scan_seconds()

    def create_scoped_session(self) -> requests.Session:
        return self._scanner.create_scoped_session()

    def make_scoped_session_request(
        self, session: requests.Session, method: str, url: str, **kwargs
    ) -> Optional[requests.Response]:
        return self._scanner.make_scoped_session_request(session, method, url, **kwargs)

    def make_request(self, *args, **kwargs) -> Optional[requests.Response]:
        return self._scanner.make_request(*args, **kwargs)

    @property
    def browser_replay_forms(self) -> list:
        return self._scanner.get_browser_replay_forms()

    def add_browser_replay_form(self, form: dict) -> bool:
        return self._scanner.add_browser_replay_form(form)

    def clear_browser_replay_forms(self):
        self._scanner.clear_browser_replay_forms()

    def add_vulnerability(self, *args, **kwargs):
        """Publish a finding with this module's provenance attached."""
        if self.module_name:
            kwargs.setdefault("source_module", self.module_name)
        return self._scanner.add_vulnerability(*args, **kwargs)

    def update_progress(self, message: str, progress: int = -1):
        self._scanner._update_progress(progress, message)

    def get_shared_data(self, key: str, default: Any = None) -> Any:
        """Return the shared value using the legacy live-reference contract.

        Several discovery modules intentionally mutate a returned set/list and
        later publish it through the same context. Returning a copy here would
        silently discard those updates. Use snapshot_shared_data() for isolated
        read-only analysis, and prefer merge_discovery_results() for concurrent
        discovery writes.
        """
        with self._shared_lock:
            return self.shared_data.get(key, default)

    def snapshot_shared_data(self, key: str, default: Any = None) -> Any:
        """Return a detached snapshot for read-only processing."""
        with self._shared_lock:
            value = self.shared_data.get(key, default)
            try:
                return deepcopy(value)
            except Exception:
                return value

    def set_shared_data(self, key: str, value: Any):
        with self._shared_lock:
            self.shared_data[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        """Atomically merge discovered URLs/forms and deduplicate stable records."""
        with self._shared_lock:
            if urls:
                current_urls = self.shared_data.setdefault("urls_found", set())
                if not isinstance(current_urls, set):
                    current_urls = set(current_urls or [])
                current_urls.update(urls)
                self.shared_data["urls_found"] = current_urls

            if forms:
                current_forms = self.shared_data.setdefault("forms_found", [])
                if not isinstance(current_forms, list):
                    current_forms = list(current_forms or [])
                existing = {self._stable_marker(item) for item in current_forms}
                for form in forms:
                    marker = self._stable_marker(form)
                    if marker not in existing:
                        current_forms.append(form)
                        existing.add(marker)
                self.shared_data["forms_found"] = current_forms

    @staticmethod
    def _stable_marker(value: Any) -> str:
        """Prefer canonical JSON over repr so dict insertion order is irrelevant."""
        import json

        try:
            return json.dumps(
                value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                default=lambda item: sorted(item) if isinstance(item, set) else str(item),
            )
        except (TypeError, ValueError):
            return repr(value)

    def get_redis_client(self) -> Optional["Redis"]:
        return getattr(self._scanner, "redis_client", None)
