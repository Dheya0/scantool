"""Thread-safe shared context exposed to scanner modules.

The scan context is the stable boundary between modules and the orchestration
engine. Shared values remain JSON-friendly where possible and mutations are
serialized through the scanner's existing lock.
"""
from __future__ import annotations

from copy import deepcopy
from threading import RLock
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

if TYPE_CHECKING:
    from .scanner_core import EthicalSecurityScannerV7
    from .base_module import OOBInteractionManager
    from redis import Redis


_DISCOVERY_URL_KEYS = frozenset({
    "urls_found", "js_endpoints", "apis_found", "asset_references",
    "interesting_paths", "discovered_urls", "sitemap_urls", "sitemap_discovered_urls",
})


class _ScopedURLSet(set):
    """Set-compatible discovery collection that gates every inserted URL."""

    def __init__(self, context, values=()):
        self._context = context
        super().__init__()
        self.update(values or ())

    def add(self, value):
        safe = self._context.normalize_discovery_url(value)
        if safe:
            super().add(safe)

    def update(self, *iterables):
        for values in iterables:
            if values is None:
                continue
            for value in values:
                self.add(value)

    def __ior__(self, values):
        self.update(values)
        return self

    def symmetric_difference_update(self, values):
        safe_values = {
            safe for value in (values or ())
            if (safe := self._context.normalize_discovery_url(value))
        }
        super().symmetric_difference_update(safe_values)

    def __deepcopy__(self, memo):
        return set(self)


class _ScopedFormList(list):
    """List-compatible form inventory without raw values or out-of-scope actions."""

    def __init__(self, context, values=()):
        self._context = context
        super().__init__()
        self.extend(values or ())

    def _clean(self, form):
        if not isinstance(form, dict):
            return None
        # Keep only metadata required by downstream assessment engines. Free-form
        # source strings and arbitrary fields can contain raw query tokens or values.
        record = {
            key: value for key, value in form.items()
            if key in {
                "url", "action", "page_url", "method", "inputs",
                "content_type", "body_content_type", "body_template",
                "operation_id", "operation_type", "read_only",
            }
        }
        url_key = next((key for key in ("url", "action", "page_url") if record.get(key)), None)
        if not url_key:
            return None
        safe_url = self._context.normalize_discovery_url(record.get(url_key))
        if not safe_url:
            return None
        record[url_key] = safe_url
        for key in ("url", "action", "page_url"):
            if key in record and key != url_key:
                normalized = self._context.normalize_discovery_url(record.get(key))
                if not normalized:
                    record.pop(key, None)
                else:
                    record[key] = normalized

        safe_inputs = []
        raw_inputs = record.get("inputs", [])
        if isinstance(raw_inputs, list):
            for item in raw_inputs[:150]:
                if not isinstance(item, dict):
                    continue
                # Values/defaults/placeholders may contain credentials or PII.
                safe_inputs.append({
                    key: str(item[key])[:160]
                    for key in ("name", "type", "id", "class", "in", "autocomplete", "required")
                    if item.get(key) is not None
                })
        record["inputs"] = safe_inputs

        def clean_template(value, depth=0):
            if depth > 6:
                return None
            if isinstance(value, dict):
                cleaned = {}
                sensitive = {
                    "password", "passwd", "token", "accesstoken", "refreshtoken",
                    "secret", "apikey", "authorization", "cookie", "session",
                    "sessionid", "csrf", "csrftoken", "otp", "totp", "mfa",
                    "email", "phone", "address", "ssn", "signature", "credential",
                }
                for key, child in list(value.items())[:100]:
                    normalized = "".join(char for char in str(key).casefold() if char.isalnum())
                    if normalized in sensitive or normalized.endswith(("token", "secret", "password", "apikey")):
                        continue
                    looks_like_url = (
                        isinstance(child, str)
                        and child.strip().startswith(("http://", "https://", "//"))
                    )
                    is_url_field = (
                        normalized in {"url", "uri", "href", "endpoint", "redirecturl", "callbackurl"}
                        or normalized.endswith(("_url", "_uri"))
                    )
                    if looks_like_url or is_url_field:
                        safe_url = (
                            self._context.normalize_discovery_url(child)
                            if isinstance(child, str) else None
                        )
                        if safe_url:
                            cleaned[str(key)[:120]] = safe_url
                        continue
                    cleaned[str(key)[:120]] = clean_template(child, depth + 1)
                return cleaned
            if isinstance(value, list):
                return [clean_template(item, depth + 1) for item in value[:100]]
            if isinstance(value, str):
                return value[:2000]
            if isinstance(value, (int, float, bool)) or value is None:
                return value
            return None

        if "body_template" in record:
            record["body_template"] = clean_template(record["body_template"])
        return record

    def append(self, form):
        safe = self._clean(form)
        if safe is not None:
            super().append(safe)

    def extend(self, forms):
        for form in forms or ():
            self.append(form)

    def insert(self, index, form):
        safe = self._clean(form)
        if safe is not None:
            super().insert(index, safe)

    def __iadd__(self, forms):
        self.extend(forms)
        return self

    def __deepcopy__(self, memo):
        return [dict(item) for item in self]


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

    def normalize_discovery_url(self, url: str, base_url: str | None = None) -> str | None:
        """Apply the central scope and secret-redaction gate before URL sharing."""
        policy = getattr(self._scanner, "network_policy", None)
        sanitizer = getattr(policy, "sanitize_discovery_url", None)
        if callable(sanitizer):
            return sanitizer(url, base_url or getattr(self._scanner, "target_url", None))

        # Lightweight fallback is only for isolated legacy fixtures. Production
        # scanners always have NetworkScopePolicy and take the strict path above.
        if not isinstance(url, str) or not url or len(url) > 4096:
            return None
        value = url.strip()
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            return None
        try:
            target = base_url or getattr(self._scanner, "target_url", "")
            scope_check = getattr(self._scanner, "_is_in_scope", None)
            absolute = urljoin(target, value) if target else value
            parsed = urlsplit(absolute)
            if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                if parsed.username is not None or parsed.password is not None:
                    return None
                if callable(scope_check) and not scope_check(absolute):
                    return None
                # Without a production policy, accept only query-free fixture URLs.
                if parsed.query:
                    return None
                return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", ""))
            if parsed.scheme or parsed.netloc:
                return None
            # Unit fixtures without a scanner target historically use opaque URL
            # tokens and relative form actions; they cannot be used by production scans.
            if not target and not callable(scope_check):
                return value
            return absolute if callable(scope_check) and scope_check(absolute) else None
        except (TypeError, ValueError):
            return None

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
        """Return a live value while enforcing scope on shared discovery collections."""
        with self._shared_lock:
            value = self.shared_data.get(key, default)
            if key in _DISCOVERY_URL_KEYS:
                if not isinstance(value, _ScopedURLSet) or value._context is not self:
                    value = _ScopedURLSet(self, value or ())
                    self.shared_data[key] = value
            elif key == "forms_found":
                if not isinstance(value, _ScopedFormList) or value._context is not self:
                    value = _ScopedFormList(self, value or ())
                    self.shared_data[key] = value
            return value

    def snapshot_shared_data(self, key: str, default: Any = None) -> Any:
        """Return a detached snapshot for read-only processing."""
        with self._shared_lock:
            value = self.shared_data.get(key, default)
            try:
                return deepcopy(value)
            except Exception:
                return value

    def set_shared_data(self, key: str, value: Any):
        if key in _DISCOVERY_URL_KEYS:
            value = _ScopedURLSet(self, value or ())
        elif key == "forms_found":
            value = _ScopedFormList(self, value or ())
        with self._shared_lock:
            self.shared_data[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        """Atomically merge discovered URLs/forms and deduplicate stable records."""
        with self._shared_lock:
            if urls:
                current_urls = self.shared_data.get("urls_found")
                if not isinstance(current_urls, _ScopedURLSet) or current_urls._context is not self:
                    current_urls = _ScopedURLSet(self, current_urls or ())
                current_urls.update(urls)
                self.shared_data["urls_found"] = current_urls

            if forms:
                current_forms = self.shared_data.get("forms_found")
                if not isinstance(current_forms, _ScopedFormList) or current_forms._context is not self:
                    current_forms = _ScopedFormList(self, current_forms or ())
                existing = {self._stable_marker(item) for item in current_forms}
                for form in forms:
                    safe_form = current_forms._clean(form)
                    if safe_form is None:
                        continue
                    marker = self._stable_marker(safe_form)
                    if marker not in existing:
                        current_forms.append(safe_form)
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
