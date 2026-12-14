"""Thread-safe shared context exposed to scanner modules.

The scan context is the stable boundary between modules and the orchestration
engine. Shared values remain JSON-friendly where possible and mutations are
serialized through the scanner's existing lock.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
from threading import RLock
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit
import re

import requests

if TYPE_CHECKING:
    from .scanner_core import EthicalSecurityScannerV7
    from .base_module import OOBInteractionManager
    from redis import Redis


_DISCOVERY_URL_KEYS = frozenset({
    "urls_found", "js_endpoints", "apis_found", "asset_references",
    "interesting_paths", "discovered_urls", "sitemap_urls", "sitemap_discovered_urls",
    "page_inventory", "sitemap_documents_processed", "robots_sitemap_urls",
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
                "url", "action", "page_url", "document_url", "method", "inputs",
                "content_type", "body_content_type", "body_template",
                "operation_id", "operation_type", "operation_tags", "read_only",
                "source", "deprecated", "api_contract",
            }
        }
        url_key = next((key for key in ("url", "action", "page_url") if record.get(key)), None)
        if not url_key:
            return None
        safe_url = self._context.normalize_discovery_url(record.get(url_key))
        if not safe_url:
            return None
        record[url_key] = safe_url
        for key in ("url", "action", "page_url", "document_url"):
            if key in record and key != url_key:
                normalized = self._context.normalize_discovery_url(record.get(key))
                if not normalized:
                    record.pop(key, None)
                else:
                    record[key] = normalized

        def clean_contract_schema(schema, depth=0):
            if depth > 5 or not isinstance(schema, dict):
                return {}
            output = {}
            schema_type = schema.get("type")
            allowed_types = {"object", "array", "string", "integer", "number", "boolean", "null"}
            if isinstance(schema_type, str) and schema_type in allowed_types:
                output["type"] = schema_type
            elif isinstance(schema_type, list):
                values = [value for value in schema_type[:6] if isinstance(value, str) and value in allowed_types]
                if values:
                    output["type"] = values
            for key in (
                "format", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
                "multipleOf", "minLength", "maxLength", "pattern", "minItems",
                "maxItems", "uniqueItems", "minProperties", "maxProperties",
                "nullable", "readOnly", "writeOnly", "additionalProperties",
            ):
                value = schema.get(key)
                if value is None:
                    continue
                if key == "pattern":
                    if isinstance(value, str) and len(value) <= 160:
                        output[key] = value
                elif key == "format":
                    if isinstance(value, str):
                        output[key] = re.sub(r"[^A-Za-z0-9_.-]", "", value)[:48]
                elif key == "additionalProperties":
                    if isinstance(value, bool):
                        output[key] = value
                    elif isinstance(value, dict):
                        output[key] = clean_contract_schema(value, depth + 1)
                elif isinstance(value, bool):
                    output[key] = value
                elif isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) < 10**12:
                    output[key] = value
            if isinstance(schema.get("enum_count"), int):
                output["enum_count"] = max(0, min(100, schema["enum_count"]))
            enum_hashes = schema.get("enum_value_sha256")
            if isinstance(enum_hashes, list):
                output["enum_value_sha256"] = [
                    value.lower() for value in enum_hashes[:50]
                    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value)
                ]
            required = schema.get("required")
            if isinstance(required, list):
                output["required"] = [
                    str(name)[:80] for name in required[:50]
                    if isinstance(name, str) and name
                    and not re.search(
                        r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                        name,
                    )
                ]
            properties = schema.get("properties")
            if isinstance(properties, dict):
                safe_properties = {}
                for name, child in list(properties.items())[:50]:
                    if (
                        not isinstance(name, str) or not name
                        or re.search(
                            r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                            name,
                        )
                        or not isinstance(child, dict)
                    ):
                        continue
                    safe_properties[name[:80]] = clean_contract_schema(child, depth + 1)
                if safe_properties:
                    output["properties"] = safe_properties
            if isinstance(schema.get("items"), dict):
                output["items"] = clean_contract_schema(schema["items"], depth + 1)
            for key in ("oneOf", "anyOf", "allOf"):
                branches = schema.get(key)
                if isinstance(branches, list):
                    output[key] = [
                        clean_contract_schema(item, depth + 1)
                        for item in branches[:8] if isinstance(item, dict)
                    ]
            return output

        def clean_api_contract(contract):
            if not isinstance(contract, dict) or contract.get("kind") != "openapi":
                return None
            output = {
                "kind": "openapi",
                "version": str(contract.get("version") or "unknown")[:24],
                "method": str(contract.get("method") or "GET").upper()[:12],
                "path_template": str(contract.get("path_template") or "")[:500],
                "operation_id": str(contract.get("operation_id") or "")[:120],
                "security_required": bool(contract.get("security_required")),
                "read_only": bool(contract.get("read_only")),
            }
            document_url = self._context.normalize_discovery_url(contract.get("document_url"))
            if document_url:
                output["document_url"] = document_url
            output["security_schemes"] = [
                str(name)[:100] for name in (contract.get("security_schemes", []) or [])[:20]
                if isinstance(name, str) and name
                and not re.search(r"(?i)(password|token|secret|credential|email|phone)", name)
            ]
            output["security_types"] = [
                str(value)[:40] for value in (contract.get("security_types", []) or [])[:10]
                if isinstance(value, str) and value
            ]
            parameters = []
            for item in (contract.get("parameters", []) or [])[:100]:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "")[:80]
                location = str(item.get("in") or "")[:16].casefold()
                if not name or location not in {"query", "path", "header", "cookie", "body"} or re.search(
                    r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                    name,
                ):
                    continue
                parameters.append({
                    "name": name,
                    "in": location,
                    "required": bool(item.get("required")),
                    "schema": clean_contract_schema(item.get("schema", {})),
                })
            output["parameters"] = parameters
            request_body = contract.get("request_body", {})
            request_content = []
            if isinstance(request_body, dict):
                for media in (request_body.get("content", []) or [])[:12]:
                    if not isinstance(media, dict):
                        continue
                    request_content.append({
                        "content_type": str(media.get("content_type") or "")[:100],
                        "schema": clean_contract_schema(media.get("schema", {})),
                    })
            output["request_body"] = {
                "required": bool(request_body.get("required")) if isinstance(request_body, dict) else False,
                "content": request_content,
            }
            responses = {}
            raw_responses = contract.get("responses", {})
            if isinstance(raw_responses, dict):
                for status, response in list(raw_responses.items())[:20]:
                    if not isinstance(response, dict):
                        continue
                    media_records = []
                    for media in (response.get("content", []) or [])[:12]:
                        if not isinstance(media, dict):
                            continue
                        media_records.append({
                            "content_type": str(media.get("content_type") or "")[:100],
                            "schema": clean_contract_schema(media.get("schema", {})),
                        })
                    responses[str(status)[:16]] = {"content": media_records}
            output["responses"] = responses
            return output

        safe_inputs = []
        raw_inputs = record.get("inputs", [])
        if isinstance(raw_inputs, list):
            for item in raw_inputs[:150]:
                if not isinstance(item, dict):
                    continue
                # Values/defaults/placeholders may contain credentials or PII.
                safe_item = {
                    key: str(item[key])[:160]
                    for key in (
                        "name", "type", "id", "class", "in", "autocomplete",
                        "format", "style",
                    )
                    if item.get(key) is not None
                }
                for key in ("required", "deprecated", "allowReserved", "explode"):
                    if isinstance(item.get(key), (bool, int)) and not isinstance(item.get(key), str):
                        safe_item[key] = item[key]
                    elif isinstance(item.get(key), str):
                        safe_item[key] = item[key][:24]
                raw_path = item.get("json_path")
                if isinstance(raw_path, list) and 0 < len(raw_path) <= 16:
                    path_parts = []
                    for part in raw_path:
                        if isinstance(part, bool) or not isinstance(part, (str, int)):
                            path_parts = []
                            break
                        part_text = str(part)
                        if (
                            not part_text or len(part_text) > 100
                            or re.search(
                                r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                                part_text,
                            )
                        ):
                            path_parts = []
                            break
                        path_parts.append(part)
                    if path_parts:
                        safe_item["json_path"] = path_parts
                if isinstance(item.get("schema"), dict):
                    safe_schema = clean_contract_schema(item.get("schema"))
                    if safe_schema:
                        safe_item["schema"] = safe_schema
                safe_inputs.append(safe_item)
        record["inputs"] = safe_inputs
        if "source" in record:
            source = str(record.get("source") or "").strip().casefold()
            if source in {
                "html_form", "openapi", "browser_network", "api_discovery",
                "javascript", "graphql", "soap_contract", "discovery",
            }:
                record["source"] = source
            else:
                # Do not retain free-form producer metadata; it can embed source URLs.
                record.pop("source", None)
        if "operation_tags" in record:
            record["operation_tags"] = [
                str(tag)[:80] for tag in record["operation_tags"][:20]
                if isinstance(tag, str) and tag.strip()
                and not re.search(r"(?i)(password|token|secret|email|phone|credential)", tag)
            ] if isinstance(record["operation_tags"], list) else []
        if "operation_id" in record:
            operation_id = str(record["operation_id"] or "")[:120]
            record["operation_id"] = (
                operation_id if operation_id and not re.search(
                    r"(?i)(password|token|secret|email|phone|credential)", operation_id
                ) else ""
            )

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
        if "api_contract" in record:
            safe_contract = clean_api_contract(record.get("api_contract"))
            if safe_contract:
                record["api_contract"] = safe_contract
            else:
                record.pop("api_contract", None)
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
        origin_stage: str = "detection",
    ):
        self._scanner = scanner_instance
        self.module_name = (
            str(module_name).strip()[:96]
            if isinstance(module_name, str) and module_name.strip()
            else None
        )
        stage = str(origin_stage or "detection").casefold()
        self.origin_stage = stage if stage in {"discovery", "detection"} else "detection"
        results = self._scanner.results
        self.shared_data: Dict[str, Any] = results.setdefault("context", {})
        self._shared_lock = getattr(
            self._scanner, "vulnerability_lock", None
        ) or RLock()

    def for_module(
        self, module_name: str, origin_stage: Optional[str] = None
    ) -> "ScanContext":
        """Create an identity- and phase-scoped view of the shared scan runtime."""
        return ScanContext(
            self._scanner,
            module_name=module_name,
            origin_stage=origin_stage or self.origin_stage,
        )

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

    def is_request_permitted(
        self,
        method: str,
        url: str,
        request_kwargs: Optional[dict] = None,
        *,
        passive_discovery: bool = False,
        assessment_read_only: bool = False,
        assessment_probe_kind: str | None = None,
        assessment_oast_host: str | None = None,
        assessment_read_only_explicit: bool = False,
    ) -> bool:
        """Apply the scanner's central request policy before a non-Requests transport sends traffic."""
        return self._scanner._safe_request_permitted(
            method,
            url,
            dict(request_kwargs or {}),
            assessment_read_only=assessment_read_only,
            assessment_probe_kind=assessment_probe_kind,
            assessment_oast_host=assessment_oast_host,
            assessment_read_only_explicit=assessment_read_only_explicit,
            passive_discovery=passive_discovery,
        )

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
        kwargs.setdefault("source_stage", self.origin_stage)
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

        # Persist bounded engine summaries into the scan result, not raw
        # browser frames, RPC payloads, or transient request/response values.
        if key in {
            "api_security_summary",
            "protocol_security_summary",
            "websocket_frame_capture_summary",
            "browser_workflow_summary",
        }:
            scanner = getattr(self, "_scanner", None)
            results = getattr(scanner, "results", None)
            if isinstance(results, dict):
                try:
                    summary = deepcopy(value)
                    with getattr(scanner, "vulnerability_lock", self._shared_lock):
                        results[key] = summary
                except Exception:
                    pass

    def merge_javascript_analysis(self, analysis: dict):
        """Merge safe JS structure and its originating pages into the scan graph."""
        if not isinstance(analysis, dict):
            return
        script_url = self.normalize_discovery_url(analysis.get("script_url"))
        if not script_url:
            return
        script_kind = str(analysis.get("script_kind") or "external").casefold()
        if script_kind not in {"external", "inline"}:
            script_kind = "external"
        digest = str(analysis.get("content_sha256") or "")[:64]
        if digest and not re.fullmatch(r"[a-f0-9]{64}", digest):
            digest = ""
        pages = set()
        page_url = self.normalize_discovery_url(analysis.get("page_url"))
        if page_url:
            pages.add(page_url)
        raw_pages = analysis.get("pages", [])
        if isinstance(raw_pages, (list, tuple, set)):
            for candidate in list(raw_pages)[:100]:
                safe = self.normalize_discovery_url(candidate)
                if safe:
                    pages.add(safe)

        endpoints = {}
        raw_endpoints = analysis.get("endpoints", [])
        if isinstance(raw_endpoints, list):
            for item in raw_endpoints[:300]:
                if not isinstance(item, dict):
                    continue
                endpoint_url = self.normalize_discovery_url(item.get("url"), script_url)
                if not endpoint_url:
                    continue
                method = str(item.get("method") or "GET").upper()
                if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                    method = "GET"
                protocol = str(item.get("protocol") or "http_api").casefold()
                if protocol not in {"http_api", "websocket", "eventsource"}:
                    protocol = "http_api"
                parameters = []
                raw_parameters = item.get("parameters", [])
                if isinstance(raw_parameters, list):
                    for parameter in raw_parameters[:80]:
                        if not isinstance(parameter, dict):
                            continue
                        name = str(parameter.get("name") or "").strip()[:80]
                        location = str(parameter.get("location") or "query").casefold()
                        if (
                            not name or re.search(
                                r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                                name,
                            )
                            or location not in {"path", "query", "body", "header", "cookie"}
                        ):
                            continue
                        parameters.append({
                            "name": name,
                            "location": location,
                            "type": str(parameter.get("type") or "string")[:32],
                        })
                identity = f"{endpoint_url}|{method}|{protocol}"
                endpoints[identity] = {
                    "url": endpoint_url,
                    "method": method,
                    "protocol": protocol,
                    "parameters": parameters[:80],
                    "evidence": str(item.get("evidence") or "javascript_network_call")[:48],
                }
        imports = set()
        raw_imports = analysis.get("imports", [])
        if isinstance(raw_imports, (list, tuple, set)):
            for item in list(raw_imports)[:160]:
                safe = self.normalize_discovery_url(item, script_url)
                if safe:
                    imports.add(safe)
        source_map_url = self.normalize_discovery_url(
            analysis.get("source_map_url"), script_url
        ) if analysis.get("source_map_url") else None

        inventory_key = (
            script_url if script_kind == "external" else f"{script_url}|inline"
        )
        with self._shared_lock:
            inventory = self.shared_data.get("javascript_asset_inventory", {})
            if not isinstance(inventory, dict):
                inventory = {}
            current = inventory.get(inventory_key, {})
            if not isinstance(current, dict):
                current = {}
            merged_pages = set(current.get("pages", []))
            merged_pages.update(pages)
            merged_endpoints = {
                f"{item.get('url')}|{item.get('method')}|{item.get('protocol')}": item
                for item in current.get("endpoints", []) if isinstance(item, dict)
            }
            merged_endpoints.update(endpoints)
            merged_imports = set(current.get("imports", []))
            merged_imports.update(imports)
            inventory[inventory_key] = {
                "script_url": script_url,
                "script_kind": script_kind,
                "content_sha256": digest or str(current.get("content_sha256") or ""),
                "pages": sorted(merged_pages)[:100],
                "endpoints": list(merged_endpoints.values())[:300],
                "imports": sorted(merged_imports)[:160],
                "source_map_url": source_map_url or current.get("source_map_url"),
                "bytes_analyzed": min(
                    1024 * 1024,
                    max(int(current.get("bytes_analyzed", 0) or 0),
                        int(analysis.get("bytes_analyzed", 0) or 0)),
                ),
            }
            # Bound the inventory deterministically; current page/script observations
            # are kept by insertion order and old excess entries are dropped.
            if len(inventory) > 500:
                inventory = dict(list(inventory.items())[-500:])
            self.shared_data["javascript_asset_inventory"] = inventory

            page_inventory = self.shared_data.get("page_inventory")
            if not isinstance(page_inventory, _ScopedURLSet) or page_inventory._context is not self:
                page_inventory = _ScopedURLSet(self, page_inventory or ())
            page_inventory.update(merged_pages)
            self.shared_data["page_inventory"] = page_inventory

            relationships = self.shared_data.get("page_script_relationships", [])
            if not isinstance(relationships, list):
                relationships = []
            existing = {
                (item.get("page_url"), item.get("script_url"))
                for item in relationships if isinstance(item, dict)
            }
            for page in merged_pages:
                if (page, script_url) not in existing:
                    relationships.append({
                        "page_url": page, "script_url": script_url,
                        "relationship": "loads_script",
                    })
                    existing.add((page, script_url))
            self.shared_data["page_script_relationships"] = relationships[-2000:]

        # Promote statically observed network calls to typed API route
        # metadata so adaptive input analysis can consume safe parameter names.
        javascript_routes = []
        javascript_forms = []
        for endpoint in endpoints.values():
            if endpoint.get("protocol") not in {"http_api", "eventsource"}:
                continue
            method = str(endpoint.get("method") or "GET").upper()
            identity = f"{endpoint['url']}|{method}|{endpoint.get('protocol')}"
            operation_id = "js_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
            parameters = [
                {
                    "name": item.get("name", ""),
                    "in": item.get("location", "query"),
                    "type": item.get("type", "string"),
                    "required": False,
                }
                for item in endpoint.get("parameters", [])
                if isinstance(item, dict)
            ]
            javascript_routes.append({
                "url": endpoint["url"],
                "method": method,
                "operation_id": operation_id,
                "operation_type": "javascript_observed_call",
                "tags": ["javascript"],
                "parameters": parameters,
                "source": "javascript",
                "read_only": method in {"GET", "HEAD", "OPTIONS"},
            })
            for page in sorted(pages)[:100]:
                javascript_forms.append({
                    "url": endpoint["url"],
                    "page_url": page,
                    "method": method.lower(),
                    "source": "javascript",
                    "operation_id": operation_id,
                    "inputs": parameters,
                })
        if javascript_routes:
            self.merge_api_route_inventory(javascript_routes)
        if javascript_forms:
            self.merge_discovery_results(forms=javascript_forms)

    def merge_api_route_inventory(self, records):
        """Store typed API route metadata after scope and parameter-name validation."""
        if not isinstance(records, (list, tuple)):
            return
        with self._shared_lock:
            inventory = self.shared_data.get("api_route_inventory", [])
            if not isinstance(inventory, list):
                inventory = []
            existing = {
                (item.get("url"), item.get("method"), item.get("operation_id"))
                for item in inventory if isinstance(item, dict)
            }
            for record in records[:1500]:
                if not isinstance(record, dict):
                    continue
                url = self.normalize_discovery_url(record.get("url"))
                if not url:
                    continue
                document_url = self.normalize_discovery_url(
                    record.get("document_url"), self.target_url
                ) if record.get("document_url") else None
                method = str(record.get("method") or "GET").upper()
                if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"}:
                    continue
                operation_id = str(record.get("operation_id") or "")[:120]
                if re.search(
                    r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|email|phone|address)",
                    operation_id,
                ):
                    operation_id = ""
                key = (url, method, operation_id)
                if key in existing:
                    continue
                parameters = []
                raw_parameters = record.get("parameters", [])
                if isinstance(raw_parameters, list):
                    for item in raw_parameters[:100]:
                        if not isinstance(item, dict):
                            continue
                        name = str(item.get("name") or "").strip()[:100]
                        location = str(item.get("in") or item.get("location") or "query").casefold()
                        if not name or re.search(
                            r"(?i)(password|passwd|secret|token|authorization|credential|cookie|session|api[_-]?key|csrf|xsrf|email|phone|address|ssn)",
                            name,
                        ) or location not in {"path", "query", "header", "cookie", "body"}:
                            continue
                        parameters.append({
                            "name": name,
                            "location": location,
                            "type": str(item.get("type") or "string")[:40],
                            "required": bool(item.get("required", False)),
                        })
                tags = record.get("tags", [])
                safe_tags = [
                    str(tag)[:80] for tag in tags[:20]
                    if isinstance(tag, str) and tag.strip()
                    and not re.search(r"(?i)(password|token|secret|credential|email|phone)", tag)
                ] if isinstance(tags, list) else []
                raw_contract_summary = record.get("contract_summary", {})
                contract_summary = {}
                if isinstance(raw_contract_summary, dict):
                    version = raw_contract_summary.get("version")
                    if isinstance(version, str):
                        contract_summary["version"] = version[:24]
                    statuses = raw_contract_summary.get("response_status_codes", [])
                    if isinstance(statuses, list):
                        contract_summary["response_status_codes"] = [
                            str(value)[:16] for value in statuses[:20]
                            if re.fullmatch(r"(?:[1-5][0-9]{2}|[1-5]XX|default)", str(value), re.I)
                        ]
                    contract_summary["request_body_required"] = bool(
                        raw_contract_summary.get("request_body_required", False)
                    )
                    contract_summary["security_required"] = bool(
                        raw_contract_summary.get("security_required", False)
                    )
                    contract_summary["security_schemes"] = [
                        str(value)[:100] for value in (
                            raw_contract_summary.get("security_schemes", []) or []
                        )[:20]
                        if isinstance(value, str) and value
                        and not re.search(r"(?i)(password|token|secret|credential|email|phone)", value)
                    ]
                inventory.append({
                    "url": url,
                    "document_url": document_url,
                    "method": method,
                    "operation_id": operation_id,
                    "operation_type": (
                        str(record.get("operation_type") or "")[:24]
                        if str(record.get("operation_type") or "")[:24].casefold() in {
                            "query", "mutation", "subscription", "javascript_observed_call",
                            "read", "write", "read_only",
                        } else ""
                    ),
                    "tags": safe_tags,
                    "parameters": parameters[:100],
                    "source": (
                        str(record.get("source") or "openapi").casefold()
                        if str(record.get("source") or "openapi").casefold() in {
                            "openapi", "javascript", "graphql", "browser_network",
                            "api_discovery", "soap_contract", "rest",
                        } else "api_discovery"
                    ),
                    "read_only": bool(record.get("read_only", method in {"GET", "HEAD", "OPTIONS"})),
                    "contract_summary": contract_summary,
                })
                existing.add(key)
            self.shared_data["api_route_inventory"] = inventory[-2000:]

    def merge_sitemap_inventory(self, documents, index_relations):
        """Keep a sanitized sitemap-document hierarchy for graphing and provenance."""
        safe_documents = []
        safe_relations = []
        for record in (documents or [])[:24]:
            if not isinstance(record, dict):
                continue
            url = self.normalize_discovery_url(record.get("url"))
            if not url:
                continue
            children = [
                safe for item in record.get("child_sitemaps", [])[:100]
                if (safe := self.normalize_discovery_url(item, url))
            ] if isinstance(record.get("child_sitemaps"), list) else []
            safe_documents.append({
                "url": url,
                "kind": str(record.get("kind") or "urlset")[:16],
                "url_count": max(0, min(int(record.get("url_count", 0) or 0), 2000)),
                "child_count": len(children),
                "child_sitemaps": children,
            })
        for relation in (index_relations or [])[:24]:
            if not isinstance(relation, dict):
                continue
            source = self.normalize_discovery_url(relation.get("index_url"))
            children = [
                safe for item in relation.get("child_sitemaps", [])[:100]
                if (safe := self.normalize_discovery_url(item, source or self.target_url))
            ] if isinstance(relation.get("child_sitemaps"), list) else []
            if source and children:
                safe_relations.append({"index_url": source, "child_sitemaps": children})
        with self._shared_lock:
            self.shared_data["sitemap_document_inventory"] = safe_documents
            self.shared_data["sitemap_index_relations"] = safe_relations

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
