# /scanner/modules/UniversalCrawlerModule.py

import asyncio
import base64
import binascii
import hashlib
import json
import os
import random
import re
import time
import uuid
from collections import deque
from typing import Dict, Optional, Set, Tuple
from urllib.parse import parse_qs, parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.common.exceptions import StaleElementReferenceException, ElementNotInteractableException, \
        TimeoutException
except ImportError:
    By = WebDriverWait = EC = StaleElementReferenceException = ElementNotInteractableException = TimeoutException = None

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..network_policy import AiohttpScopeResolver
from ..safe_assessment import (
    is_critical_route_active_test_allowed,
    is_critical_route_discovery_allowed,
    is_stateful_request_target,
)
from ..discovery_intelligence import (
    MAX_JS_ENDPOINTS,
    analyse_javascript,
    discover_sitemaps,
    record_javascript_analysis,
)
from ..protocol_adapters import (
    JSONRPCAdapter,
    XMLRPCAdapter,
    GRPCAdapter,
    GRPCWebAdapter,
    build_protobuf_descriptor_registry,
)

# --- Module Constants ---
TEXT_MIME_PREFIXES = (
    "text/", "application/javascript", "application/json", "application/xml",
    "application/graphql", "application/yaml", "application/x-yaml",
)
CSS_URL_RE = re.compile(r"""url\(\s*['"]?(?P<url>[^)'"]+)""", re.I)
CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\(\s*)?['"](?P<url>[^'"]+)""", re.I)
STATIC_ASSET_EXTENSIONS = {
    ".css", ".js", ".mjs", ".cjs", ".map", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
    ".mp4", ".mp3", ".wav", ".ogg", ".webm", ".pdf", ".zip", ".rar",
}
BINARY_EXT_BLACKLIST = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3", ".wav", ".pdf",
                        ".zip", ".rar", ".woff", ".woff2", ".ttf"}
JS_ENDPOINT_REGEXES = [
    re.compile(r"fetch\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"axios\.(get|post|put|delete)\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"XMLHttpRequest\s*\(\s*['\"](?P<url>[^'\"]+)['\"]", re.I),
    re.compile(r"url\s*:\s*['\"](?P<url>[^'\"]+)['\"]", re.I | re.S),
    re.compile(r"['\"]((?:https?:)?//[^'\"\s]+|/[^'\"\s?#]+(?:\?[^'\"\s]*)?)['\"]")
]
MAX_CRAWLER_REDIRECTS = 8
MAX_CRAWLER_TEXT_BYTES = 2 * 1024 * 1024
MAX_CRAWLER_JS_BYTES = 1024 * 1024
MAX_WEBSOCKET_FRAMES = 250
MAX_WEBSOCKET_FRAME_BYTES = 32 * 1024
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
]


class UniversalCrawlerModule(ScannerModule):
    """
    [V8 - Flawless Edition]
    تم إصلاح جميع الأخطاء البرمجية (Bugs) ودعم Shadow DOM و iframes و Sitemaps و JSON APIs.
    """
    PHASE = 3

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_depth: int = int(self.context.options.get('max_depth', 3))
        self.polite_delay: float = float(self.context.options.get('polite_delay', 0.1))
        self.dynamic_analysis_requested: bool = self.context.options.get('dynamic_analysis') == 'on'
        self.dynamic_analysis: bool = self.dynamic_analysis_requested
        self.dynamic_analysis_skip_reason = ""
        if self.dynamic_analysis:
            # The browser's HTTPS CONNECT tunnel cannot inspect URL paths. It
            # therefore cannot enforce exact-path critical-route consent for
            # XHR/fetch requests initiated by page scripts. Keep this mode off
            # until request-level interception is available.
            self.dynamic_analysis_skip_reason = (
                "dynamic_browser_crawling_disabled_until_request_level_path_interception"
            )
            self.logger.warning(
                "Dynamic browser crawling is disabled because the HTTPS tunnel "
                "cannot enforce critical-route path approval."
            )
            self.dynamic_analysis = False
        self.async_enabled: bool = self.context.options.get('async_crawl', True) and aiohttp is not None

        # [إصلاح المحتمل 2] الاعتماد الآمن على domain
        target_parsed = urlparse(self.context.target_url)
        self.domain = (target_parsed.hostname or '').lower()

        # Normalize explicit scope entries to hostnames. Do not compare netloc,
        # because netloc may include a port and would reject valid in-scope links.
        scope_str = self.context.options.get('scope_domains', '')
        self.allowed_domains: Set[str] = {self.domain} if self.domain else set()
        for entry in scope_str.split(','):
            entry = entry.strip()
            if not entry:
                continue
            parsed_scope = urlparse(entry if '://' in entry else f'//{entry}')
            scope_host = (parsed_scope.hostname or '').lower().rstrip('.')
            if scope_host:
                self.allowed_domains.add(scope_host)

        self.robot_parsers: Dict[str, RobotFileParser] = {}

        # تحميل البيانات المشتركة الحالية
        self.urls_found: Set[str] = self.context.get_shared_data('urls_found', set())
        self.forms_found: list = self.context.get_shared_data('forms_found', [])
        self.js_endpoints: Set[str] = self.context.get_shared_data('js_endpoints', set())
        self.apis_found: Set[str] = self.context.get_shared_data('apis_found', set())
        self.assets_found: Set[str] = self.context.get_shared_data('asset_references', set())
        self.scripts_parsed: Set[str] = set()
        self._browser_inflight_requests: Dict[str, int] = {}
        self._browser_websocket_requests: Dict[str, int] = {}
        self._websocket_frames_seen = 0
        self._websocket_frame_observations = []
        self._browser_observation_sequence = 0
        self._browser_session_id = uuid.uuid4().hex
        self._browser_frame_pages: Dict[str, str] = {}
        self._browser_frame_loaders: Dict[str, str] = {}

        scan_options = getattr(self.context, "options", {}) or {}
        descriptor_text = str(scan_options.get("grpc_descriptor_set_base64") or "")
        descriptor_trusted = scan_options.get("grpc_descriptor_set_trusted") is True
        self._grpc_descriptor_registry = (
            build_protobuf_descriptor_registry(descriptor_text)
            if descriptor_trusted and descriptor_text else {"status": "not_configured"}
        )
        self._grpc_message_decode_enabled = bool(
            descriptor_trusted
            and scan_options.get("grpc_message_decode_authorized") is True
            and scan_options.get("grpc_synthetic_messages_confirmed") is True
            and self._grpc_descriptor_registry.get("status") == "loaded"
        )
        self._grpc_message_observations = []
        self._grpc_payload_capture_summary = {
            "capture_authorized": self._grpc_message_decode_enabled,
            "descriptor_status": self._grpc_descriptor_registry.get("status", "not_configured"),
            "descriptor_files_loaded": int(self._grpc_descriptor_registry.get("files_loaded", 0) or 0),
            "descriptor_services_loaded": int(self._grpc_descriptor_registry.get("services_loaded", 0) or 0),
            "descriptor_methods_loaded": int(self._grpc_descriptor_registry.get("methods_loaded", 0) or 0),
            "descriptor_source_sha256": self._grpc_descriptor_registry.get("descriptor_source_sha256", ""),
            "grpc_requests_observed": 0,
            "grpc_responses_observed": 0,
            "grpc_response_bodies_read": 0,
            "grpc_messages_inspected": 0,
            "grpc_messages_schema_resolved": 0,
            "grpc_messages_skipped": 0,
            "raw_message_values_persisted": False,
            "field_values_persisted": False,
            "active_rpc_requests_sent": 0,
            "skip_reasons": {},
        }
        self.context.set_shared_data("grpc_descriptor_registry_summary", {
            key: value for key, value in self._grpc_payload_capture_summary.items()
            if key not in {"skip_reasons"}
        })
        self.context.set_shared_data("grpc_payload_capture_summary", self._grpc_payload_capture_summary)
        self.context.set_shared_data("grpc_message_observations", self._grpc_message_observations)

    def run(self):
        self.logger.info(f"Starting Universal Crawler (Dynamic: {self.dynamic_analysis}, Async: {self.async_enabled})")
        start_url = self._scope_filtered_url(
            self.context.target_url, self.context.target_url
        )
        if not start_url: return

        # Default and robots-declared sitemap documents are shared with DeepDiscovery.
        # The document-level processed set prevents duplicate requests across both modules.
        declared_sitemaps = self.context.get_shared_data("robots_sitemap_urls", []) or []
        self._parse_sitemap(start_url, declared_sitemaps)

        if self.dynamic_analysis and self.context.selenium_driver and WebDriverWait:
            self.logger.info("Executing DEEP DYNAMIC CRAWL using Selenium.")
            self._crawl_dynamic_sync(start_url)
        else:
            self.logger.info("Executing FAST STATIC CRAWL.")
            if self.async_enabled:
                try:
                    asyncio.run(self._crawl_static_async(start_url))
                except Exception as e:
                    self.logger.error(f"Async crawl failed: {e}. Falling back to sync.")
                    self._crawl_static_sync(start_url)
            else:
                self._crawl_static_sync(start_url)

        self._save_state_to_context()
        if not self.dynamic_analysis:
            # Do not let downstream reporting interpret an absent performance-log
            # summary as a successful/complete WebSocket frame capture.
            self.context.set_shared_data("websocket_frame_capture_summary", {
                "capture_status": "not_tested",
                "skip_reason_code": (
                    self.dynamic_analysis_skip_reason
                    or "dynamic_browser_analysis_not_requested"
                ),
                "frames_observed": 0,
                "frames_metadata_retained": 0,
                "maximum_frames_retained": MAX_WEBSOCKET_FRAMES,
                "maximum_frame_bytes_for_protocol_inspection": MAX_WEBSOCKET_FRAME_BYTES,
                "payload_values_persisted": False,
                "frame_capture_complete": False,
            })
        self.logger.info(
            f"Crawler finished. Found: {len(self.urls_found)} URLs, {len(self.forms_found)} Forms, {len(self.apis_found)} APIs.")

    def _record_page_inventory(self, page_url: str):
        getter = getattr(self.context, "get_shared_data", None)
        setter = getattr(self.context, "set_shared_data", None)
        if not callable(getter) or not callable(setter):
            return
        safe_page = self._scope_filtered_url(page_url, page_url)
        if not safe_page:
            return
        page_inventory = getter("page_inventory")
        if page_inventory is None:
            page_inventory = set()
        page_inventory.add(safe_page)
        setter("page_inventory", page_inventory)

    def _scope_filtered_url(self, raw_url: str, base_url: str) -> Optional[str]:
        normalizer = getattr(self.context, "normalize_discovery_url", None)
        if callable(normalizer):
            return normalizer(raw_url, base_url)
        normalized = self._normalize_url(raw_url, base_url)
        try:
            return normalized if normalized and self.context.is_in_scope(normalized) else None
        except Exception:
            return None

    def _record_asset_reference(self, raw_url: str, base_url: str) -> Optional[str]:
        """Record a scoped static resource without turning it into a crawlable route."""
        normalized = self._scope_filtered_url(raw_url, base_url)
        if not normalized:
            return None
        if len(self.assets_found) < 2000:
            self.assets_found.add(normalized)
            self.context.set_shared_data("asset_references", self.assets_found)
        return normalized

    def _save_state_to_context(self):
        """[إصلاح النقص 10] حفظ النتائج الوسيطة بأمان لتجنب فقدان البيانات."""
        self.context.set_shared_data('urls_found', self.urls_found)
        self.context.set_shared_data('forms_found', self.forms_found)
        self.context.set_shared_data('js_endpoints', self.js_endpoints)
        self.context.set_shared_data('apis_found', self.apis_found)
        self.context.set_shared_data('asset_references', self.assets_found)
        page_inventory = self.context.get_shared_data("page_inventory")
        if page_inventory is not None:
            self.context.set_shared_data("page_inventory", page_inventory)

    # ==========================================
    #             DYNAMIC CRAWLING
    # ==========================================
    def _crawl_dynamic_sync(self, start_url: str):
        q = deque([(start_url, 0)])
        seen = {start_url}
        driver = self.context.selenium_driver

        while q:
            current_url, depth = q.popleft()
            if depth > self.max_depth or not self._is_valid_target(current_url): continue

            if not is_critical_route_active_test_allowed(
                current_url, getattr(self.context, "options", {})
            ):
                continue

            self.urls_found.add(current_url)
            self.logger.info(f"Dynamic Crawling [Depth {depth}]: {current_url}")

            # [إصلاح المحتمل 3] إضافة polite_delay للزحف الديناميكي
            if self.polite_delay > 0: time.sleep(self.polite_delay)

            try:
                parsed_browser_url = urlparse(current_url)
                self.context.resolve_outbound_endpoint(
                    parsed_browser_url.hostname or "",
                    parsed_browser_url.port or (443 if parsed_browser_url.scheme == "https" else 80),
                    parsed_browser_url.scheme,
                    "http",
                )
                if not self.context.consume_network_operation("browser_navigation"):
                    return
                driver.set_page_load_timeout(
                    max(0.05, min(30.0, self.context.remaining_scan_seconds))
                )
                driver.get(current_url)
                # [إصلاح النقص 9] استخدام WebDriverWait بشكل صحيح
                WebDriverWait(driver, 15).until(EC.presence_of_element_located((By.TAG_NAME, 'body')))

                # Capture passive DOM state on both sides of loading more content.
                # These snapshots contain structure and digests only, never form values.
                dom_before = self._capture_dom_state(driver, current_url, "before_scroll")

                # 1. التمرير العميق [إصلاح النقص 7]
                self._scroll_to_bottom(driver)
                dom_after = self._capture_dom_state(driver, current_url, "after_scroll")
                self._record_dom_transition(current_url, dom_before, dom_after)

                # 2. Safe dynamic discovery: never click controls or submit forms.
                # Buttons may perform purchases, deletions, transfers, or other state changes.
                # Page rendering, scrolling, DOM parsing, and passive network-log inspection
                # remain enabled; active interactions require a separate, explicit test workflow.

                # 3. تحليل Iframes [إصلاح النقص 2]
                self._analyze_iframes(driver, current_url)

                # 4. استخراج الروابط من الـ DOM النهائي
                self._parse_and_store_from_content(driver.page_source, current_url, 'text/html')

                # 5. استخراج سجلات الشبكة بعد كل التفاعلات [إصلاح النقص 8 و الخطأ 3]
                self._extract_network_logs(driver, current_url)

                # حفظ وسيط
                if len(self.urls_found) % 10 == 0: self._save_state_to_context()

            except Exception as e:
                self.logger.warning(f"Error dynamically processing {current_url}: {e}")

            new_unseen = self.urls_found - seen
            for link in new_unseen:
                q.append((link, depth + 1))
            seen.update(new_unseen)

    def _scroll_to_bottom(self, driver):
        """[إصلاح النقص 7] تمرير أكثر ذكاءً للمحتوى اللانهائي."""
        last_height = driver.execute_script("return document.body.scrollHeight")
        for _ in range(8):  # زيادة عدد مرات التمرير
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1.5)
            new_height = driver.execute_script("return document.body.scrollHeight")
            if new_height == last_height: break
            last_height = new_height

    def _analyze_iframes(self, driver, base_url: str):
        """[إصلاح النقص 2] الغوص داخل إطارات iframes."""
        try:
            iframes = driver.find_elements(By.TAG_NAME, "iframe")
            for index in range(len(iframes)):
                try:
                    driver.switch_to.frame(index)
                    self._parse_and_store_from_content(driver.page_source, base_url, 'text/html')
                    driver.switch_to.default_content()
                except Exception:
                    driver.switch_to.default_content()
        except Exception:
            pass

    NETWORK_OBSERVATION_LIMIT = 500
    BROWSER_FORM_LIMIT = 150
    MAX_BROWSER_POST_DATA = 65536

    @classmethod
    def _sanitize_browser_url(cls, raw_url, base_url=None):
        """Redact sensitive query values and remove URL-embedded credentials."""
        try:
            full_url = urljoin(base_url or "", str(raw_url or "").strip())
            parsed = urlparse(full_url)
            if parsed.scheme not in {"http", "https", "ws", "wss"} or not parsed.hostname:
                return ""
            host = parsed.hostname.lower().rstrip(".")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = host
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            safe_query = [
                (key, "[REDACTED]" if cls._is_sensitive_browser_field(key) else value)
                for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            ]
            return urlunparse(parsed._replace(
                netloc=netloc,
                query=urlencode(safe_query, doseq=True),
                fragment="",
            ))
        except (TypeError, ValueError):
            return ""

    @staticmethod
    def _is_sensitive_browser_field(name):
        normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
        sensitive = (
            "password", "passwd", "secret", "token", "csrf", "xsrf",
            "session", "authorization", "credential", "apikey",
            "privatekey", "signature", "otp", "mfa", "totp", "email", "phone", "address", "dob", "ssn", "accesskey", "userid", "customerid",
        )
        return any(part in normalized for part in sensitive)

    @classmethod
    def _contains_sensitive_browser_field(cls, value):
        if isinstance(value, dict):
            for key, item in value.items():
                if cls._is_sensitive_browser_field(key):
                    return True
                if cls._contains_sensitive_browser_field(item):
                    return True
        elif isinstance(value, list):
            return any(cls._contains_sensitive_browser_field(item) for item in value)
        return False

    @classmethod
    def _flatten_browser_json(cls, value, path=None, output=None, max_fields=80, max_depth=5):
        """Convert JSON leaves to typed input points; never descend without bounds."""
        path = list(path or [])
        output = output if output is not None else []
        if len(output) >= max_fields or len(path) > max_depth:
            return output

        if isinstance(value, dict):
            for key, child in list(value.items())[:40]:
                if cls._is_sensitive_browser_field(key):
                    continue
                cls._flatten_browser_json(
                    child, path + [str(key)], output, max_fields, max_depth
                )
                if len(output) >= max_fields:
                    break
        elif isinstance(value, list):
            for index, child in enumerate(value[:20]):
                cls._flatten_browser_json(
                    child, path + [index], output, max_fields, max_depth
                )
                if len(output) >= max_fields:
                    break
        elif path:
            name = ".".join(str(part) for part in path)
            if not cls._is_sensitive_browser_field(name):
                if isinstance(value, bool):
                    field_type = "boolean"
                elif isinstance(value, (int, float)):
                    field_type = "number"
                elif isinstance(value, str):
                    field_type = "string"
                else:
                    return output
                output.append({
                    "name": name,
                    "type": "api_json",
                    "in": "body",
                    "value": value,
                    "json_path": path,
                })
        return output

    @staticmethod
    def _is_graphql_browser_request(request, content_type="") -> bool:
        """Classify GraphQL traffic from protocol metadata without retaining query text."""
        media_type = str(content_type or "").split(";", 1)[0].strip().lower()
        if media_type in {
            "application/graphql",
            "application/graphql+json",
            "application/graphql-response+json",
        }:
            return True

        post_data = request.get("postData")
        if not isinstance(post_data, str) or not post_data or len(post_data) > 262_144:
            return False
        if "json" not in media_type:
            return False
        try:
            body = json.loads(post_data)
        except (TypeError, ValueError):
            return False

        def has_graphql_operation(item):
            if isinstance(item, list):
                return any(has_graphql_operation(child) for child in item[:20])
            if not isinstance(item, dict):
                return False
            query = item.get("query")
            if isinstance(query, str):
                normalized = query.lstrip()
                if normalized.startswith("{") or re.match(
                    r"^(?:query|mutation|subscription|fragment)\b", normalized, re.I
                ):
                    return True
            extensions = item.get("extensions")
            if isinstance(extensions, dict) and isinstance(
                extensions.get("persistedQuery"), dict
            ):
                return True
            return False

        return has_graphql_operation(body)

    def _store_browser_request_form(self, url, method, request, source_page=""):
        """Split public field metadata from transient values used only during this scan."""
        method = str(method or "").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            return
        headers = request.get("headers") or {}
        headers = {str(key).lower(): value for key, value in headers.items()}
        content_type = str(headers.get("content-type", "")).split(";", 1)[0].strip().lower()
        post_data = request.get("postData")
        if not isinstance(post_data, str) or not post_data or len(post_data) > self.MAX_BROWSER_POST_DATA:
            return
        # GraphQL operations have their own schema-aware assessment path. Do not
        # retain query text as a generic parameter value or replay it as a form.
        if self._is_graphql_browser_request(request, content_type):
            return

        body_template = {}
        inputs = []
        body_kind = None

        if content_type == "application/json" or content_type.endswith("+json"):
            try:
                body_template = json.loads(post_data)
            except (TypeError, ValueError):
                return
            if self._contains_sensitive_browser_field(body_template):
                return
            inputs = self._flatten_browser_json(body_template)
            body_kind = "json"
        elif content_type == "application/x-www-form-urlencoded":
            parsed = parse_qs(post_data, keep_blank_values=True, max_num_fields=100)
            if any(self._is_sensitive_browser_field(key) for key in parsed):
                return
            for name, values in parsed.items():
                if not self._is_sensitive_browser_field(name):
                    inputs.append({
                        "name": name,
                        "type": "api_form",
                        "in": "body",
                        "value": values[0] if values else "",
                    })
            body_kind = "form"
        else:
            return

        if not inputs:
            return

        transient_form = {
            "url": url,
            "method": method.lower(),
            "inputs": inputs,
            "source": "browser_network",
            "source_page": source_page,
            "content_type": body_kind,
            "body_content_type": content_type,
            "body_template": body_template,
        }
        if not self.context.add_browser_replay_form(transient_form):
            return

        # Persist field names/types only. The raw request body remains worker-memory-only.
        public_form = {
            "url": url,
            "method": method.lower(),
            "source": "browser_network",
            "source_page": source_page,
            "content_type": body_kind,
            "body_content_type": content_type,
            "inputs": [
                {
                    "name": field.get("name"),
                    "type": field.get("type"),
                    "in": field.get("in"),
                    **({"json_path": field["json_path"]} if "json_path" in field else {}),
                }
                for field in inputs
            ],
            "values_redacted": True,
        }
        browser_forms = [
            item for item in self.forms_found
            if isinstance(item, dict) and item.get("source") == "browser_network"
        ]
        if len(browser_forms) < self.BROWSER_FORM_LIMIT:
            self.forms_found.append(public_form)

    def _capture_dom_state(self, driver, page_url, stage):
        """Capture low-sensitivity DOM structure and a digest of visible text."""
        script = r"""
            const forms = Array.from(document.forms || []).slice(0, 25).map(form => ({
                method: (form.method || 'get').toLowerCase(),
                action: (() => { try { return new URL(form.action || location.href, location.href).pathname; } catch (_) { return ''; } })(),
                fields: Array.from(form.elements || []).slice(0, 20).map(field => ({
                    name: String(field.name || '').slice(0, 100),
                    type: String(field.type || field.tagName || '').toLowerCase().slice(0, 40)
                }))
            }));
            return {
                title: String(document.title || '').slice(0, 160),
                ready_state: document.readyState,
                element_count: document.getElementsByTagName('*').length,
                link_count: document.querySelectorAll('a[href]').length,
                form_count: (document.forms || []).length,
                control_count: document.querySelectorAll('input,textarea,select,button').length,
                forms: forms,
                visible_text: document.body ? String(document.body.innerText || '').slice(0, 8000) : ''
            };
        """
        try:
            raw = driver.execute_script(script)
            if not isinstance(raw, dict):
                return None
            safe_forms = []
            for form in raw.get("forms", [])[:25]:
                if not isinstance(form, dict):
                    continue
                safe_forms.append({
                    "method": str(form.get("method", "get"))[:12],
                    "action": str(form.get("action", ""))[:200],
                    "fields": [
                        {
                            "name": str(field.get("name", ""))[:100],
                            "type": str(field.get("type", ""))[:40],
                        }
                        for field in form.get("fields", [])[:20]
                        if isinstance(field, dict)
                    ],
                })
            visible_text = str(raw.get("visible_text", ""))[:8000]
            return {
                "url": page_url,
                "stage": stage,
                "title": str(raw.get("title", ""))[:160],
                "ready_state": str(raw.get("ready_state", ""))[:20],
                "element_count": int(raw.get("element_count", 0) or 0),
                "link_count": int(raw.get("link_count", 0) or 0),
                "form_count": int(raw.get("form_count", 0) or 0),
                "control_count": int(raw.get("control_count", 0) or 0),
                "forms": safe_forms,
                "visible_text_sha256": hashlib.sha256(
                    visible_text.encode("utf-8", "replace")
                ).hexdigest(),
            }
        except Exception as exc:
            self.logger.debug("DOM state capture unavailable: %s", type(exc).__name__)
            return None

    def _record_dom_transition(self, page_url, before, after):
        if not isinstance(before, dict) or not isinstance(after, dict):
            return
        tracked = (
            "title", "ready_state", "element_count", "link_count",
            "form_count", "control_count", "forms", "visible_text_sha256",
        )
        changed = [key for key in tracked if before.get(key) != after.get(key)]
        if not changed:
            return

        transitions = self.context.get_shared_data("browser_dom_transitions", [])
        if not isinstance(transitions, list):
            transitions = []
        if len(transitions) < 250:
            transitions.append({
                "url": page_url,
                "from_stage": before.get("stage"),
                "to_stage": after.get("stage"),
                "changed_features": changed,
                "before": {key: before.get(key) for key in tracked},
                "after": {key: after.get(key) for key in tracked},
            })
            self.context.set_shared_data("browser_dom_transitions", transitions)

    def _sanitize_browser_websocket_url(self, raw_url, base_url):
        """Validate WebSocket host/port against HTTP(S) scope without opening a socket."""
        normalized = self._normalize_url(str(raw_url or ""), base_url)
        parsed = urlparse(normalized or "")
        if parsed.scheme not in {"ws", "wss"} or not parsed.hostname:
            return ""
        scope_scheme = "https" if parsed.scheme == "wss" else "http"
        scope_url = urlunparse(parsed._replace(scheme=scope_scheme))
        if not self.context.is_in_scope(scope_url):
            return ""
        return self._sanitize_browser_url(normalized, base_url)

    def _record_browser_navigation(self, raw_url, frame_id, loader_id, event_type, timestamp=0.0):
        """Record an in-scope main-frame navigation with redacted URL values."""
        normalized = self._normalize_url(str(raw_url or ""), self.context.target_url)
        safe_url = self._sanitize_browser_url(normalized, self.context.target_url)
        if not safe_url or not self._is_valid_target(safe_url):
            return

        frame_key = str(frame_id or "main-frame")[:160]
        previous_url = self._browser_frame_pages.get(frame_key, "")
        previous_loader_id = self._browser_frame_loaders.get(frame_key, "")
        effective_loader_id = str(loader_id or previous_loader_id)[:160]
        if previous_url == safe_url:
            if loader_id:
                self._browser_frame_loaders[frame_key] = str(loader_id)[:160]
            return

        self._browser_observation_sequence += 1
        event = {
            "sequence_index": self._browser_observation_sequence,
            "timestamp": float(timestamp or 0.0),
            "browser_session_id": self._browser_session_id,
            "frame_id": frame_key,
            "loader_id": effective_loader_id,
            "from_page": previous_url,
            "to_page": safe_url,
            "event_type": str(event_type)[:40],
            "relationship": "observed_navigation",
            "causality_proven": False,
        }
        events = self.context.get_shared_data("browser_navigation_events", [])
        if not isinstance(events, list):
            events = []
        if len(events) < 500:
            events.append(event)
        self.context.set_shared_data("browser_navigation_events", events)
        self._browser_frame_pages[frame_key] = safe_url
        if effective_loader_id:
            self._browser_frame_loaders[frame_key] = effective_loader_id

    @staticmethod
    def _header_value(headers, name):
        if not isinstance(headers, dict):
            return ""
        wanted = str(name or "").casefold()
        return next(
            (str(value)[:160] for key, value in headers.items() if str(key).casefold() == wanted),
            "",
        )

    def _ensure_grpc_capture_state(self):
        """Keep passive HTTP/WebSocket/SSE capture independent from optional gRPC state."""
        if not isinstance(getattr(self, "_grpc_descriptor_registry", None), dict):
            self._grpc_descriptor_registry = {"status": "not_configured", "methods_by_path": {}}
        self._grpc_descriptor_registry.setdefault("methods_by_path", {})
        if not hasattr(self, "_grpc_message_decode_enabled"):
            self._grpc_message_decode_enabled = False
        if not isinstance(getattr(self, "_grpc_message_observations", None), list):
            self._grpc_message_observations = []
        if not isinstance(getattr(self, "_grpc_payload_capture_summary", None), dict):
            self._grpc_payload_capture_summary = {
                "capture_authorized": False,
                "descriptor_status": self._grpc_descriptor_registry.get("status", "not_configured"),
                "descriptor_files_loaded": 0,
                "descriptor_services_loaded": 0,
                "descriptor_methods_loaded": 0,
                "descriptor_source_sha256": "",
                "grpc_requests_observed": 0,
                "grpc_responses_observed": 0,
                "grpc_response_bodies_read": 0,
                "grpc_messages_inspected": 0,
                "grpc_messages_schema_resolved": 0,
                "grpc_messages_skipped": 0,
                "raw_message_values_persisted": False,
                "field_values_persisted": False,
                "active_rpc_requests_sent": 0,
                "skip_reasons": {},
            }

    def _grpc_descriptor_method(self, url):
        self._ensure_grpc_capture_state()
        try:
            path = urlparse(str(url or "")).path.rstrip("/")
        except (TypeError, ValueError):
            return ""
        methods = self._grpc_descriptor_registry.get("methods_by_path", {})
        return path if isinstance(methods, dict) and path in methods else ""

    def _record_grpc_skip(self, reason):
        summary = self._grpc_payload_capture_summary
        summary["grpc_messages_skipped"] = int(summary.get("grpc_messages_skipped", 0) or 0) + 1
        reasons = summary.setdefault("skip_reasons", {})
        reason = str(reason or "unspecified")[:100]
        reasons[reason] = min(10000, int(reasons.get(reason, 0) or 0) + 1)
        self.context.set_shared_data("grpc_payload_capture_summary", summary)

    def _store_grpc_message_inventory(self, inventory, *, method_path, direction, record):
        if not isinstance(inventory, dict):
            self._record_grpc_skip("grpc_frame_inventory_unavailable")
            return False
        messages = inventory.get("protobuf_messages", [])
        messages = messages if isinstance(messages, list) else []
        safe_messages = [
            item for item in messages[:100] if isinstance(item, dict)
        ]
        schema_resolved = sum(
            item.get("protobuf_schema_resolved") is True for item in safe_messages
        )
        summary = self._grpc_payload_capture_summary
        summary["grpc_messages_inspected"] = min(
            10000, int(summary.get("grpc_messages_inspected", 0) or 0) + len(safe_messages)
        )
        summary["grpc_messages_schema_resolved"] = min(
            10000, int(summary.get("grpc_messages_schema_resolved", 0) or 0) + schema_resolved
        )
        observation = {
            "endpoint": str(record.get("url") or "")[:1024],
            "method_path": str(method_path or "")[:240],
            "protocol": str(inventory.get("protocol") or record.get("protocol") or "")[:24],
            "transport": str(inventory.get("transport") or "")[:40],
            "direction": "request" if direction == "request" else "response",
            "http_status": int(record.get("response_status", 0) or 0),
            "frame_count": min(100, int(inventory.get("frame_count", 0) or 0)),
            "data_frame_count": min(100, int(inventory.get("data_frame_count", 0) or 0)),
            "compressed_frame_count": min(100, int(inventory.get("compressed_frame_count", 0) or 0)),
            "trailer_field_names": [
                str(name)[:80] for name in inventory.get("trailer_field_names", [])[:30]
                if isinstance(name, str)
            ] if isinstance(inventory.get("trailer_field_names", []), list) else [],
            "protobuf_schema_resolved": bool(inventory.get("protobuf_schema_resolved")),
            "protobuf_messages": safe_messages,
            "field_values_persisted": False,
            "raw_payload_persisted": False,
        }
        if len(self._grpc_message_observations) < 200:
            self._grpc_message_observations.append(observation)

        # Feed the same sanitized inventory consumed by the Application Asset Graph.
        rpc_inventory = self.context.get_shared_data("protocol_message_inventory", {}) or {}
        rpc_inventory = rpc_inventory if isinstance(rpc_inventory, dict) else {}
        rpc_observations = rpc_inventory.get("observations", [])
        rpc_observations = rpc_observations if isinstance(rpc_observations, list) else []
        graph_messages = []
        for item in safe_messages:
            fields = item.get("protobuf_fields", [])
            fields = fields if isinstance(fields, list) else []
            names = [
                str(field.get("field_path") or field.get("field_name") or "")[:160]
                for field in fields[:100]
                if isinstance(field, dict) and field.get("field_name")
            ]
            types = sorted({
                str(field.get("field_type") or "")[:40]
                for field in fields[:100]
                if isinstance(field, dict) and field.get("field_type")
            })
            graph_messages.append({
                "method": str(method_path or "grpc_message")[:160],
                "message_kind": "protobuf_message",
                "direction": "request" if direction == "request" else "response",
                "parameter_names": names,
                "parameter_types": types,
            })
        if not graph_messages:
            graph_messages.append({
                "method": str(method_path or "grpc_message")[:160],
                "message_kind": "protobuf_message",
                "direction": "request" if direction == "request" else "response",
                "parameter_names": [],
                "parameter_types": [],
            })
        if len(rpc_observations) < 300:
            rpc_observations.append({
                "protocol": str(observation["protocol"]),
                "endpoint_path": observation["endpoint"],
                "http_method": str(record.get("method") or "POST")[:12].upper(),
                "http_status": observation["http_status"],
                "transport": observation["transport"],
                "frame_count": observation["frame_count"],
                "data_frame_count": observation["data_frame_count"],
                "compressed_frame_count": observation["compressed_frame_count"],
                "trailer_field_names": observation["trailer_field_names"],
                "descriptor_method_path": str(method_path or "")[:240],
                "schema_resolved": observation["protobuf_schema_resolved"],
                "messages": graph_messages,
                "message_values_persisted": False,
            })
        rpc_inventory["observations"] = rpc_observations[:300]
        self.context.set_shared_data("protocol_message_inventory", rpc_inventory)
        self.context.set_shared_data("grpc_message_observations", self._grpc_message_observations)
        self.context.set_shared_data("grpc_payload_capture_summary", summary)
        return True

    def _capture_grpc_response_body(self, driver, request_id, record):
        """Read a bounded browser response only for trusted descriptors and synthetic test traffic."""
        summary = self._grpc_payload_capture_summary
        summary["grpc_responses_observed"] = min(
            10000, int(summary.get("grpc_responses_observed", 0) or 0) + 1
        )
        if not self._grpc_message_decode_enabled:
            self._record_grpc_skip("descriptor_decode_not_authorized")
            return
        method_path = str(record.get("grpc_method_path") or "")
        if not record.get("grpc_descriptor_matched") or not method_path:
            self._record_grpc_skip("grpc_method_descriptor_not_matched")
            return
        try:
            encoded_length = int(record.get("encoded_data_length", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            encoded_length = 0
        if encoded_length > MAX_WEBSOCKET_FRAME_BYTES:
            self._record_grpc_skip("grpc_response_exceeds_capture_limit")
            return
        getter = getattr(driver, "execute_cdp_cmd", None)
        if not callable(getter):
            self._record_grpc_skip("cdp_response_body_api_unavailable")
            return
        try:
            body_record = getter("Network.getResponseBody", {"requestId": request_id})
        except Exception:
            self._record_grpc_skip("cdp_response_body_unavailable")
            return
        if not isinstance(body_record, dict):
            self._record_grpc_skip("cdp_response_body_invalid")
            return
        body = body_record.get("body", "")
        if not isinstance(body, str) or len(body) > 360_000:
            self._record_grpc_skip("grpc_response_body_encoded_size_limit")
            return
        try:
            if body_record.get("base64Encoded") is True:
                payload = base64.b64decode(body, validate=True)
            else:
                payload = body.encode("ascii")
        except (ValueError, UnicodeError, binascii.Error):
            self._record_grpc_skip("grpc_response_body_encoding_unsupported")
            return
        if not payload or len(payload) > MAX_WEBSOCKET_FRAME_BYTES:
            self._record_grpc_skip("grpc_response_body_decoded_size_limit")
            return

        content_type = str(record.get("response_mime_type") or record.get("request_content_type") or "").casefold()
        adapter = GRPCWebAdapter() if "grpc-web" in content_type else GRPCAdapter()
        inventory = adapter.inspect(
            payload,
            **({"text_encoded": True} if isinstance(adapter, GRPCWebAdapter) and "grpc-web-text" in content_type else {}),
            descriptor_registry=self._grpc_descriptor_registry,
            method_path=method_path,
            direction="response",
        )
        if not inventory:
            self._record_grpc_skip("grpc_frame_parse_failed")
            return
        summary["grpc_response_bodies_read"] = min(
            10000, int(summary.get("grpc_response_bodies_read", 0) or 0) + 1
        )
        self._store_grpc_message_inventory(
            inventory, method_path=method_path, direction="response", record=record
        )
        self.context.set_shared_data("grpc_payload_capture_summary", summary)

    def _inspect_grpc_web_request_body(self, request, record):
        if not self._grpc_message_decode_enabled:
            return
        content_type = str(record.get("request_content_type") or "").casefold()
        if "grpc-web-text" not in content_type:
            return
        method_path = str(record.get("grpc_method_path") or "")
        body = request.get("postData")
        if not method_path or not record.get("grpc_descriptor_matched") or not isinstance(body, str):
            self._record_grpc_skip("grpc_web_text_request_body_unavailable")
            return
        if len(body) > 360_000:
            self._record_grpc_skip("grpc_web_text_request_body_size_limit")
            return
        inventory = GRPCWebAdapter().inspect(
            body.encode("ascii", "strict"),
            text_encoded=True,
            descriptor_registry=self._grpc_descriptor_registry,
            method_path=method_path,
            direction="request",
        )
        if not inventory:
            self._record_grpc_skip("grpc_web_text_request_frame_parse_failed")
            return
        self._store_grpc_message_inventory(
            inventory, method_path=method_path, direction="request", record=record
        )

    def _extract_network_logs(self, driver, base_url: str):
        """Capture navigation and scoped XHR/Fetch events across browser log drains."""
        self._ensure_grpc_capture_state()
        try:
            logs = driver.get_log("performance")
            if not logs:
                return

            observations = self.context.get_shared_data("browser_network_observations", [])
            if not isinstance(observations, list):
                observations = []

            for entry in logs:
                try:
                    message = json.loads(entry["message"]).get("message", {})
                    method = message.get("method")
                    params = message.get("params") or {}
                    request_id = str(params.get("requestId", ""))

                    if method == "Page.frameNavigated":
                        frame = params.get("frame") or {}
                        if not frame.get("parentId"):
                            self._record_browser_navigation(
                                frame.get("url"),
                                frame.get("id"),
                                frame.get("loaderId"),
                                "document",
                                params.get("timestamp", 0.0),
                            )

                    elif method == "Page.navigatedWithinDocument":
                        frame_id = str(params.get("frameId", ""))
                        if frame_id in self._browser_frame_pages:
                            self._record_browser_navigation(
                                params.get("url"),
                                frame_id,
                                "",
                                "same_document",
                                params.get("timestamp", 0.0),
                            )

                    elif method == "Network.requestWillBeSent":
                        request = params.get("request") or {}
                        req_url = str(request.get("url", ""))
                        resource_type = str(params.get("type", ""))
                        request_headers = request.get("headers") or {}
                        request_content_type = self._header_value(request_headers, "content-type")
                        request_mime = request_content_type.casefold()
                        descriptor_method_path = self._grpc_descriptor_method(req_url)
                        grpc_web_request = "grpc-web" in request_mime
                        grpc_request = (
                            "application/grpc" in request_mime
                            or bool(descriptor_method_path)
                        )
                        if (
                            resource_type not in {"XHR", "Fetch", "EventSource"}
                            and not grpc_web_request and not grpc_request
                        ) or not self._is_valid_target(req_url):
                            continue

                        normalized_url = self._normalize_url(req_url, base_url)
                        safe_url = self._sanitize_browser_url(normalized_url, base_url)
                        if not safe_url or not self._is_valid_target(safe_url):
                            continue

                        document_url = str(params.get("documentURL") or base_url)
                        if self._is_valid_target(document_url):
                            source_page = self._sanitize_browser_url(
                                self._normalize_url(document_url, base_url), base_url
                            )
                        else:
                            source_page = self._sanitize_browser_url(base_url, base_url)

                        redirect_response = params.get("redirectResponse") or {}
                        previous_index = self._browser_inflight_requests.get(request_id)
                        if previous_index is not None and previous_index < len(observations):
                            observations[previous_index]["redirected"] = True
                            observations[previous_index]["redirect_status"] = int(
                                redirect_response.get("status", 0) or 0
                            )

                        self._browser_observation_sequence += 1
                        is_graphql = self._is_graphql_browser_request(
                            request, request_content_type
                        )
                        rpc_inventory = None
                        raw_post_data = request.get("postData")
                        if isinstance(raw_post_data, str) and len(raw_post_data.encode("utf-8", "replace")) <= MAX_WEBSOCKET_FRAME_BYTES:
                            if "json" in request_content_type.lower() or raw_post_data.lstrip().startswith(("{", "[")):
                                rpc_inventory = JSONRPCAdapter().inspect(raw_post_data)
                            if rpc_inventory is None and (
                                "xml" in request_content_type.lower()
                                or raw_post_data.lstrip().startswith("<")
                            ):
                                rpc_inventory = XMLRPCAdapter().inspect(raw_post_data)
                        is_rpc = bool(
                            isinstance(rpc_inventory, dict)
                            and rpc_inventory.get("message_kind") == "request"
                        )
                        grpc_method_path = (
                            urlparse(safe_url).path.rstrip("/")
                            if grpc_request or grpc_web_request else ""
                        )
                        grpc_descriptor_matched = bool(
                            grpc_method_path
                            and self._grpc_descriptor_method(safe_url)
                        )
                        grpc_protocol = (
                            "grpc-web" if grpc_web_request else "grpc" if grpc_request else ""
                        )

                        initiator = params.get("initiator") or {}
                        record = {
                            "sequence_index": self._browser_observation_sequence,
                            "timestamp": float(params.get("timestamp", 0.0) or 0.0),
                            "browser_session_id": self._browser_session_id,
                            "source_page": source_page,
                            "url": safe_url,
                            "method": str(request.get("method", "GET")).upper()[:12],
                            "resource_type": resource_type,
                            "protocol": (
                                "server_sent_events" if resource_type == "EventSource"
                                else grpc_protocol if grpc_protocol
                                else "graphql" if is_graphql
                                else rpc_inventory["protocol"] if is_rpc
                                else "http_api"
                            ),
                            "graphql_operation_present": bool(is_graphql),
                            "grpc_method_path": grpc_method_path,
                            "grpc_descriptor_matched": grpc_descriptor_matched,
                            "grpc_service": (
                                self._grpc_descriptor_registry.get("methods_by_path", {}).get(grpc_method_path, {}).get("service", "")
                                if grpc_descriptor_matched else ""
                            ),
                            "grpc_method": (
                                self._grpc_descriptor_registry.get("methods_by_path", {}).get(grpc_method_path, {}).get("method", "")
                                if grpc_descriptor_matched else ""
                            ),
                            "grpc_input_type": (
                                self._grpc_descriptor_registry.get("methods_by_path", {}).get(grpc_method_path, {}).get("input_type", "")
                                if grpc_descriptor_matched else ""
                            ),
                            "grpc_output_type": (
                                self._grpc_descriptor_registry.get("methods_by_path", {}).get(grpc_method_path, {}).get("output_type", "")
                                if grpc_descriptor_matched else ""
                            ),
                            "rpc_message_metadata": rpc_inventory if is_rpc else None,
                            "eventsource_messages_seen": 0,
                            "initiator_type": str(initiator.get("type", ""))[:40],
                            "frame_id": str(params.get("frameId", ""))[:160],
                            "loader_id": str(params.get("loaderId", ""))[:160],
                            "request_content_type": request_content_type,
                            "response_status": None,
                            "response_mime_type": "",
                            "failed": False,
                            "loading_finished": False,
                        }
                        self.urls_found.add(safe_url)
                        self.apis_found.add(safe_url)
                        observations.append(record)
                        if request_id:
                            self._browser_inflight_requests[request_id] = len(observations) - 1

                        self._store_browser_request_form(
                            safe_url, request.get("method"), request, source_page=source_page
                        )
                        if grpc_request or grpc_web_request:
                            self._grpc_payload_capture_summary["grpc_requests_observed"] = min(
                                10000,
                                int(self._grpc_payload_capture_summary.get("grpc_requests_observed", 0) or 0) + 1,
                            )
                            self.context.set_shared_data(
                                "grpc_payload_capture_summary", self._grpc_payload_capture_summary
                            )
                            self._inspect_grpc_web_request_body(request, record)

                    elif method == "Network.webSocketCreated":
                        ws_url = self._sanitize_browser_websocket_url(
                            params.get("url"), base_url
                        )
                        if not ws_url:
                            continue
                        frame_id = next(reversed(self._browser_frame_pages), "unknown-frame")
                        source_page = self._browser_frame_pages.get(
                            frame_id, self._sanitize_browser_url(base_url, base_url)
                        )
                        loader_id = self._browser_frame_loaders.get(frame_id, "")
                        self._browser_observation_sequence += 1
                        ws_record = {
                            "sequence_index": self._browser_observation_sequence,
                            "timestamp": float(params.get("timestamp", 0.0) or 0.0),
                            "browser_session_id": self._browser_session_id,
                            "source_page": source_page,
                            "url": ws_url,
                            "method": "WEBSOCKET",
                            "resource_type": "WebSocket",
                            "protocol": "websocket",
                            "initiator_type": str((params.get("initiator") or {}).get("type", ""))[:40],
                            "frame_id": frame_id,
                            "loader_id": loader_id,
                            "response_status": None,
                            "response_mime_type": "",
                            "failed": False,
                            "loading_finished": False,
                            "websocket_frames_recorded": False,
                            "websocket_frames_sent": 0,
                            "websocket_frames_received": 0,
                            "websocket_frame_bytes": 0,
                            "websocket_payloads_persisted": False,
                            "websocket_observation_id": "WS-" + hashlib.sha256(
                                f"{ws_url}|{self._browser_observation_sequence}".encode("utf-8", "replace")
                            ).hexdigest()[:24],
                        }
                        observations.append(ws_record)
                        if request_id:
                            self._browser_websocket_requests[request_id] = len(observations) - 1

                    elif method in {"Network.webSocketFrameSent", "Network.webSocketFrameReceived"}:
                        index = self._browser_websocket_requests.get(request_id)
                        if index is not None and index < len(observations):
                            frame = params.get("response") or {}
                            try:
                                opcode = int(frame.get("opcode", -1))
                            except (TypeError, ValueError, OverflowError):
                                opcode = -1
                            payload_data = frame.get("payloadData", "")
                            payload_text = payload_data if isinstance(payload_data, str) else ""
                            payload_size = len(payload_text.encode("utf-8", "replace"))
                            direction = "sent" if method.endswith("FrameSent") else "received"
                            digest = hashlib.sha256(
                                payload_text.encode("utf-8", "replace")
                            ).hexdigest() if payload_text else hashlib.sha256(b"").hexdigest()
                            message_metadata = None
                            if opcode == 1 and payload_text and payload_size <= MAX_WEBSOCKET_FRAME_BYTES:
                                message_metadata = JSONRPCAdapter().inspect(payload_text)
                            self._websocket_frames_seen += 1
                            frame_record = {
                                "sequence_index": self._websocket_frames_seen,
                                "timestamp": float(params.get("timestamp", 0.0) or 0.0),
                                "direction": direction,
                                "opcode": opcode if opcode in {0, 1, 2, 8, 9, 10} else -1,
                                "payload_bytes": payload_size,
                                "payload_sha256": digest,
                                "payload_captured": False,
                                "payload_values_persisted": False,
                                "truncated_for_metadata": payload_size > MAX_WEBSOCKET_FRAME_BYTES,
                                "message_metadata": message_metadata,
                            }
                            ws_record = observations[index]
                            ws_record["websocket_frames_recorded"] = True
                            ws_record["websocket_frames_sent"] = int(
                                ws_record.get("websocket_frames_sent", 0) or 0
                            ) + int(direction == "sent")
                            ws_record["websocket_frames_received"] = int(
                                ws_record.get("websocket_frames_received", 0) or 0
                            ) + int(direction == "received")
                            ws_record["websocket_frame_bytes"] = int(
                                ws_record.get("websocket_frame_bytes", 0) or 0
                            ) + payload_size
                            ws_record["websocket_payloads_persisted"] = False
                            if isinstance(message_metadata, dict) and message_metadata.get("protocol") == "json-rpc":
                                ws_record["protocol"] = "json-rpc"
                                prior_methods = ws_record.get("rpc_methods_observed", [])
                                if not isinstance(prior_methods, list):
                                    prior_methods = []
                                for rpc_item in message_metadata.get("messages", []):
                                    rpc_method = rpc_item.get("method") if isinstance(rpc_item, dict) else ""
                                    if rpc_method and rpc_method not in prior_methods:
                                        prior_methods.append(rpc_method)
                                ws_record["rpc_methods_observed"] = prior_methods[:30]
                            if len(self._websocket_frame_observations) < MAX_WEBSOCKET_FRAMES:
                                self._websocket_frame_observations.append({
                                    "websocket_observation_id": ws_record.get("websocket_observation_id", ""),
                                    **frame_record,
                                })

                    elif method == "Network.webSocketHandshakeResponseReceived":
                        index = self._browser_websocket_requests.get(request_id)
                        if index is not None and index < len(observations):
                            handshake = params.get("response") or {}
                            observations[index]["response_status"] = int(
                                handshake.get("status", 0) or 0
                            )
                            observations[index]["handshake_observed"] = True

                    elif method == "Network.webSocketClosed":
                        index = self._browser_websocket_requests.pop(request_id, None)
                        if index is not None and index < len(observations):
                            observations[index]["closed"] = True
                            observations[index]["loading_finished"] = True

                    elif method == "Network.eventSourceMessageReceived":
                        index = self._browser_inflight_requests.get(request_id)
                        if index is not None and index < len(observations):
                            record = observations[index]
                            if record.get("resource_type") == "EventSource":
                                record["eventsource_messages_seen"] = min(
                                    10000, int(record.get("eventsource_messages_seen", 0)) + 1
                                )
                                record["last_event_timestamp"] = float(
                                    params.get("timestamp", 0.0) or 0.0
                                )
                                # Event name, ID, and data are deliberately not persisted.

                    elif method == "Network.responseReceived":
                        index = self._browser_inflight_requests.get(request_id)
                        if index is not None and index < len(observations):
                            response = params.get("response") or {}
                            record = observations[index]
                            record["response_status"] = int(response.get("status", 0) or 0)
                            record["response_mime_type"] = str(response.get("mimeType", ""))[:120]
                            response_mime = record["response_mime_type"].lower()
                            if "graphql" in response_mime:
                                record["protocol"] = "graphql"
                            elif "grpc-web" in response_mime:
                                record["protocol"] = "grpc-web"
                            elif "application/grpc" in response_mime:
                                record["protocol"] = "grpc"
                            record["from_service_worker"] = bool(response.get("fromServiceWorker", False))

                    elif method == "Network.loadingFinished":
                        index = self._browser_inflight_requests.pop(request_id, None)
                        if index is not None and index < len(observations):
                            record = observations[index]
                            record["loading_finished"] = True
                            record["encoded_data_length"] = int(
                                params.get("encodedDataLength", 0) or 0
                            )
                            if record.get("protocol") in {"grpc", "grpc-web"}:
                                self._capture_grpc_response_body(driver, request_id, record)

                    elif method == "Network.loadingFailed":
                        index = self._browser_inflight_requests.pop(request_id, None)
                        if index is not None and index < len(observations):
                            observations[index]["failed"] = True
                            observations[index]["failure_reason"] = str(
                                params.get("blockedReason") or params.get("errorText") or ""
                            )[:120]

                except (KeyError, TypeError, ValueError, AttributeError):
                    continue

            if len(observations) > self.NETWORK_OBSERVATION_LIMIT:
                trim_count = len(observations) - self.NETWORK_OBSERVATION_LIMIT
                observations = observations[trim_count:]
                self._browser_inflight_requests = {
                    request_id: index - trim_count
                    for request_id, index in self._browser_inflight_requests.items()
                    if index >= trim_count
                }
                self._browser_websocket_requests = {
                    request_id: index - trim_count
                    for request_id, index in self._browser_websocket_requests.items()
                    if index >= trim_count
                }

            self.context.set_shared_data("browser_network_observations", observations)
            self.context.set_shared_data("websocket_frame_observations", self._websocket_frame_observations)
            self.context.set_shared_data("grpc_message_observations", self._grpc_message_observations)
            self.context.set_shared_data("grpc_payload_capture_summary", self._grpc_payload_capture_summary)
            self.context.set_shared_data("websocket_frame_capture_summary", {
                "capture_status": (
                    "captured" if self._websocket_frames_seen <= MAX_WEBSOCKET_FRAMES
                    else "metadata_limit_reached"
                ),
                "skip_reason_code": "",
                "capture_source": "selenium_performance_log",
                "frames_observed": self._websocket_frames_seen,
                "frames_metadata_retained": len(self._websocket_frame_observations),
                "maximum_frames_retained": MAX_WEBSOCKET_FRAMES,
                "maximum_frame_bytes_for_protocol_inspection": MAX_WEBSOCKET_FRAME_BYTES,
                "payload_values_persisted": False,
                "frame_capture_complete": self._websocket_frames_seen <= MAX_WEBSOCKET_FRAMES,
            })
            self.context.set_shared_data("browser_network_sequence", self._browser_observation_sequence)
            self.context.set_shared_data("browser_session_id", self._browser_session_id)
            self.context.set_shared_data("forms_found", self.forms_found)
            self.context.set_shared_data("urls_found", self.urls_found)
            self.context.set_shared_data("apis_found", self.apis_found)

        except Exception as e:
            self.logger.debug(f"Performance logging not available or failed: {e}")

    # ==========================================
    #             STATIC CRAWLING
    # ==========================================
    async def _crawl_static_async(self, start_url: str):
        q = deque([(start_url, 0)])
        seen = {start_url}
        limit = int(self.context.options.get('thread_count', 20))

        # DNS is resolved by the central policy and the connector receives
        # only approved numeric addresses. No independent aiohttp DNS lookup.
        resolver = AiohttpScopeResolver(self.context._scanner.network_policy)
        conn = aiohttp.TCPConnector(
            ssl=True,
            resolver=resolver,
            use_dns_cache=False,
            limit_per_host=min(max(1, limit), 16),
        )
        async with aiohttp.ClientSession(connector=conn) as session:
            tasks = set()
            while q or tasks:
                while q and len(tasks) < limit:
                    url, depth = q.popleft()
                    if depth > self.max_depth or not self._is_valid_target(url): continue

                    task = asyncio.create_task(self._process_url_async(url, depth, session))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)

                if not tasks: break
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)

                for task in done:
                    try:
                        new_links = task.result()
                        for u, d in new_links:
                            if u and u not in seen:
                                seen.add(u)
                                q.append((u, d))
                    except Exception as e:
                        self.logger.debug(f"Task error: {e}")

                # حفظ تدريجي
                if len(seen) % 20 == 0: self._save_state_to_context()

    async def _process_url_async(self, url: str, depth: int, session) -> list:
        """[إصلاح الخطأ 1 و 4 و النقص 3] استخراج الروابط الحالية فقط ومعالجة JS الخارجي."""
        content, content_type = await self._fetch_async(session, url)
        if not content: return []

        # Register every successfully fetched page as a first-class discovery node.
        self._record_page_inventory(url)

        # Extract navigation, forms, scripts and API-shaped resources from one parser.
        current_links, current_scripts = self._extract_from_content(content, url, content_type)

        # حفظها في السجل العام
        self.urls_found.add(url)
        self.urls_found.update(current_links)
        # JavaScript bundles are parsed for endpoint strings but remain static
        # assets in the graph; they are not application routes themselves.
        for script_url in current_scripts:
            self._record_asset_reference(script_url, url)

        # [إصلاح النقص 3] جلب وتحليل ملفات JS الخارجية
        script_tasks = []
        for s in current_scripts:
            if s not in self.scripts_parsed and self._is_valid_target(s):
                self.scripts_parsed.add(s)
                try:
                    js_coroutine = self._fetch_and_parse_js_async(
                        s, session, source_page=url
                    )
                except TypeError as exc:
                    # Preserve compatibility with legacy test doubles and wrappers
                    # that still expose the original two-argument method contract.
                    if "source_page" not in str(exc):
                        raise
                    js_coroutine = self._fetch_and_parse_js_async(s, session)
                script_tasks.append(asyncio.create_task(js_coroutine))
        if script_tasks: await asyncio.gather(*script_tasks)

        # إعادة الروابط المكتشفة حديثاً فقط لتضاف للـ Queue
        return [(l, depth + 1) for l in current_links]

    def _analyse_javascript(self, source: str, script_url: str, page_url: str):
        analysis = analyse_javascript(source, script_url, page_url, self.context)
        if not analysis:
            return None
        record_javascript_analysis(self.context, analysis)
        api_inventory = getattr(self, "apis_found", None)
        for item in analysis.get("endpoints", [])[:MAX_JS_ENDPOINTS]:
            if isinstance(item, dict) and item.get("url"):
                self.js_endpoints.add(item["url"])
                if callable(getattr(api_inventory, "add", None)):
                    api_inventory.add(item["url"])
        return analysis

    def _record_script_relationship(self, script_url: str, page_url: str):
        safe_script = self._scope_filtered_url(script_url, page_url)
        safe_page = self._scope_filtered_url(page_url, page_url)
        if not safe_script or not safe_page:
            return
        merger = getattr(self.context, "merge_javascript_analysis", None)
        if callable(merger):
            merger({
                "script_url": safe_script,
                "page_url": safe_page,
                "script_kind": "external",
                "endpoints": [],
                "imports": [],
            })

    async def _fetch_and_parse_js_async(
        self, script_url: str, session, source_page: str | None = None, depth: int = 0
    ):
        if depth > 2:
            return
        content, _ = await self._fetch_async(session, script_url)
        if not content:
            return
        page_url = source_page or self.context.target_url
        analysis = self._analyse_javascript(content, script_url, page_url)
        if not analysis:
            return
        if depth >= 2:
            return
        import_tasks = []
        for imported in analysis.get("imports", [])[:40]:
            if imported in self.scripts_parsed or len(self.scripts_parsed) >= 40:
                continue
            if not self._is_valid_target(imported):
                continue
            self.scripts_parsed.add(imported)
            self._record_asset_reference(imported, script_url)
            import_tasks.append(asyncio.create_task(
                self._fetch_and_parse_js_async(imported, session, source_page=page_url, depth=depth + 1)
            ))
        if import_tasks:
            await asyncio.gather(*import_tasks, return_exceptions=True)

    def _resolve_scoped_redirect(self, current_url: str, location: str) -> Optional[str]:
        """Resolve a redirect only when its destination remains in the approved crawl scope."""
        candidate = self._normalize_url(urljoin(current_url, location), current_url)
        if not candidate or not self._is_valid_target(candidate):
            self.logger.warning("Blocked crawler redirect outside approved scope.")
            return None
        return candidate

    async def _fetch_async(self, session, url: str) -> Tuple[Optional[str], str]:
        if self.polite_delay > 0:
            await asyncio.sleep(self.polite_delay)

        headers = {'User-Agent': random.choice(USER_AGENTS)}
        current_url = url

        # Follow redirects manually. The connector's resolver independently
        # validates and pins each destination immediately before connect().
        for _ in range(MAX_CRAWLER_REDIRECTS + 1):
            request_gate = getattr(self.context, "is_request_permitted", None)
            if callable(request_gate):
                permitted = request_gate(
                    "GET",
                    current_url,
                    {"headers": headers},
                    passive_discovery=True,
                )
            else:
                # Compatibility for isolated test doubles; production ScanContext
                # always delegates to EthicalSecurityScannerV7._safe_request_permitted.
                permitted = is_critical_route_discovery_allowed(
                    current_url,
                    getattr(self.context, "options", {}),
                    method="GET",
                    request_kwargs={"headers": headers},
                )
            if not permitted:
                self.logger.info("Skipped crawler GET blocked by central request policy.")
                return None, ""
            try:
                parsed = urlparse(current_url)
                self.context.resolve_outbound_endpoint(
                    parsed.hostname or "",
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    parsed.scheme,
                    "http",
                )
                if not self.context.consume_network_operation("crawler_http"):
                    return None, ""
                remaining_value = getattr(self.context, "remaining_scan_seconds", 0)
                remaining = remaining_value() if callable(remaining_value) else float(remaining_value or 0)
                if remaining <= 0:
                    return None, ""
                request_timeout = aiohttp.ClientTimeout(
                    total=max(
                        0.05,
                        min(
                            float(self.context.options.get('timeout', 10)),
                            remaining,
                        ),
                    )
                )
                async with session.get(
                    current_url,
                    allow_redirects=False,
                    timeout=request_timeout,
                    headers=headers
                ) as response:
                    if response.status in (301, 302, 303, 307, 308):
                        location = response.headers.get('Location')
                        if not location:
                            return None, ""
                        next_url = self._resolve_scoped_redirect(current_url, location)
                        if not next_url:
                            return None, ""
                        current_url = next_url
                        continue

                    content_type = response.headers.get('Content-Type', '')
                    if response.status == 200 and self._is_textual_content_type(content_type):
                        # Bound decoded bytes while streaming; aiohttp automatically
                        # decompresses supported encodings before chunks reach us.
                        limit = (
                            MAX_CRAWLER_JS_BYTES
                            if "javascript" in content_type.lower() or current_url.lower().split("?", 1)[0].endswith((".js", ".mjs", ".cjs"))
                            else MAX_CRAWLER_TEXT_BYTES
                        )
                        try:
                            declared = int(response.headers.get("Content-Length", "0") or "0")
                        except (TypeError, ValueError):
                            declared = 0
                        if declared > limit:
                            return None, ""
                        body = bytearray()
                        stream = getattr(response, "content", None)
                        if stream is not None and hasattr(stream, "iter_chunked"):
                            async for chunk in stream.iter_chunked(65536):
                                if not chunk:
                                    continue
                                if len(body) + len(chunk) > limit:
                                    return None, ""
                                body.extend(chunk)
                            encoding = getattr(response, "charset", None) or "utf-8"
                            return body.decode(encoding, errors="replace"), content_type
                        # Compatibility for minimal test doubles; production aiohttp
                        # responses always use the bounded streaming branch above.
                        raw = await response.text()
                        encoded = raw.encode("utf-8", "replace")
                        if len(encoded) > limit:
                            return None, ""
                        return raw, content_type
                    return None, ""
            except Exception as exc:
                self.logger.debug("Async fetch blocked or failed for %s: %s", current_url, exc)
                return None, ""

        self.logger.warning("Crawler redirect limit reached for %s", url)
        return None, ""

    def _fetch_sync(self, url: str):
        """GET a crawl resource with the same bounded, scope-checked redirect policy as async mode."""
        current_url = url
        for _ in range(MAX_CRAWLER_REDIRECTS + 1):
            if not self._is_valid_target(current_url):
                return None
            if is_stateful_request_target(current_url):
                return None
            if not is_critical_route_discovery_allowed(
                current_url,
                getattr(self.context, "options", {}),
                method="GET",
            ):
                return None
            response = self.context.make_request(
                "get",
                current_url,
                headers={"User-Agent": random.choice(USER_AGENTS)},
                allow_redirects=False,
                stream=True,
                passive_discovery=True,
            )
            if response is None:
                return None
            status = int(getattr(response, "status_code", 0) or 0)
            if status not in {301, 302, 303, 307, 308}:
                return response
            location = str((getattr(response, "headers", {}) or {}).get("Location", "") or "").strip()
            if not location:
                return response
            next_url = self._resolve_scoped_redirect(current_url, location)
            try:
                response.close()
            except Exception:
                pass
            if not next_url:
                return None
            current_url = next_url
        self.logger.warning("Crawler redirect limit reached.")
        return None

    @staticmethod
    def _read_bounded_sync_response(response, max_bytes: int) -> Optional[str]:
        """Read a streamed crawler response under a decoded-byte limit and close it."""
        if response is None:
            return None
        try:
            limit = int(max_bytes)
            if limit <= 0:
                return None
            headers = getattr(response, "headers", {}) or {}
            try:
                declared_length = int(headers.get("Content-Length", 0) or 0)
            except (TypeError, ValueError):
                declared_length = 0
            if declared_length > limit:
                return None

            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                body = bytearray()
                for chunk in iterator(chunk_size=65536):
                    if not chunk:
                        continue
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        chunk = str(chunk).encode("utf-8", "replace")
                    if len(body) + len(chunk) > limit:
                        return None
                    body.extend(chunk)
                encoding = str(getattr(response, "encoding", None) or "utf-8")
                try:
                    return bytes(body).decode(encoding, errors="replace")
                except LookupError:
                    return bytes(body).decode("utf-8", errors="replace")

            # Compatibility for small test doubles and non-requests response adapters.
            # Production requests.Response objects use the streaming branch above.
            raw = getattr(response, "text", "") or ""
            if not isinstance(raw, str):
                raw = str(raw)
            if len(raw.encode("utf-8", "replace")) > limit:
                return None
            return raw
        except Exception:
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

    def _fetch_and_parse_js_sync(
        self, script_url: str, source_page: str | None = None, depth: int = 0
    ):
        """Fallback-mode JS analysis uses the same parser, budgets and page relationships."""
        if depth > 2 or not self._is_valid_target(script_url):
            return
        safe_script = self._scope_filtered_url(script_url, source_page or self.context.target_url)
        if not safe_script:
            return
        response = self._fetch_sync(safe_script)
        if not got_response(response):
            close = getattr(response, "close", None)
            if callable(close):
                close()
            return
        content_type = str((getattr(response, "headers", {}) or {}).get("Content-Type", "")).lower()
        if not self._is_textual_content_type(content_type):
            close = getattr(response, "close", None)
            if callable(close):
                close()
            return
        source = self._read_bounded_sync_response(response, MAX_CRAWLER_JS_BYTES)
        if source is None or not source:
            return
        page_url = source_page or self.context.target_url
        analysis = self._analyse_javascript(source, safe_script, page_url)
        if not analysis or depth >= 2:
            return
        for imported in analysis.get("imports", [])[:40]:
            if imported in self.scripts_parsed or len(self.scripts_parsed) >= 40:
                continue
            if not self._is_valid_target(imported):
                continue
            self.scripts_parsed.add(imported)
            self._record_asset_reference(imported, safe_script)
            self._fetch_and_parse_js_sync(imported, source_page=page_url, depth=depth + 1)

    def _crawl_static_sync(self, start_url: str):
        """Synchronous fallback with bounded fetches and parity for external-JS discovery."""
        q = deque([(start_url, 0)])
        seen = {start_url}

        while q:
            current_url, depth = q.popleft()
            if depth > self.max_depth or not self._is_valid_target(current_url):
                continue

            self.urls_found.add(current_url)
            if self.polite_delay > 0:
                time.sleep(self.polite_delay)

            response = self._fetch_sync(current_url)
            if not got_response(response):
                close = getattr(response, "close", None)
                if callable(close):
                    close()
                continue

            ct = str((getattr(response, "headers", {}) or {}).get("Content-Type", "")).lower()
            if not self._is_textual_content_type(ct):
                close = getattr(response, "close", None)
                if callable(close):
                    close()
                continue

            path = urlparse(current_url).path.lower()
            is_javascript = (
                "javascript" in ct
                or path.endswith((".js", ".mjs", ".cjs"))
            )
            body_limit = MAX_CRAWLER_JS_BYTES if is_javascript else MAX_CRAWLER_TEXT_BYTES
            body = self._read_bounded_sync_response(response, body_limit)
            if body is None or not body:
                continue

            self._record_page_inventory(current_url)
            new_links, script_urls = self._extract_from_content(body, current_url, ct)
            self.urls_found.update(new_links)
            for script_url in sorted(script_urls)[:40]:
                if script_url not in self.scripts_parsed and len(self.scripts_parsed) < 40:
                    self.scripts_parsed.add(script_url)
                    self._fetch_and_parse_js_sync(script_url, source_page=current_url)

            for link in new_links:
                if link not in seen:
                    seen.add(link)
                    q.append((link, depth + 1))

            if len(seen) % 10 == 0:
                self._save_state_to_context()

    # ==========================================
    #             UTILITY & PARSING
    # ==========================================
    @staticmethod
    def _is_textual_content_type(content_type: str) -> bool:
        value = str(content_type or "").lower().split(";", 1)[0].strip()
        return (
            any(value.startswith(prefix) for prefix in TEXT_MIME_PREFIXES)
                        or bool(re.match(r"application/[^/;]+\+(?:json|xml|yaml)$", value))
        )

    def _parse_and_store_from_content(self, content: str, base_url: str, content_type: str):
        """وظيفة مركزية لتحليل المحتوى وتخزين البيانات في الوحدة."""
        links, scripts = self._extract_from_content(content, base_url, content_type)
        for script_url in scripts:
            self._record_asset_reference(script_url, base_url)
        self.urls_found.update(links)

    def _extract_from_content(self, content: str, base_url: str, content_type: str) -> Tuple[Set[str], Set[str]]:
        """[إصلاح النقص 4] يستخرج البيانات ويعيدها دون تعديل الحالة العامة مباشرة."""
        links, scripts = set(), set()

        content_type = str(content_type or "").lower()
        if "css" in content_type:
            # CSS assets are inventoried separately; they are not queued as pages
            # and never cause the crawler to fetch external font/image URLs.
            references = set()
            for match in CSS_URL_RE.finditer(content):
                reference = (match.group("url") or "").strip()
                if reference and not reference.lower().startswith(("data:", "blob:", "javascript:", "#")):
                    references.add(reference)
            for match in CSS_IMPORT_RE.finditer(content):
                reference = (match.group("url") or "").strip()
                if reference and not reference.lower().startswith(("data:", "blob:", "javascript:", "#")):
                    references.add(reference)
            for reference in list(references)[:200]:
                self._record_asset_reference(reference, base_url)
            return set(), set()

        # JSON, JSON:API, GraphQL JSON and vendor +json documents.
        if 'json' in content_type:
            try:
                self._extract_apis_from_json(json.loads(content), base_url)
            except Exception:
                pass
            return set(), set()

        parser = 'lxml' if 'xml' in content_type else 'html.parser'
        try:
            soup = BeautifulSoup(content, parser)
        except Exception:
            return set(), set()

        # Navigation elements become routes. Resource links (stylesheets,
        # icons, manifests, preload links) stay in the static asset inventory.
        for tag in soup.find_all(['a', 'area'], href=True):
            norm = self._normalize_url(tag.get('href'), base_url)
            safe = self._scope_filtered_url(norm, base_url) if norm else None
            if safe:
                links.add(safe)

        # Embedded documents are separate navigable surfaces and expose src,
        # not href. Keep them in the page inventory when they remain in scope.
        for tag in soup.find_all('iframe', src=True):
            norm = self._normalize_url(tag.get('src') or '', base_url)
            safe = self._scope_filtered_url(norm, base_url) if norm else None
            if safe:
                links.add(safe)

        page_inventory = self.context.get_shared_data("page_inventory")
        if page_inventory is None:
            page_inventory = set()
        safe_page = self._scope_filtered_url(base_url, base_url)
        if safe_page:
            page_inventory.add(safe_page)
            self.context.set_shared_data("page_inventory", page_inventory)

        for tag in soup.find_all('link', href=True):
            href = str(tag.get('href') or '').strip()
            rel = {str(item).casefold() for item in (tag.get('rel') or [])}
            resource_url = urljoin(base_url, href)
            suffix = os.path.splitext(urlparse(resource_url).path.casefold())[1]
            is_script = (
                "modulepreload" in rel
                or ("preload" in rel and str(tag.get("as") or "").casefold() == "script")
                or suffix in {".js", ".mjs", ".cjs"}
            )
            if rel.intersection({
                'stylesheet', 'icon', 'shortcut', 'apple-touch-icon', 'manifest',
                'preload', 'modulepreload', 'prefetch'
            }) or suffix in STATIC_ASSET_EXTENSIONS:
                asset_url = self._record_asset_reference(href, base_url)
                if is_script and asset_url:
                    scripts.add(asset_url)
                    self._record_script_relationship(asset_url, base_url)

        inline_sources = []
        for tag in soup.find_all('script'):
            src = tag.get("src") or tag.get("data-src") or tag.get("data-module-src")
            if src:
                norm = self._record_asset_reference(str(src), base_url)
                if norm:
                    scripts.add(norm)
                    self._record_script_relationship(norm, base_url)
            else:
                script_text = tag.string or tag.get_text() or ""
                if script_text.strip():
                    inline_sources.append(script_text)

            # Import maps reveal dynamically loaded modules without executing scripts.
            if str(tag.get("type") or "").casefold() == "importmap":
                try:
                    import_map = json.loads(tag.string or tag.get_text() or "{}")
                    imports = import_map.get("imports", {}) if isinstance(import_map, dict) else {}
                    if isinstance(imports, dict):
                        for reference in list(imports.values())[:100]:
                            if not isinstance(reference, str):
                                continue
                            asset_url = self._record_asset_reference(reference, base_url)
                            if asset_url and urlparse(asset_url).path.casefold().endswith((".js", ".mjs", ".cjs")):
                                scripts.add(asset_url)
                                self._record_script_relationship(asset_url, base_url)
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass

        for form in soup.find_all('form'):
            details = self._parse_form(form, base_url)
            if details and not any(
                    f['url'] == details['url'] and f['method'] == details['method']
                    and f.get("page_url") == details.get("page_url")
                    for f in self.forms_found):
                self.forms_found.append(details)

        for script_text in inline_sources[:100]:
            self._analyse_javascript(script_text, base_url, base_url)

        return links, scripts

    def _parse_form(self, form_tag, base_url: str) -> Optional[dict]:
        """[إصلاح النقص 13] استخراج تفاصيل أعمق للنماذج."""
        action = form_tag.get('action', '') or base_url
        method = form_tag.get('method', 'get').lower()
        inputs = []
        for i in form_tag.find_all(['input', 'textarea', 'select']):
            if i.get('name'):
                inputs.append({
                    'name': i.get('name'),
                    'type': i.get('type', 'text'),
                    'value': i.get('value', ''),
                    'class': ' '.join(i.get('class', [])),
                    'id': i.get('id', '')
                })

        norm_url = self._normalize_url(action, base_url)
        safe_url = self._scope_filtered_url(norm_url, base_url) if norm_url else None
        if safe_url:
            # Never persist input values: hidden defaults may contain session or personal data.
            for item in inputs:
                item.pop("value", None)
            return {
                'url': safe_url,
                'page_url': self._scope_filtered_url(base_url, base_url),
                'method': method,
                'source': 'html_form',
                'inputs': inputs,
            }
        return None

    def _extract_apis_from_json(self, data, base_url):
        """يستخرج مسارات API من استجابات JSON."""
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, str) and (v.startswith('http') or v.startswith('/')):
                    norm = self._normalize_url(v, base_url)
                    safe = self._scope_filtered_url(norm, base_url) if norm else None
                    if safe:
                        self.apis_found.add(safe)
                else:
                    self._extract_apis_from_json(v, base_url)
        elif isinstance(data, list):
            for item in data: self._extract_apis_from_json(item, base_url)

    def _parse_sitemap(self, base_url: str, declared_sitemaps=None):
        """Use the shared bounded sitemap-index walker instead of a one-file parser."""
        declared = declared_sitemaps
        if declared is None:
            declared = self.context.get_shared_data("robots_sitemap_urls", []) or []
        return discover_sitemaps(self.context, declared_sitemaps=declared, logger=self.logger)

    def _normalize_url(self, url: str, base_url: str) -> Optional[str]:
        if not isinstance(url, str): return None
        try:
            full_url = urljoin(base_url, url.strip())
            p = urlparse(full_url)
            path = p.path.rstrip('/') or '/'
            return p._replace(fragment="").geturl()
        except Exception:
            return None

    def _is_valid_target(self, url: str) -> bool:
        """[إصلاح النقص 5] إضافة دعم robots.txt مرة أخرى."""
        if not url: return False
        try:
            p = urlparse(url)
            host = (p.hostname or '').lower().rstrip('.')
            if p.scheme not in ('http', 'https') or not host:
                return False
            if not self.context.is_in_scope(url):
                return False
            if any(p.path.lower().endswith(ext) for ext in BINARY_EXT_BLACKLIST):
                return False
            return self._respect_robots(url)
        except Exception:
            return False

    def _respect_robots(self, url: str) -> bool:
        domain = urlparse(url).netloc
        if domain not in self.robot_parsers:
            robots_url = urljoin(url, '/robots.txt')
            rp = RobotFileParser(robots_url)
            try:
                # Do not let RobotFileParser.read() open its own unguarded socket.
                response = self.context.make_request('get', robots_url)
                if response is not None and response.status_code == 200:
                    rp.parse(response.text.splitlines())
                else:
                    rp.parse([])
            except Exception as exc:
                self.logger.debug("robots.txt retrieval failed for %s: %s", domain, exc)
                rp.parse([])
            self.robot_parsers[domain] = rp

        ua = random.choice(USER_AGENTS)
        return self.robot_parsers[domain].can_fetch(ua, url)

    def _extract_js_endpoints(self, text: str, base_url: str) -> Set[str]:
        analysis = self._analyse_javascript(text, base_url, base_url)
        return {
            item["url"] for item in (analysis or {}).get("endpoints", [])
            if isinstance(item, dict) and item.get("url")
        }
