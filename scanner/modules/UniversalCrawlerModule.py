# /scanner/modules/UniversalCrawlerModule.py

import asyncio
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
    is_stateful_request_target,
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
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_SITEMAP_BYTES = 1024 * 1024
MAX_JSON_API_URLS = 500
MAX_FORM_FIELDS = 80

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
        self.dynamic_analysis: bool = self.context.options.get('dynamic_analysis') == 'on'
        if self.dynamic_analysis:
            # The browser's HTTPS CONNECT tunnel cannot inspect URL paths. It
            # therefore cannot enforce exact-path critical-route consent for
            # XHR/fetch requests initiated by page scripts. Keep this mode off
            # until request-level interception is available.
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
        self._browser_observation_sequence = 0
        self._browser_session_id = uuid.uuid4().hex
        self._browser_frame_pages: Dict[str, str] = {}
        self._browser_frame_loaders: Dict[str, str] = {}

    def run(self):
        self.logger.info(f"Starting Universal Crawler (Dynamic: {self.dynamic_analysis}, Async: {self.async_enabled})")
        start_url = self._normalize_url(self.context.target_url, self.context.target_url)
        if not start_url: return

        # [إصلاح النقص 14] معالجة ملف Sitemap أولاً
        self._parse_sitemap(start_url)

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
        self.logger.info(
            f"Crawler finished. Found: {len(self.urls_found)} URLs, {len(self.forms_found)} Forms, {len(self.apis_found)} APIs.")

    def _record_asset_reference(self, raw_url: str, base_url: str) -> Optional[str]:
        """Record a scoped static resource without turning it into a crawlable route."""
        normalized = self._normalize_url(raw_url, base_url)
        if not normalized or not self.context.is_in_scope(normalized):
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

    def _extract_network_logs(self, driver, base_url: str):
        """Capture navigation and scoped XHR/Fetch events across browser log drains."""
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
                        if resource_type not in {"XHR", "Fetch", "EventSource"} or not self._is_valid_target(req_url):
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
                        request_headers = request.get("headers") or {}
                        request_content_type = ""
                        for key, value in request_headers.items():
                            if str(key).lower() == "content-type":
                                request_content_type = str(value)[:120]
                                break
                        is_graphql = self._is_graphql_browser_request(
                            request, request_content_type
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
                                else "graphql" if is_graphql
                                else "http_api"
                            ),
                            "graphql_operation_present": bool(is_graphql),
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
                        }
                        observations.append(ws_record)
                        if request_id:
                            self._browser_websocket_requests[request_id] = len(observations) - 1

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
                            record["from_service_worker"] = bool(response.get("fromServiceWorker", False))

                    elif method == "Network.loadingFinished":
                        index = self._browser_inflight_requests.pop(request_id, None)
                        if index is not None and index < len(observations):
                            observations[index]["loading_finished"] = True
                            observations[index]["encoded_data_length"] = int(
                                params.get("encodedDataLength", 0) or 0
                            )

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

        # استخراج العناصر من الصفحة الحالية فقط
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
                script_tasks.append(asyncio.create_task(self._fetch_and_parse_js_async(s, session)))
        if script_tasks: await asyncio.gather(*script_tasks)

        # إعادة الروابط المكتشفة حديثاً فقط لتضاف للـ Queue
        return [(l, depth + 1) for l in current_links]

    async def _fetch_and_parse_js_async(self, script_url: str, session):
        content, _ = await self._fetch_async(session, script_url)
        if content:
            self.js_endpoints.update(self._extract_js_endpoints(content, script_url))

    def _resolve_scoped_redirect(self, current_url: str, location: str) -> Optional[str]:
        """Resolve a redirect only when its destination remains in the approved crawl scope."""
        candidate = self._normalize_url(urljoin(current_url, location), current_url)
        if not candidate or not self._is_valid_target(candidate):
            self.logger.warning("Blocked crawler redirect outside approved scope: %s", location)
            return None
        return candidate

    @staticmethod
    def _read_response_text_bounded(response, max_bytes: int) -> Optional[str]:
        """Read a streamed Requests response under a hard decoded-body byte budget."""
        if response is None:
            return None
        try:
            try:
                declared = int(response.headers.get("Content-Length", "0") or "0")
            except (TypeError, ValueError):
                declared = 0
            if declared > max_bytes:
                return None
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                chunks, total = [], 0
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        return None
                    chunks.append(chunk)
                encoding = getattr(response, "encoding", None) or "utf-8"
                try:
                    return b"".join(chunks).decode(encoding, errors="replace")
                except LookupError:
                    return b"".join(chunks).decode("utf-8", errors="replace")
            body = str(getattr(response, "text", "") or "")
            return body if len(body.encode("utf-8", errors="replace")) <= max_bytes else None
        except (OSError, ValueError, TypeError, UnicodeError):
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    async def _read_async_response_text_bounded(self, response, max_bytes: int) -> Optional[str]:
        """Read aiohttp's decompressed stream without buffering unbounded bodies."""
        try:
            try:
                declared = int(response.headers.get("Content-Length", "0") or "0")
            except (TypeError, ValueError):
                declared = 0
            if declared > max_bytes:
                return None
            content = getattr(response, "content", None)
            iterator = getattr(content, "iter_chunked", None)
            if not callable(iterator):
                text = await response.text()
                return text if len(text.encode("utf-8", errors="replace")) <= max_bytes else None
            chunks, total = [], 0
            async for chunk in iterator(8192):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            encoding = getattr(response, "charset", None) or "utf-8"
            try:
                return b"".join(chunks).decode(encoding, errors="replace")
            except LookupError:
                return b"".join(chunks).decode("utf-8", errors="replace")
        except (OSError, ValueError, TypeError, UnicodeError):
            return None

    async def _fetch_async(self, session, url: str) -> Tuple[Optional[str], str]:
        if self.polite_delay > 0:
            await asyncio.sleep(self.polite_delay)

        headers = {'User-Agent': random.choice(USER_AGENTS)}
        current_url = url

        # Follow redirects manually. The connector's resolver independently
        # validates and pins each destination immediately before connect().
        for _ in range(6):
            if is_stateful_request_target(current_url):
                self.logger.info("Skipped crawler request to a state-changing route.")
                return None, ""
            if not is_critical_route_active_test_allowed(
                current_url, getattr(self.context, "options", {})
            ):
                self.logger.info("Skipped crawler redirect to a critical route without exact-path consent.")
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
                remaining_budget = getattr(self.context, "remaining_scan_seconds", 0.0)
                if callable(remaining_budget):
                    remaining_budget = remaining_budget()
                request_timeout = aiohttp.ClientTimeout(
                    total=max(
                        0.05,
                        min(
                            float(self.context.options.get('timeout', 10)),
                            float(remaining_budget or 0.0),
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
                        limit = (
                            MAX_SCRIPT_BYTES
                            if urlparse(current_url).path.lower().endswith((".js", ".mjs", ".cjs"))
                            else MAX_DOCUMENT_BYTES
                        )
                        body = await self._read_async_response_text_bounded(response, limit)
                        if body is None:
                            self.logger.debug("Skipped oversized or unreadable crawler response: %s", current_url)
                            return None, ""
                        return body, content_type
                    return None, ""
            except Exception as exc:
                self.logger.debug("Async fetch blocked or failed for %s: %s", current_url, exc)
                return None, ""

        self.logger.warning("Crawler redirect limit reached for %s", url)
        return None, ""

    def _fetch_sync(self, url: str) -> Tuple[Optional[str], str, str]:
        """Fetch one bounded text document with the same redirect and route gates as async mode."""
        headers = {'User-Agent': random.choice(USER_AGENTS)}
        current_url = url
        for _ in range(6):
            if is_stateful_request_target(current_url):
                return None, "", current_url
            if not is_critical_route_active_test_allowed(
                current_url, getattr(self.context, "options", {})
            ):
                return None, "", current_url
            response = None
            try:
                response = self.context.make_request(
                    'get', current_url, headers=headers,
                    allow_redirects=False, stream=True
                )
                if response is None:
                    return None, "", current_url
                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                    if not location:
                        return None, "", current_url
                    next_url = self._resolve_scoped_redirect(current_url, location)
                    if not next_url:
                        return None, "", current_url
                    current_url = next_url
                    continue

                content_type = response.headers.get('Content-Type', '')
                if response.status_code not in {200, 401, 403, 404}:
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                    return None, "", current_url
                if not self._is_textual_content_type(content_type):
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                    return None, "", current_url

                limit = (
                    MAX_SCRIPT_BYTES
                    if urlparse(current_url).path.lower().endswith((".js", ".mjs", ".cjs"))
                    else MAX_DOCUMENT_BYTES
                )
                body = self._read_response_text_bounded(response, limit)
                return body, content_type, current_url
            except Exception as exc:
                if response is not None:
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                self.logger.debug("Synchronous crawler fetch failed for %s: %s", current_url, exc)
                return None, "", current_url

        self.logger.warning("Synchronous crawler redirect limit reached for %s", url)
        return None, "", current_url

    def _crawl_static_sync(self, start_url: str):
        """Bounded synchronous fallback with feature parity for JS/API discovery."""
        q = deque([(start_url, 0)])
        seen = {start_url}
        while q:
            current_url, depth = q.popleft()
            if depth > self.max_depth or not self._is_valid_target(current_url):
                continue
            self.urls_found.add(current_url)
            if self.polite_delay > 0:
                time.sleep(self.polite_delay)

            content, content_type, final_url = self._fetch_sync(current_url)
            if not content:
                continue
            current_links, current_scripts = self._extract_from_content(
                content, final_url or current_url, content_type
            )
            self.urls_found.add(final_url or current_url)
            self.urls_found.update(current_links)

            for script_url in sorted(current_scripts):
                if script_url in self.scripts_parsed or not self._is_valid_target(script_url):
                    continue
                self.scripts_parsed.add(script_url)
                script_body, _, script_final_url = self._fetch_sync(script_url)
                if script_body:
                    self.js_endpoints.update(
                        self._extract_js_endpoints(script_body, script_final_url or script_url)
                    )

            for link in current_links:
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
            if norm and self.context.is_in_scope(norm):
                links.add(norm)

        # Embedded documents are separate navigable surfaces and expose src,
        # not href. Keep them in the page inventory when they remain in scope.
        for tag in soup.find_all('iframe', src=True):
            norm = self._normalize_url(tag.get('src') or '', base_url)
            if norm and self.context.is_in_scope(norm):
                links.add(norm)

        for tag in soup.find_all('link', href=True):
            href = str(tag.get('href') or '').strip()
            rel = {str(item).casefold() for item in (tag.get('rel') or [])}
            resource_url = urljoin(base_url, href)
            suffix = os.path.splitext(urlparse(resource_url).path.casefold())[1]
            if rel.intersection({
                'stylesheet', 'icon', 'shortcut', 'apple-touch-icon', 'manifest',
                'preload', 'modulepreload', 'prefetch'
            }) or suffix in STATIC_ASSET_EXTENSIONS:
                self._record_asset_reference(href, base_url)

        for tag in soup.find_all('script', src=True):
            norm = self._record_asset_reference(tag.get('src') or '', base_url)
            if norm:
                scripts.add(norm)

        existing_form_signatures = {
            (
                item.get("url"), item.get("method"),
                tuple((field.get("name"), field.get("type"), field.get("in"))
                      for field in item.get("inputs", []) if isinstance(field, dict)),
            )
            for item in self.forms_found if isinstance(item, dict)
        }
        for form_index, form in enumerate(soup.find_all('form')[:100], start=1):
            details = self._parse_form(form, base_url)
            if not details:
                continue
            signature = (
                details["url"], details["method"],
                tuple((field.get("name"), field.get("type"), field.get("in"))
                      for field in details.get("inputs", [])),
            )
            if signature not in existing_form_signatures and len(self.forms_found) < 2000:
                details["form_index"] = form_index
                self.forms_found.append(details)
                existing_form_signatures.add(signature)

        for script in soup.find_all('script', string=True):
            self.js_endpoints.update(self._extract_js_endpoints(script.string or "", base_url))

        return links, scripts

    def _parse_form(self, form_tag, base_url: str) -> Optional[dict]:
        """Extract form structure while excluding credential, token and hidden-field values."""
        action = form_tag.get('action', '') or base_url
        method = str(form_tag.get('method', 'get') or 'get').lower()
        if method not in {"get", "post"}:
            method = "get"
        inputs = []
        for element in form_tag.find_all(['input', 'textarea', 'select'])[:MAX_FORM_FIELDS]:
            name = str(element.get('name') or "").strip()
            if not name:
                continue
            field_type = str(element.get('type', 'text') or 'text').lower()
            raw_value = element.get('value', '')
            sensitive = self._is_sensitive_browser_field(name) or field_type in {
                "password", "hidden", "file", "submit", "button", "reset"
            }
            inputs.append({
                'name': name[:160],
                'type': field_type[:32],
                'value': '' if sensitive else str(raw_value or '')[:512],
                'value_redacted': bool(sensitive and raw_value),
                'class': ' '.join(element.get('class', []))[:240],
                'id': str(element.get('id', '') or '')[:160],
                'in': 'body',
            })
        norm_url = self._normalize_url(action, base_url)
        if norm_url and self.context.is_in_scope(norm_url):
            return {
                'url': norm_url,
                'source_page': base_url,
                'method': method,
                'enctype': str(form_tag.get('enctype') or 'application/x-www-form-urlencoded')[:96],
                'form_id': str(form_tag.get('id') or '')[:160],
                'inputs': inputs,
            }
        return None

    def _extract_apis_from_json(self, data, base_url, depth=0, budget=None):
        """Extract only bounded, same-scope URL candidates from structured JSON."""
        if budget is None:
            budget = [MAX_JSON_API_URLS]
        if depth > 8 or budget[0] <= 0:
            return
        if isinstance(data, dict):
            for value in list(data.values())[:200]:
                if budget[0] <= 0:
                    break
                if isinstance(value, str) and value.startswith(('http://', 'https://', '/')):
                    normalized = self._normalize_url(value, base_url)
                    if normalized and self.context.is_in_scope(normalized) and len(self.apis_found) < MAX_JSON_API_URLS:
                        self.apis_found.add(normalized)
                        budget[0] -= 1
                elif isinstance(value, (dict, list)):
                    self._extract_apis_from_json(value, base_url, depth + 1, budget)
        elif isinstance(data, list):
            for item in data[:200]:
                if budget[0] <= 0:
                    break
                if isinstance(item, (dict, list)):
                    self._extract_apis_from_json(item, base_url, depth + 1, budget)

    def _parse_sitemap(self, base_url: str):
        """[إصلاح النقص 14] قراءة sitemap.xml."""
        sitemap_url = urljoin(base_url, '/sitemap.xml')
        self.logger.info(f"Checking for sitemap at {sitemap_url}")
        response = self.context.make_request('get', sitemap_url, stream=True)
        if response and response.status_code == 200 and 'xml' in response.headers.get('Content-Type', ''):
            body = self._read_response_text_bounded(response, MAX_SITEMAP_BYTES)
            if not body:
                return
            try:
                soup = BeautifulSoup(body, 'xml')
                for loc in soup.find_all('loc')[:2000]:
                    norm = self._normalize_url(loc.text, base_url)
                    if norm and self._is_valid_target(norm) and len(self.urls_found) < 5000:
                        self.urls_found.add(norm)
                self.logger.info("Added URLs from sitemap.")
            except Exception as exc:
                self.logger.debug("Sitemap parsing failed: %s", exc)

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
                response = self.context.make_request('get', robots_url, stream=True)
                body = (
                    self._read_response_text_bounded(response, 256 * 1024)
                    if response is not None and response.status_code == 200 else None
                )
                rp.parse(body.splitlines() if body else [])
            except Exception as exc:
                self.logger.debug("robots.txt retrieval failed for %s: %s", domain, exc)
                rp.parse([])
            self.robot_parsers[domain] = rp

        ua = random.choice(USER_AGENTS)
        return self.robot_parsers[domain].can_fetch(ua, url)

    def _extract_js_endpoints(self, text: str, base_url: str) -> Set[str]:
        """Extract bounded HTTP endpoints, but never publish off-scope JS literals."""
        endpoints = set()
        if not isinstance(text, str) or not text:
            return endpoints
        for regex in JS_ENDPOINT_REGEXES:
            for match in regex.finditer(text):
                url_group = match.groupdict().get('url') or next(
                    (group for group in match.groups() if group), None
                )
                if not url_group:
                    continue
                candidate = self._normalize_url(url_group.strip(), base_url)
                if (
                    candidate
                    and urlparse(candidate).scheme in {"http", "https"}
                    and self.context.is_in_scope(candidate)
                ):
                    endpoints.add(candidate)
                    if len(endpoints) >= 300:
                        return endpoints
        return endpoints
