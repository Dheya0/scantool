"""Application-derived hidden input discovery.

No fixed parameter dictionary is used. Candidate names are inferred from the
target's own routes, sibling request shapes, discovered forms, browser network
metadata, API schemas and shipped JavaScript. Each candidate is compared against
an unknown-name control so generic query handling is not mislabeled as discovery.
"""
import hashlib
import logging
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from difflib import SequenceMatcher
from typing import Dict, List
from urllib.parse import (
    parse_qs, unquote, urlencode, urljoin, urlparse, urlunparse,
)

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


class ParameterMiningModule(ScannerModule):
    PHASE = 3

    MAX_CONTEXTUAL_CANDIDATES = 48
    MAX_CANDIDATES_PER_URL = 72
    MAX_REQUESTS_PER_SCAN = 320
    MAX_URLS = 24
    MAX_JS_FILES = 8
    MAX_JS_BYTES = 100_000
    MAX_RESPONSE_BYTES = 24_000

    # These are naming transformations, not a list of parameter names.
    DYNAMIC_SUFFIXES = (
        "id", "type", "status", "role", "owner", "scope", "fields", "expand",
        "page", "limit", "sort", "order", "include",
    )
    DYNAMIC_PREFIXES = ("is", "has", "with", "include", "show")
    GENERIC_ROUTE_TOKENS = {
        "api", "v1", "v2", "v3", "www", "static", "assets",
        "public", "private", "index", "html", "json", "js", "css",
    }
    SENSITIVE_TOKENS = {
        "password", "passwd", "secret", "token", "session", "cookie",
        "authorization", "credential", "apikey", "privatekey", "csrf",
        "signature", "command", "cmd", "shell", "exec", "process",
        "webhook", "callback", "redirect", "payment", "transfer",
    }
    JS_KEY_PATTERNS = (
        re.compile(r"""(?i)(?:URLSearchParams|\.append|\.set|\.get)\s*\(\s*["']([\w.-]{2,60})["']"""),
        re.compile(r"""(?i)(?:params|data|query|filters|variables|payload)\s*[:=]\s*\{[^}]{0,1400}?["']([\w.-]{2,60})["']\s*:"""),
        re.compile(r"""(?i)["']([\w.-]{2,60})["']\s*:\s*(?:encodeURIComponent|JSON\.stringify|[A-Za-z_$][\w$]*\.)"""),
        re.compile(r"""(?i)[?&]([\w.-]{2,60})="""),
    )

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(8, max(1, int(self.context.options.get("thread_count", 6))))
        self.max_urls = min(self.MAX_URLS, max(1, int(self.context.options.get("param_mining_urls", 20))))
        self._request_budget = min(
            self.MAX_REQUESTS_PER_SCAN,
            max(40, int(self.context.options.get("param_mining_request_budget", 240))),
        )
        self._request_count = 0
        self._request_lock = threading.Lock()
        self._vocabulary_lock = threading.Lock()
        self._js_vocabulary = None
        self.length_ratio = 0.04

    def run(self):
        self.logger.info("Starting application-derived hidden-input discovery...")
        urls = self._candidate_urls()
        if not urls:
            self.logger.info("No in-scope URL candidates available for input discovery.")
            return

        discovered = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._mine_url, url): url
                for url in urls
            }
            for future in as_completed(futures):
                try:
                    discovered.extend(future.result() or [])
                except Exception as exc:
                    self.logger.warning(
                        "Input discovery failed for %s: %s", futures[future], exc,
                        exc_info=True,
                    )

        self.context.set_shared_data("hidden_parameters_found", discovered)
        self.context.set_shared_data("parameter_mining_summary", {
            "urls_tested": len(urls),
            "undocumented_inputs_found": len(discovered),
            "candidate_generation": "application_derived_semantic_grammar",
            "fixed_parameter_dictionary_used": False,
            "unknown_name_control_used": True,
            "requests_sent": self._request_count,
            "request_budget": self._request_budget,
            "javascript_assets_analyzed": len(self._js_vocabulary or []),
        })
        self.logger.info(
            "Application-derived input discovery completed: %s candidate(s), %s request(s).",
            len(discovered), self._request_count,
        )

    @staticmethod
    def _name_tokens(value: str) -> list[str]:
        """Split camelCase, snake_case, paths and Unicode labels without English-only assumptions."""
        text = unquote(str(value or ""))
        text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
        tokens = re.split(r"[^\w]+", text, flags=re.UNICODE)
        return [
            token.strip().lower()
            for token in tokens
            if token and len(token.strip()) >= 2 and not token.strip().isdigit()
        ]

    @classmethod
    def _is_sensitive_name(cls, name: str) -> bool:
        normalized = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
        return any(token in normalized for token in cls.SENSITIVE_TOKENS)

    @staticmethod
    def _route_overlap(left: str, right: str) -> bool:
        a = (left or "/").rstrip("/")
        b = (right or "/").rstrip("/")
        return (
            a == b
            or a.startswith(b + "/")
            or b.startswith(a + "/")
        )

    def _javascript_parameter_names(self, target) -> set[str]:
        with self._vocabulary_lock:
            if self._js_vocabulary is not None:
                return set(self._js_vocabulary)

        urls = set(self.context.get_shared_data("urls_found", set()) or set())
        assets = self.context.get_shared_data("asset_references", set()) or set()
        if isinstance(assets, (list, tuple, set)):
            urls.update(assets)
        scripts = []
        for value in urls:
            if not isinstance(value, str):
                continue
            parsed = urlparse(value)
            if (
                parsed.scheme in {"http", "https"}
                and parsed.path.lower().split("?", 1)[0].endswith((".js", ".mjs", ".cjs"))
                and self.context.is_in_scope(value)
            ):
                scripts.append(value)
        scripts = sorted(set(scripts))[:self.MAX_JS_FILES]

        found = set()
        for script_url in scripts:
            if self.context.remaining_scan_seconds <= 0:
                break
            response = self._safe_get(script_url, max_body_bytes=self.MAX_JS_BYTES)
            if not got_response(response):
                continue
            source = str(getattr(response, "text", "") or "")[:self.MAX_JS_BYTES]
            for pattern in self.JS_KEY_PATTERNS:
                for match in pattern.findall(source):
                    name = str(match).strip()
                    if self._is_sensitive_name(name):
                        continue
                    found.add(name)
                    found.update(self._name_tokens(name))
                    if len(found) >= self.MAX_CONTEXTUAL_CANDIDATES:
                        break
                if len(found) >= self.MAX_CONTEXTUAL_CANDIDATES:
                    break
            if len(found) >= self.MAX_CONTEXTUAL_CANDIDATES:
                break

        with self._vocabulary_lock:
            self._js_vocabulary = set(sorted(found)[:self.MAX_CONTEXTUAL_CANDIDATES])
        return set(self._js_vocabulary)

    def _structured_vocabulary(self, target) -> set[str]:
        """Read names from observed forms and network/API metadata scoped to this route family."""
        names = set()
        forms = self.context.get_shared_data("forms_found", []) or []
        for form in forms:
            if not isinstance(form, dict) or not form.get("url"):
                continue
            parsed = urlparse(str(form.get("url")))
            if parsed.netloc != target.netloc or not self._route_overlap(parsed.path, target.path):
                continue
            for field in form.get("inputs", []) or []:
                if not isinstance(field, dict):
                    continue
                raw = field.get("name") or field.get("property") or field.get("key")
                if raw and not self._is_sensitive_name(raw):
                    names.add(str(raw).strip())
                    names.update(self._name_tokens(raw))

        urls = self.context.get_shared_data("urls_found", set()) or set()
        for value in list(urls)[:300]:
            if not isinstance(value, str):
                continue
            parsed = urlparse(value)
            if parsed.netloc != target.netloc or not self._route_overlap(parsed.path, target.path):
                continue
            for key in parse_qs(parsed.query, keep_blank_values=True):
                if not self._is_sensitive_name(key):
                    names.add(str(key).strip())
                    names.update(self._name_tokens(key))

        # Browser-derived request observations and API schema metadata may carry
        # richer field names than the crawler's HTML forms.
        for store_key in (
            "browser_network_observations",
            "api_schemas",
            "openapi_documents",
            "api_operations",
        ):
            records = self.context.get_shared_data(store_key, []) or []
            if isinstance(records, dict):
                records = [records]
            for record in list(records)[:100]:
                if not isinstance(record, dict):
                    continue
                record_url = record.get("url") or record.get("endpoint") or record.get("path")
                if record_url:
                    parsed = urlparse(urljoin(self.context.target_url, str(record_url)))
                    if parsed.netloc != target.netloc or not self._route_overlap(parsed.path, target.path):
                        continue
                self._collect_dict_keys(record, names, depth=0)

        return names

    def _collect_dict_keys(self, value, names: set[str], depth: int = 0):
        if depth > 5 or len(names) >= self.MAX_CONTEXTUAL_CANDIDATES:
            return
        if isinstance(value, dict):
            for key, child in list(value.items())[:80]:
                if isinstance(key, str) and not self._is_sensitive_name(key):
                    names.add(key.strip())
                    names.update(self._name_tokens(key))
                self._collect_dict_keys(child, names, depth + 1)
                if len(names) >= self.MAX_CONTEXTUAL_CANDIDATES:
                    return
        elif isinstance(value, list):
            for child in value[:30]:
                self._collect_dict_keys(child, names, depth + 1)

    def _candidate_params_for_url(self, base_url: str) -> list[str]:
        """Build candidates from application nouns and observed request/schema vocabulary."""
        target = urlparse(base_url)
        names = self._structured_vocabulary(target)
        names.update(
            token for token in self._name_tokens(target.path)
            if token not in self.GENERIC_ROUTE_TOKENS
            and token not in self.SENSITIVE_TOKENS
        )
        names.update(self._javascript_parameter_names(target))

        resources = sorted(names, key=lambda item: (len(item), item))[:self.MAX_CONTEXTUAL_CANDIDATES]
        candidates = []
        seen = set()

        def add(value):
            value = str(value or "").strip()
            if not value or len(value) > 80 or value.isdigit() or self._is_sensitive_name(value):
                return
            normalized = value.casefold()
            if normalized not in seen:
                seen.add(normalized)
                candidates.append(value)

        for resource in resources:
            if resource in self.GENERIC_ROUTE_TOKENS or resource in self.SENSITIVE_TOKENS:
                continue
            # The name forms come from the resource's actual vocabulary; the
            # grammar only derives likely selectors/identifiers for that resource.
            add(f"{resource}_id")
            add(f"{resource}Id")
            for suffix in self.DYNAMIC_SUFFIXES:
                add(f"{resource}_{suffix}")
            for prefix in self.DYNAMIC_PREFIXES:
                add(f"{prefix}_{resource}")
            if len(candidates) >= self.MAX_CANDIDATES_PER_URL:
                break

        configured_limit = self.context.options.get(
            "param_mining_max_candidates_per_url", self.MAX_CANDIDATES_PER_URL
        )
        try:
            limit = min(max(int(configured_limit), 8), self.MAX_CANDIDATES_PER_URL)
        except (TypeError, ValueError):
            limit = self.MAX_CANDIDATES_PER_URL
        return candidates[:limit]

    def _candidate_urls(self) -> List[str]:
        """Prioritize in-scope, read-only input routes over generic discovered links."""
        candidates = []
        seen = set()
        target = self.context.target_url.rstrip("/") or self.context.target_url

        def add(value):
            if not isinstance(value, str) or not value.strip() or len(candidates) >= self.max_urls:
                return
            absolute = urljoin(target, value.strip())
            parsed = urlparse(absolute)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                return
            path_lower = parsed.path.casefold()
            if path_lower.endswith((
                ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg",
                ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".pdf", ".zip",
            )) or any(token in path_lower for token in (
                "openapi", "swagger", "api-doc", "api-docs", "v2/api-docs",
                "v3/api-docs", "graphiql", "schema.json",
            )):
                return
            normalized = urlunparse(parsed._replace(query="", fragment=""))
            if not self.context.is_in_scope(normalized) or normalized in seen:
                return
            seen.add(normalized)
            candidates.append(normalized)

        add(target)

        # Forms are the most reliable source of an application-owned input contract.
        for form in self.context.get_shared_data("forms_found", []) or []:
            if not isinstance(form, dict):
                continue
            method = str(form.get("method") or "get").strip().casefold()
            if method in {"get", "head", "options"}:
                add(form.get("url"))
            if len(candidates) >= self.max_urls:
                return candidates

        # API operation and browser evidence provide route + method context.
        for store_key in ("api_operations", "browser_network_observations"):
            records = self.context.get_shared_data(store_key, []) or []
            if isinstance(records, dict):
                records = [records]
            for record in list(records)[:500]:
                if not isinstance(record, dict):
                    continue
                method = str(
                    record.get("method") or record.get("http_method")
                    or record.get("request_method") or ""
                ).strip().casefold()
                if method in {"get", "head", "options"}:
                    add(
                        record.get("url") or record.get("endpoint")
                        or record.get("target_url") or record.get("path")
                    )
                if len(candidates) >= self.max_urls:
                    return candidates

        # JS/API route hints are probed only with GET and remain subject to the
        # central ScanContext scope, redirect, stateful-route and network budgets.
        for store_key in ("js_endpoints", "apis_found"):
            records = self.context.get_shared_data(store_key, []) or []
            if isinstance(records, str):
                records = [records]
            elif isinstance(records, dict):
                records = [records]
            elif isinstance(records, (tuple, set)):
                records = list(records)
            for record in list(records)[:500]:
                if isinstance(record, str):
                    add(record)
                elif isinstance(record, dict):
                    add(record.get("url") or record.get("endpoint"))
                if len(candidates) >= self.max_urls:
                    return candidates

        for value in sorted(self.context.get_shared_data("urls_found", set()) or set())[:1000]:
            add(value)
            if len(candidates) >= self.max_urls:
                return candidates

        # Homepage links are the fallback source, so they cannot crowd out
        # observed form/API endpoints when the page contains many navigation links.
        response = self._safe_get(target)
        if got_response(response) and response.text:
            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(response.text[:self.MAX_RESPONSE_BYTES], "html.parser")
                for anchor in soup.find_all("a", href=True)[:100]:
                    add(anchor["href"])
                    if len(candidates) >= self.max_urls:
                        break
            except Exception:
                self.logger.debug("Could not parse target homepage during input discovery.", exc_info=True)

        return candidates[:self.max_urls]

    @staticmethod
    def _bound_response_body(response, max_bytes):
        """Consume a streamed body with a strict decoded-size ceiling."""
        if response is None:
            return None
        try:
            try:
                declared = int(response.headers.get("Content-Length", "0") or "0")
            except (AttributeError, TypeError, ValueError):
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
                response._content = b"".join(chunks)
                response._content_consumed = True
            else:
                body = str(getattr(response, "text", "") or "")
                if len(body.encode("utf-8", errors="replace")) > max_bytes:
                    return None
            return response
        except (OSError, ValueError, TypeError, UnicodeError):
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def _safe_get(self, url, **kwargs):
        if not isinstance(url, str) or not self.context.is_in_scope(url):
            return None
        with self._request_lock:
            if self._request_count >= self._request_budget:
                return None
            self._request_count += 1
        if self.context.remaining_scan_seconds <= 0:
            return None
        request_options = dict(kwargs)
        max_body_bytes = request_options.pop("max_body_bytes", self.MAX_RESPONSE_BYTES)
        try:
            max_body_bytes = min(
                max(1024, int(max_body_bytes)),
                self.MAX_JS_BYTES if int(max_body_bytes) > self.MAX_RESPONSE_BYTES else self.MAX_RESPONSE_BYTES,
            )
        except (TypeError, ValueError):
            max_body_bytes = self.MAX_RESPONSE_BYTES
        request_options.setdefault("timeout", min(
            8, max(1, int(self.context.options.get("timeout", 8)))
        ))
        request_options["stream"] = True
        response = self.context.make_request("get", url, **request_options)
        return self._bound_response_body(response, max_body_bytes)

    @staticmethod
    def _with_param(base_url: str, param: str, value: str) -> str:
        parsed = urlparse(base_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param] = [value]
        return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))

    @classmethod
    def _normalized_body(cls, response, probe_values=(), probe_names=()):
        body = str(getattr(response, "text", "") or "")[:cls.MAX_RESPONSE_BYTES]
        for value in probe_values:
            if value is not None and str(value):
                body = body.replace(str(value), "")
        for name in probe_names:
            if name:
                body = body.replace(str(name), "")
        body = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
            "<uuid>", body, flags=re.I,
        )
        body = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", "<timestamp>", body)
        body = re.sub(r"\b\d{10,}\b", "<long-number>", body)
        return body

    @classmethod
    def _response_parts(cls, response, probe_values=(), probe_names=()):
        headers = getattr(response, "headers", {}) or {}
        location = str(headers.get("Location", "") or "")
        if location:
            location = urlparse(location).path or location
        content_type = str(headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
        return (
            int(getattr(response, "status_code", 0) or 0),
            location,
            content_type,
            cls._normalized_body(response, probe_values, probe_names),
        )

    def _meaningful_change(
        self, response, baseline_response, probe_value=None, probe_name=None
    ) -> bool:
        """Require a semantic delta beyond simple value/name reflection."""
        if response is None or baseline_response is None:
            return False
        base = self._response_parts(baseline_response)
        observed = self._response_parts(
            response,
            (probe_value,) if probe_value else (),
            (probe_name,) if probe_name else (),
        )
        if observed[:3] != base[:3]:
            return True
        similarity = SequenceMatcher(None, base[3], observed[3], autojunk=True).ratio()
        return similarity < 0.985

    @classmethod
    def _equivalent(
        cls, left, right, probe_values=(), probe_names=()
    ) -> bool:
        """Compare complete response profiles after removing scanner canaries."""
        try:
            a = cls._response_parts(left, probe_values, probe_names)
            b = cls._response_parts(right, probe_values, probe_names)
            if a[:3] != b[:3]:
                return False
            return SequenceMatcher(None, a[3], b[3], autojunk=True).ratio() >= 0.97
        except Exception:
            return False

    @staticmethod
    def _fingerprint(value: str) -> dict:
        value = str(value or "")
        return {
            "length": len(value),
            "sha256": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest(),
        }

    def _mine_url(self, base_url: str) -> list[dict]:
        """Test inferred names using two values plus an unknown-name control."""
        baseline = self._safe_get(base_url)
        if not got_response(baseline):
            return []

        existing_params = {
            name.casefold()
            for name in parse_qs(urlparse(base_url).query, keep_blank_values=True)
        }
        candidates = self._candidate_params_for_url(base_url)
        shared_urls = self.context.get_shared_data("urls_found", set())
        if not isinstance(shared_urls, set):
            shared_urls = set(shared_urls or [])
            self.context.set_shared_data("urls_found", shared_urls)

        discovered = []
        for param in candidates:
            with self._request_lock:
                budget_exhausted = self._request_count >= self._request_budget
            if budget_exhausted or self.context.remaining_scan_seconds <= 0:
                break
            if param.casefold() in existing_params:
                continue

            value_a = "esscanA" + uuid.uuid4().hex[:8]
            value_b = "esscanB" + uuid.uuid4().hex[:8]
            url_a = self._with_param(base_url, param, value_a)
            response_a = self._safe_get(url_a)
            if not got_response(response_a):
                continue
            if not self._meaningful_change(response_a, baseline, value_a, param):
                continue

            url_b = self._with_param(base_url, param, value_b)
            response_b = self._safe_get(url_b)
            if not got_response(response_b):
                continue
            if not self._meaningful_change(response_b, baseline, value_b, param):
                continue
            if not self._equivalent(
                response_a, response_b,
                probe_values=(value_a, value_b),
                probe_names=(param,),
            ):
                continue

            # A different random key with the same value exposes catch-all query
            # handlers and generic reflection, which are not hidden parameter support.
            control_name = "esscan_control_" + uuid.uuid4().hex[:10]
            control_url = self._with_param(base_url, control_name, value_a)
            control = self._safe_get(control_url)
            if not got_response(control):
                continue
            if self._equivalent(
                response_a, control,
                probe_values=(value_a,),
                probe_names=(param, control_name),
            ):
                continue

            surface_url = self._with_param(base_url, param, "esscan-observed")
            shared_urls.add(surface_url)
            record = {
                "url": base_url,
                "parameter": param,
                "method": "GET",
                "probe_values": [
                    self._fingerprint(value_a),
                    self._fingerprint(value_b),
                ],
                "baseline_status": baseline.status_code,
                "probe_statuses": [response_a.status_code, response_b.status_code],
                "control_status": control.status_code,
                "discovery_source": "application_derived_semantic_mining",
                "unknown_name_control_passed": True,
            }
            discovered.append(record)
            self.context.add_vulnerability(
                name="Undocumented Application Input Discovered",
                severity="Info",
                description=(
                    f"The inferred input '{param}' produced a repeatable response behavior "
                    "that was not reproduced by a random unknown-name control. This reveals "
                    "an undocumented input surface, not proof of an injection or authorization flaw."
                ),
                cwe=None,
                remediation=(
                    "Document the accepted input and validate its intended behavior. Ensure "
                    "security-sensitive decisions remain enforced server-side."
                ),
                evidence={
                    "url": base_url,
                    "parameter": param,
                    "method": "GET",
                    "baseline_status": baseline.status_code,
                    "probe_statuses": [response_a.status_code, response_b.status_code],
                    "control_status": control.status_code,
                    "probe_fingerprints": record["probe_values"],
                    "unknown_name_control_passed": True,
                    "response_signatures": [
                        self._response_parts(response_a, (value_a,), (param,))[:3],
                        self._response_parts(response_b, (value_b,), (param,))[:3],
                    ],
                    "discovery_source": record["discovery_source"],
                },
                confidence=0.75,
            )
        return discovered
