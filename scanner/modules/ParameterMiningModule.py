# /scanner/modules/ParameterMiningModule.py

import logging
import re
from difflib import SequenceMatcher
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse, urljoin, unquote
from typing import Dict, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


class ParameterMiningModule(ScannerModule):
    """
    [تطوير 2026-12 — قفزة الاستهداف] تعدين البارامترات الخفية (أسلوب arjun).

    المشكلة: وحدات الحقن التقليدية تختبر فقط البارامترات التي يعلنها الزاحف من
    الروابط والنماذج. البارامترات غير المُشار إليها في أي رابط (debug, admin,
    internal, token...) لا تُختبر أبداً — وهي غالباً الأثر من حيث الحساسية.

    الحل: لكل URL مكتشف نرسل قيمة مسبار فريدة لكل اسم بارامتر مرشّح من قائمة
    عالية القيمة، ونقارن الاستجابة بخط أساس (بلا بارامتر):
      - تغيّر رمز الحالة، أو تغيّر طول المحتوى بنسبة ملموسة، مع تأكيد ثانٍ
        بقيمة مختلفة → البارامتر "مُعترف به" من الخادم.
    ثم نضيفه إلى urls_found المشتركة لتلتقطه وحدات SQLi/XSS/SSRF... في مرحلة
    الهجوم، ونبلّغ عنه كنتيجة Info قابلة للتحقق.

    PHASE = 3: يعمل مع الزاحف (نهائياً قبل مرحلة الهجوم).
    """

    PHASE = 3

    # قائمة مرشحين عالية القيمة (أمنية أولاً ثم وظيفية)
    CANDIDATE_PARAMS = [
        # أمنية/حساسة
        'debug', 'test', 'admin', 'internal', 'private', 'secret', 'token',
        'key', 'api_key', 'apikey', 'auth', 'session', 'password', 'user',
        'role', 'is_admin', 'dev', 'staging', 'trace', 'log', 'verbose',
        # وظيفية شائعة تُغيّر الاستجابة
        'page', 'id', 'lang', 'format', 'view', 'type', 'action', 'query',
        'search', 'file', 'path', 'dir', 'load', 'source', 'output', 'ref',
        'callback', 'next', 'url', 'redirect', 'return', 'access', 'hash',
        'cmd', 'exec', 'run', 'cmd', 'code', 'state', 'data', 'content',
    ]

    MAX_CONTEXTUAL_CANDIDATES = 48
    MAX_CANDIDATES_PER_URL = 110
    DYNAMIC_SUFFIXES = ("id", "type", "status", "role", "scope", "owner", "fields", "expand")
    GENERIC_PATH_TOKENS = {"api", "v1", "v2", "v3", "www", "static", "assets", "public", "private", "index", "html", "json", "js", "css"}
    SENSITIVE_NAME_TOKENS = {"password", "passwd", "secret", "token", "session", "cookie", "authorization", "credential", "apikey", "privatekey"}

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(12, int(self.context.options.get('thread_count', 10)))
        self.max_urls = int(self.context.options.get('param_mining_urls', 20))
        self.length_ratio = 0.05  # تغيّر الطول بنسبة >5% يُعد دالاً

    def run(self):
        self.logger.info("Starting hidden-parameter mining (arjun-style)...")

        # نقطة البداية: الهدف نفسه + ما جمعه الزاحف حتى الآن + روابط صفحة الهدف
        urls = self._candidate_urls()
        if not urls:
            self.logger.info("No URLs to mine for hidden parameters.")
            return

        self.logger.info(f"Mining hidden parameters on {len(urls)} URL(s)...")
        discovered_total = 0
        discovered_records = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._mine_url, url): url for url in urls}
            for future in as_completed(futures):
                try:
                    result = future.result() or []
                    discovered_records.extend(result)
                    discovered_total += len(result)
                except Exception as e:
                    self.logger.error(f"Param mining error: {e}")

        self.context.set_shared_data("hidden_parameters_found", discovered_records)
        self.context.set_shared_data("parameter_mining_summary", {
            "urls_tested": len(urls),
            "hidden_parameters_found": discovered_total,
            "candidate_generation": "static_plus_application_derived",
            "signature_independent": True,
        })
        self.logger.info(f"Parameter mining finished: {discovered_total} hidden parameter(s) discovered "
                         "(injected into attack surface).")

    @staticmethod
    def _name_tokens(value: str) -> list[str]:
        """Split route/field identifiers while retaining non-Latin application vocabulary."""
        text = unquote(str(value or ""))
        text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
        tokens = re.split(r"[^\w]+", text, flags=re.UNICODE)
        return [
            token.strip().lower()
            for token in tokens
            if token and len(token.strip()) >= 2 and not token.strip().isdigit()
        ]

    def _candidate_params_for_url(self, base_url: str) -> list[str]:
        """Combine general candidates with names inferred from this application's own surface."""
        candidates = []
        seen = set()

        def add(name):
            name = str(name or "").strip()
            if not name or len(name) > 80 or name.isdigit():
                return
            normalized = name.casefold()
            if normalized not in seen:
                seen.add(normalized)
                candidates.append(name)

        for name in self.CANDIDATE_PARAMS:
            add(name)

        parsed_target = urlparse(base_url)
        path_tokens = [
            token for token in self._name_tokens(parsed_target.path)
            if token not in self.GENERIC_PATH_TOKENS
        ]

        observed_field_names = []
        for form in self.context.get_shared_data("forms_found", []) or []:
            if not isinstance(form, dict) or not form.get("url"):
                continue
            parsed_form = urlparse(str(form.get("url")))
            if (parsed_form.scheme, parsed_form.netloc) != (parsed_target.scheme, parsed_target.netloc):
                continue
            # Match the endpoint path or a route ancestor; avoid borrowing vocabulary
            # from unrelated application pages on the same host.
            form_path = (parsed_form.path or "/").rstrip("/")
            target_path = (parsed_target.path or "/").rstrip("/")
            if not (
                form_path == target_path
                or form_path.startswith(target_path + "/")
                or target_path.startswith(form_path + "/")
            ):
                continue
            for field in form.get("inputs", []) or []:
                if isinstance(field, dict):
                    name = field.get("name") or field.get("property") or field.get("key")
                    if isinstance(name, str):
                        observed_field_names.append(name)

        resource_tokens = []
        for token in path_tokens:
            add(token)
            resource_tokens.append(token)

        for field_name in observed_field_names:
            # Use observed labels as vocabulary for related resource selectors, but do
            # not re-test parameters already declared by the application as "hidden".
            resource_tokens.extend(self._name_tokens(field_name))

        # Infer related identifiers and selectors from application vocabulary. This is
        # deliberately bounded and does not send mutating methods or guessed credentials.
        contextual = 0
        seen_resources = set()
        for token in resource_tokens:
            token = token.strip()
            if (
                len(token) < 2
                or token in self.GENERIC_PATH_TOKENS
                or token.casefold() in self.SENSITIVE_NAME_TOKENS
                or token.casefold() in seen_resources
            ):
                continue
            seen_resources.add(token.casefold())
            for suffix in self.DYNAMIC_SUFFIXES:
                candidate = f"{token}_{suffix}"
                before = len(candidates)
                add(candidate)
                if len(candidates) > before:
                    contextual += 1
                if contextual >= self.MAX_CONTEXTUAL_CANDIDATES:
                    break
            if contextual >= self.MAX_CONTEXTUAL_CANDIDATES:
                break

        configured_limit = self.context.options.get(
            "param_mining_max_candidates_per_url", self.MAX_CANDIDATES_PER_URL
        )
        try:
            limit = min(max(int(configured_limit), 20), 180)
        except (TypeError, ValueError):
            limit = self.MAX_CANDIDATES_PER_URL
        return candidates[:limit]

    def _candidate_urls(self) -> List[str]:
        """Collect only in-scope HTTP(S) routes, preserving stable order and a hard cap."""
        candidates = [self.context.target_url.rstrip("/") or self.context.target_url]
        resp = self.context.make_request("get", self.context.target_url)
        if got_response(resp) and resp.text:
            from bs4 import BeautifulSoup
            try:
                soup = BeautifulSoup(resp.text, "html.parser")
                for anchor in soup.find_all("a", href=True)[:50]:
                    absolute = urljoin(self.context.target_url, anchor["href"])
                    parsed = urlparse(absolute)
                    if (
                        parsed.scheme in {"http", "https"}
                        and self.context.is_in_scope(absolute)
                        and not parsed.query
                    ):
                        candidates.append(urlunparse(parsed._replace(fragment="")))
            except Exception:
                self.logger.debug("Could not parse target homepage while building mining candidates.", exc_info=True)

        discovered = self.context.get_shared_data("urls_found", set()) or set()
        for value in discovered:
            if not isinstance(value, str):
                continue
            parsed = urlparse(value)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            normalized = urlunparse(parsed._replace(query="", fragment=""))
            if self.context.is_in_scope(normalized):
                candidates.append(normalized)

        unique = []
        seen = set()
        for url in candidates:
            if url not in seen:
                seen.add(url)
                unique.append(url)
            if len(unique) >= self.max_urls:
                break
        return unique

    @staticmethod
    def _normalized_body(response, probe_values=()):
        body = str(getattr(response, "text", "") or "")[:24000]
        for value in probe_values:
            if value is not None:
                token = str(value)
                if token:
                    body = body.replace(token, "<probe>")
        body = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "<uuid>", body, flags=re.I,
        )
        body = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", "<timestamp>", body)
        body = re.sub(r"\b\d{10,}\b", "<long-number>", body)
        return body

    @classmethod
    def _response_parts(cls, response, probe_values=()):
        headers = getattr(response, "headers", {}) or {}
        location = str(headers.get("Location", "") or "")
        if location:
            parsed = urlparse(location)
            location = parsed.path or location
        content_type = str(headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
        return (
            int(getattr(response, "status_code", 0) or 0),
            location,
            content_type,
            cls._normalized_body(response, probe_values),
        )

    def _mine_url(self, base_url: str) -> list[dict]:
        """Mine hidden inputs with differential controls and reflection-resistant validation."""
        baseline_response = self.context.make_request("get", base_url)
        if not got_response(baseline_response):
            return []

        baseline_status = baseline_response.status_code
        baseline_len = len(baseline_response.text or "")
        existing_params = set(parse_qs(urlparse(base_url).query, keep_blank_values=True))
        candidates = self._candidate_params_for_url(base_url)
        discovered = []
        shared_urls = self.context.get_shared_data("urls_found", set())
        if not isinstance(shared_urls, set):
            shared_urls = set(shared_urls or [])
            self.context.set_shared_data("urls_found", shared_urls)

        for param in candidates:
            if param.casefold() in {name.casefold() for name in existing_params}:
                continue
            if self.context.remaining_scan_seconds <= 0:
                break

            value_a, value_b = "zzprobeA1", "zzprobeB2"
            probe1 = self._with_param(base_url, param, value_a)
            r1 = self.context.make_request("get", probe1)
            if not got_response(r1):
                continue

            # Skip a second request when the first variation is indistinguishable
            # from the baseline after excluding a simple reflected probe marker.
            if not self._meaningful_change(
                r1, baseline_status, baseline_len,
                baseline_response=baseline_response, probe_value=value_a,
            ):
                continue

            if self.context.remaining_scan_seconds <= 0:
                break
            probe2 = self._with_param(base_url, param, value_b)
            r2 = self.context.make_request("get", probe2)
            if not got_response(r2):
                continue
            if not self._meaningful_change(
                r2, baseline_status, baseline_len,
                baseline_response=baseline_response, probe_value=value_b,
            ):
                continue
            if not self._equivalent(r1, r2, value_a, value_b):
                self.logger.debug(
                    "Candidate parameter '%s' has value-dependent or unstable output on %s.",
                    param, base_url,
                )
                continue

            if probe1 not in shared_urls:
                shared_urls.add(probe1)
            record = {
                "url": base_url,
                "parameter": param,
                "method": "GET",
                "probe_values": [value_a, value_b],
                "baseline_status": baseline_status,
                "probe_statuses": [r1.status_code, r2.status_code],
                "discovery_source": "application_derived_parameter_mining",
            }
            discovered.append(record)
            self.logger.info("Hidden parameter recognized: '%s' on %s", param, base_url)
            self.context.add_vulnerability(
                name="Hidden Parameter Discovered",
                severity="Info",
                description=(
                    f"The parameter '{param}' produced a repeatable response change at {base_url}. "
                    "The engine verified the change with two distinct values and excluded a simple "
                    "reflection-only response. This reveals an undocumented input surface; it is "
                    "not, by itself, proof of an authorization or injection vulnerability."
                ),
                cwe=None,
                remediation=(
                    "Document the accepted parameter and validate its intended behavior. Ensure "
                    "security-sensitive decisions are enforced server-side and are not controlled "
                    "by undocumented client-supplied flags."
                ),
                evidence={
                    "url": base_url,
                    "parameter": param,
                    "method": "GET",
                    "proof": (
                        "Two distinct same-length values produced repeatable, materially changed "
                        "responses relative to the baseline, without a reflection-only explanation."
                    ),
                    "probe_urls": [probe1, probe2],
                    "baseline_status": baseline_status,
                    "probe_statuses": [r1.status_code, r2.status_code],
                    "response_signatures": [
                        self._response_parts(r1, (value_a,))[:3],
                        self._response_parts(r2, (value_b,))[:3],
                    ],
                    "discovery_source": "application_derived_parameter_mining",
                },
                confidence="High",
            )
        return discovered

    @staticmethod
    def _with_param(base_url: str, param: str, value: str) -> str:
        p = urlparse(base_url)
        params = parse_qs(p.query, keep_blank_values=True)
        params[param] = [value]
        return urlunparse(p._replace(query=urlencode(params, doseq=True)))

    def _meaningful_change(
        self, response, base_status: int, base_len: int,
        baseline_response=None, probe_value=None,
    ) -> bool:
        """Compare response semantics; a reflected marker alone is not a hidden parameter."""
        if response is None:
            return False
        if int(getattr(response, "status_code", 0) or 0) != int(base_status or 0):
            return True
        if baseline_response is None:
            length = len(getattr(response, "text", "") or "")
            return length > 0 if base_len == 0 else abs(length - base_len) / base_len > self.length_ratio

        observed_status, observed_location, observed_type, observed_body = self._response_parts(
            response, (probe_value,) if probe_value else (),
        )
        base_status_value, base_location, base_type, base_body = self._response_parts(
            baseline_response,
        )
        if observed_location != base_location or observed_type != base_type:
            return True

        similarity = SequenceMatcher(None, base_body, observed_body, autojunk=True).ratio()
        if probe_value and str(probe_value) in str(getattr(response, "text", "") or ""):
            # Remove the reflected value before deciding whether the response contains
            # any additional application behavior beyond echoing user-controlled input.
            cleaned = str(getattr(response, "text", "") or "").replace(str(probe_value), "")
            cleaned = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", cleaned, flags=re.I)
            baseline_similarity = SequenceMatcher(None, base_body, cleaned[:24000], autojunk=True).ratio()
            if baseline_similarity >= 0.985:
                return False

        return similarity < 0.985 or (
            base_len > 0 and abs(len(getattr(response, "text", "") or "") - base_len) / base_len > self.length_ratio
        )

    @classmethod
    def _equivalent(cls, r1, r2, probe1=None, probe2=None) -> bool:
        """Require equivalent HTTP features and content, not merely similar lengths."""
        try:
            status1, location1, type1, body1 = cls._response_parts(r1, (probe1,) if probe1 else ())
            status2, location2, type2, body2 = cls._response_parts(r2, (probe2,) if probe2 else ())
            if (status1, location1, type1) != (status2, location2, type2):
                return False
            return SequenceMatcher(None, body1, body2, autojunk=True).ratio() >= 0.97
        except Exception:
            return False
