# /scanner/modules/SQLInjectionModuleV5.py

import re
import time
import hashlib
import html
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from difflib import SequenceMatcher
from typing import Optional, Dict, Any
from urllib.parse import quote

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint, is_critical_route_active_test_allowed


class SQLInjectionModuleV5(ScannerModule):
    """
    [النسخة النهائية V8 — بعد فحص 2026-12]
    وحدة متقدمة لكشف ثغرات SQL Injection.
    - مطابقة أخطاء SQL على "الفرق عن الخط الأساس" لا على النص الكامل: صفحة تذكر كلمة
      MySQL طبيعياً (مدونة/توثيق) لم تعد تُبلَّغ Critical وهمياً [نتيجة الفحص C4/H1].
    - الكشف الزمني يتطلب تأكيداً مزدوجاً (قياسان متأخران معاً) قبل الإبلاغ [نتيجة C10].
    - تفعيل حمولات union-based/waf-bypass كمسبارات أخطاء (كانت ميتة).
    - استقبال استجابات 4xx/5xx كأدلة عبر got_response بدلاً من `if response:`.
    """
    PHASE = 4  # مرحلة الهجوم

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 20))
        self.time_tolerance = 2.5
        self.diff_ratio_threshold = 0.98
        self.error_patterns = [
            re.compile(p, re.IGNORECASE) for p in [
                r"sql\s+syntax", r"unclosed\s+quotation", r"odbc",
                r"invalid\s+input\s+syntax", r"sqlite", r"ora-\d{5}",
                r"you have an error in your sql syntax", r"warning:\s+mysql_",
                r"uncaught mysqli_sql_exception", r"pg_query\(\)", r"sqlite3::query"
            ]
        ]
        # [فحص 2026-12] أُزيل النمط العام r"mysql" و r"oracle" من مطابقة الأخطاء:
        # ذكر اسم قاعدة البيانات في محتوى صفحة (توثيق/مدونة) ليس خطأ SQL.
        # خطأ SQL الحقيقي يحمل تركيبة أطول ("you have an error in your sql syntax"، إلخ).

    def run(self):
        self.logger.info("Starting SQL Injection module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_non_destructive_checks()
            return

        all_payloads = self.context.payloads.get('sqli', [])
        if not all_payloads:
            self.logger.warning("No SQLi payloads available. Skipping.")
            return

        db_tech = self.context.get_shared_data('technologies', {}).get('database', '').lower()
        # [فحص 2026-12] إن لم تُعرف قاعدة البيانات تُختبر كل التقنيات (كانت الحمولات
        # الزمنية كلها مشروطة بتقنية محددة فلا تُرسل أبداً)
        payloads_to_test = all_payloads if not db_tech else \
            [p for p in all_payloads if not p.get('tech') or p.get('tech') == db_tech]

        injection_points = self._collect_injection_points()

        if not injection_points:
            self.logger.info("No potential injection points found for SQLi.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for SQLi in parallel...")
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            f_map = {executor.submit(self._test_point, p, payloads_to_test): p for p in injection_points}
            for future in as_completed(f_map):
                try:
                    future.result()
                except Exception:
                    self.logger.error(f"Exception testing param '{f_map[future].get('param')}':", exc_info=True)

        self.logger.info("SQL Injection module finished.")


    def _run_non_destructive_checks(self):
        """Differential parser-boundary probes for GET and explicitly read-only query POST routes."""
        points = []
        for point in self._collect_injection_points():
            if not is_critical_route_active_test_allowed(str(point.get("url") or ""), getattr(self.context, "options", {})):
                continue
            method = str(point.get("method", "get")).lower()
            location = str(point.get("input_location", "query")).lower()
            if method not in {"get", "post"} or location not in {"query", "body"}:
                continue
            if self._is_sensitive_parameter(point.get("param", "")):
                continue
            if method == "post":
                point_context = point.get("context", {}) or {}
                if not is_read_only_assessment_endpoint(
                    point.get("url", ""),
                    point_context,
                    ("graphql", "search", "query", "filter", "lookup", "preview", "validate", "calculate"),
                    require_explicit=bool(getattr(self.context, "options", {}).get("require_explicit_read_only_post", False)),
                ):
                    continue
                point.setdefault("context", {})["assessment_read_only"] = True
            points.append(point)

        summary = {
            "mode": "adaptive_non_destructive",
            "points_discovered": len(points),
            "points_tested": 0,
            "candidate_count": 0,
            "timing_tests": 0,
            "boolean_pair_tests": 0,
            "boolean_pair_candidates": 0,
            "union_or_data_extraction_tests": 0,
            "read_only_post_points": sum(1 for point in points if point.get("method") == "post"),
        }

        for point in points[:30]:
            if self.context.remaining_scan_seconds <= 0:
                break
            method = str(point.get("method", "get")).lower()
            raw_original = self._baseline_value(point)
            original = "" if raw_original is None else str(raw_original)
            if method == "get":
                baseline_response = self.context.make_request("get", point["url"])
            else:
                # Preserve the original JSON primitive type in the baseline request.
                baseline_response, _ = self._send_payload(point, raw_original)
            if (
                not got_response(baseline_response)
                or int(getattr(baseline_response, "status_code", 0) or 0) >= 400
            ):
                continue

            summary["points_tested"] += 1
            baseline_text = str(baseline_response.text or "")
            baseline_signatures = {
                pattern.pattern for pattern in self.error_patterns if pattern.search(baseline_text)
            }

            for probe_kind, candidate in (
                ("single_quote_boundary", original + "'"),
                ("double_quote_boundary", original + '"'),
            ):
                response, _ = self._send_payload(point, candidate)
                if not got_response(response) or not response.text:
                    continue
                new_signatures = [
                    pattern.pattern for pattern in self.error_patterns
                    if pattern.search(response.text) and pattern.pattern not in baseline_signatures
                ]
                if not new_signatures:
                    continue

                summary["candidate_count"] += 1
                self.context.add_vulnerability(
                    name="Potential SQL Parser Boundary Failure",
                    severity="Info",
                    description=(
                        "A quote-boundary mutation produced a new database-specific parser signature "
                        "relative to the same input's baseline. This is a strong query-construction "
                        "candidate, not a data-extraction or write proof."
                    ),
                    cwe="CWE-89",
                    remediation=(
                        "Inspect the server-side query construction and use parameterized statements. "
                        "Validate the root cause in a disposable test environment."
                    ),
                    evidence={
                        "url": point["url"],
                        "method": method.upper(),
                        "parameter": point["param"],
                        "probe_kind": probe_kind,
                        "baseline_status": baseline_response.status_code,
                        "probe_status": response.status_code,
                        "new_error_signatures": new_signatures[:3],
                        "candidate_only": True,
                        "time_delay_attempted": False,
                        "data_extraction_attempted": False,
                        "state_change_attempted": False,
                    },
                    confidence=0.55,
                )
                break

            if self.context.remaining_scan_seconds <= 0:
                break
            summary["boolean_pair_tests"] += 1
            if self._test_adaptive_boolean_pair(point, original, baseline_response):
                summary["boolean_pair_candidates"] += 1
                summary["candidate_count"] += 1

        self.context.set_shared_data("sqli_safe_assessment", summary)
        self.logger.info("Adaptive SQL assessment summary: %s", summary)


    @staticmethod
    def _synthesize_boolean_pair(original: str, nonce: str | None = None):
        """Synthesize a same-shape true/false predicate pair from the observed value."""
        nonce = nonce or uuid.uuid4().hex[:8]
        value = str(original or "").strip()
        if not value:
            return None

        if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
            number = value
            operand = int(nonce, 16)
            return (
                f"{number} AND {operand}={operand}",
                f"{number} AND {operand}={operand + 1}",
                "numeric_boolean_pair",
            )

        # Keep the expression constant-only. The paired values differ in one
        # predicate operand, so a repeatable response split is informative.
        suffix_true = f"' AND '{nonce}'='{nonce}"
        suffix_false = f"' AND '{nonce}'='{nonce}x"
        return (
            value + suffix_true,
            value + suffix_false,
            "string_boolean_pair",
        )

    @staticmethod
    def _response_profile_for_boolean_pair(response, probe_values=(), original=""):
        body = str(getattr(response, "text", "") or "")[:24000]
        # Remove the complete submitted value before its baseline substring;
        # otherwise deleting the original prefix first can leave a reflected tail.
        candidates = [
            *(str(value) for value in probe_values if value is not None),
            str(original or ""),
        ]
        for value in candidates:
            if value:
                body = body.replace(value, "")
                body = body.replace(quote(value, safe=""), "")
                body = body.replace(html.escape(value), "")
        body = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
            "<uuid>", body, flags=re.I,
        )
        body = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", "<timestamp>", body)
        content_type = str(
            (getattr(response, "headers", {}) or {}).get("Content-Type", "")
        ).split(";", 1)[0].strip().lower()
        return {
            "status": int(getattr(response, "status_code", 0) or 0),
            "content_type": content_type,
            "body": body,
            "hash": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
        }

    @staticmethod
    def _profile_similarity(left, right):
        if left["status"] != right["status"] or left["content_type"] != right["content_type"]:
            return 0.0
        return SequenceMatcher(
            None, left["body"], right["body"], autojunk=True
        ).ratio()

    def _test_adaptive_boolean_pair(self, point, original, baseline_response):
        """Verify a read-only SQL predicate pair using repeatability and baseline restoration."""
        if not got_response(baseline_response) or int(baseline_response.status_code) >= 400:
            return False
        pair = self._synthesize_boolean_pair(original)
        if not pair:
            return False
        true_value, false_value, probe_kind = pair

        true_response, _ = self._send_payload(point, true_value)
        false_response, _ = self._send_payload(point, false_value)
        if not got_response(true_response) or not got_response(false_response):
            return False
        if int(true_response.status_code) >= 500 or int(false_response.status_code) >= 500:
            return False

        baseline_profile = self._response_profile_for_boolean_pair(
            baseline_response, original=original
        )
        true_profile = self._response_profile_for_boolean_pair(
            true_response, (true_value,), original
        )
        false_profile = self._response_profile_for_boolean_pair(
            false_response, (false_value,), original
        )
        true_similarity = self._profile_similarity(baseline_profile, true_profile)
        false_similarity = self._profile_similarity(baseline_profile, false_profile)
        branch_similarity = self._profile_similarity(true_profile, false_profile)

        # Repeat both branches. A one-off cache miss, rotating token, or unstable
        # response must not become a SQLi finding.
        repeat_true, _ = self._send_payload(point, true_value)
        repeat_false, _ = self._send_payload(point, false_value)
        if not got_response(repeat_true) or not got_response(repeat_false):
            return False
        repeat_true_profile = self._response_profile_for_boolean_pair(
            repeat_true, (true_value,), original
        )
        repeat_false_profile = self._response_profile_for_boolean_pair(
            repeat_false, (false_value,), original
        )
        true_repeatability = self._profile_similarity(true_profile, repeat_true_profile)
        false_repeatability = self._profile_similarity(false_profile, repeat_false_profile)

        confirmed = (
            true_similarity >= 0.90
            and false_similarity <= 0.82
            and branch_similarity <= 0.82
            and true_repeatability >= 0.94
            and false_repeatability >= 0.94
        )
        if not confirmed:
            return False

        verification_plan = None
        method = str(point.get("method", "GET")).upper()
        location = str(point.get("input_location", "query")).casefold()
        point_context = point.get("context", {}) or {}
        if (
            method == "GET"
            and location == "query"
            and not self._is_sensitive_parameter(point.get("param"))
            and is_read_only_assessment_endpoint(
                str(point.get("url") or ""),
                point_context,
                ("search", "query", "filter", "lookup", "preview", "validate", "calculate"),
            )
        ):
            safe_query_params = {}
            raw_query_params = point_context.get("params", {})
            if isinstance(raw_query_params, dict):
                for key, value in list(raw_query_params.items())[:30]:
                    if self._is_sensitive_parameter(key):
                        continue
                    safe_query_params[str(key)] = value
            safe_query_params[str(point.get("param"))] = original
            verification_plan = {
                "strategy": "sql_boolean_pair",
                "url": point.get("url"),
                "method": "GET",
                "parameter": point.get("param"),
                "input_location": "query",
                "baseline_value": original,
                "query_params": safe_query_params,
                "read_only_metadata": point_context,
            }

        self.context.add_vulnerability(
            name="Potential Boolean-Based SQL Injection (Adaptive Differential Pair)",
            severity="Medium",
            description=(
                "A generated constant-only true/false predicate pair produced a repeatable "
                "response split: the true branch matched the baseline, while the false branch "
                "changed application output. This is strong evidence of SQL expression influence, "
                "but does not demonstrate data extraction or a state-changing operation."
            ),
            cwe="CWE-89",
            remediation=(
                "Use parameterized queries and avoid concatenating untrusted input into SQL syntax. "
                "Confirm the query construction path with the application owner in a staging environment."
            ),
            evidence={
                "url": point.get("url"),
                "method": str(point.get("method", "GET")).upper(),
                "parameter": point.get("param"),
                "input_location": point.get("input_location", "query"),
                "probe_kind": probe_kind,
                "probe_value": {
                    "kind": probe_kind,
                    "true_branch_sha256": hashlib.sha256(true_value.encode("utf-8", "replace")).hexdigest(),
                    "false_branch_sha256": hashlib.sha256(false_value.encode("utf-8", "replace")).hexdigest(),
                },
                "baseline_status": baseline_profile["status"],
                "probe_status": true_profile["status"],
                "baseline_length": len(baseline_profile["body"]),
                "probe_length": len(true_profile["body"]),
                "baseline_response": baseline_profile["hash"],
                "probe_response": true_profile["hash"],
                "response_hash": true_profile["hash"],
                "comparison": {
                    "baseline_to_true_similarity": round(true_similarity, 4),
                    "baseline_to_false_similarity": round(false_similarity, 4),
                    "true_to_false_similarity": round(branch_similarity, 4),
                    "true_branch_repeatability": round(true_repeatability, 4),
                    "false_branch_repeatability": round(false_repeatability, 4),
                    "independent_predicate_pair": True,
                },
                "response_statuses": {
                    "baseline": baseline_profile["status"],
                    "true": true_profile["status"],
                    "false": false_profile["status"],
                },
                "response_fingerprints": {
                    "baseline": baseline_profile["hash"],
                    "true": true_profile["hash"],
                    "false": false_profile["hash"],
                },
                "predicate_values_retained": False,
                "candidate_only": True,
                "finding_type": "differential_boolean_sql_candidate",
                "security_vulnerability_confirmed": False,
                "data_extraction_attempted": False,
                "time_delay_attempted": False,
                "state_change_attempted": False,
            },
            confidence=0.82,
            verification_plan=verification_plan,
        )
        return True

    @staticmethod
    def _is_sensitive_parameter(name):
        return bool(re.search(
            r"(?i)password|passwd|secret|token|session|auth|csrf|api.?key|command|shell|exec|file|url|callback",
            str(name or ""),
        ))

    def _test_point(self, point: Dict[str, Any], payloads: list):
        """يختبر نقطة حقن واحدة باستخدام جميع تقنيات الكشف."""
        baseline = self._get_baseline(point)
        if not baseline:
            return

        for p_data in payloads:
            p_type = p_data.get('type')
            # [فحص 2026-12] union-based/waf-bypass تُختبر كمسبارات أخطاء (كانت تُهمل كلياً)
            if p_type in ('error-based', 'union-based', 'waf-bypass') \
                    and self._test_error_based(point, p_data, baseline):
                return
            if p_type == 'time-based' and self._test_time_based(point, p_data, baseline): return
            if p_type == 'boolean-based' and self._test_boolean_based(point, p_data, baseline): return

    def _get_baseline(self, point: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """يحصل على استجابة مرجعية نظيفة (بدون حمولة) للمقارنة الفرقية."""
        start_time = time.time()

        if point['method'] == 'get':
            response = self.context.make_request('get', point['url'])
        else:  # post
            benign_data = {inp.get('name'): 'test' for inp in point['context'].get('inputs', []) if inp.get('name')}
            response = self.context.make_request('post', point['url'], data=benign_data)

        latency = time.time() - start_time

        if not got_response(response):
            self.logger.warning(f"Failed to get baseline for {point['param']} at {point['url']}")
            return None

        return {'response': response, 'latency': latency}

    def _test_error_based(self, point: Dict[str, Any], p_data: Dict[str, Any], baseline: Dict[str, Any]) -> bool:
        """
        [فحص 2026-12 — C4/H1] النمط يجب أن يكون جديداً بالنسبة للخط الأساس:
        صفحة تستشهد بـ "MySQL" في محتواها الطبيعي لن تُبلَّغ، بينما استجابة خطأ
        حقيقية (حتى لو 500) ستظهر لأن الخط الأساس خالٍ من النمط.
        """
        response, test_url = self._send_payload(point, p_data['value'])
        if not got_response(response) or not response.text:
            return False

        baseline_text = baseline['response'].text or ''
        baseline_signatures = {
            pattern.pattern
            for pattern in self.error_patterns
            if pattern.search(baseline_text)
        }
        new_signatures = [
            pattern.pattern
            for pattern in self.error_patterns
            if pattern.search(response.text)
            and pattern.pattern not in baseline_signatures
        ]

        # Compare signatures individually. A baseline page may naturally contain
        # one database marker (for example, "SQLite") while the injected response
        # introduces a different SQL parser error. A single baseline hit must not
        # suppress every distinct signature observed after the probe.
        if new_signatures:
            self._report(
                "SQL Injection (Error-Based)",
                point,
                p_data,
                test_url,
                {
                    "new_error_signatures": new_signatures[:5],
                    "baseline_had_other_error_signature": bool(baseline_signatures),
                    "differential_error_observed": True,
                },
            )
            return True
        return False

    def _test_time_based(self, point: Dict[str, Any], p_data: Dict[str, Any], baseline: Dict[str, Any]) -> bool:
        """
        [فحص 2026-12 — C10] تأكيد مزدوج: قياسان متأخران معاً قبل الإبلاغ.
        استجابة واحدة بطيئة (شبكة/كاش بارد) لم تعد تكفي لإعلان Critical.
        """
        payload = p_data['value']
        m = re.search(r'\(\s*(\d+)\s*\)', payload)
        sleep_time = int(m.group(1)) if m else 5

        durations, test_url = [], point['url']
        for _ in range(2):
            start = time.time()
            response, test_url = self._send_payload(point, payload)
            durations.append(time.time() - start)

        threshold = baseline['latency'] + sleep_time - self.time_tolerance
        if min(durations) >= threshold:
            self._report(
                "SQL Injection (Time-Based)", point, p_data, test_url,
                {'delay_detected': f"both probes delayed: {durations[0]:.2f}s, {durations[1]:.2f}s"})
            return True
        return False

    def _test_boolean_based(self, point: Dict[str, Any], p_data: Dict[str, Any], baseline: Dict[str, Any]) -> bool:
        p_true, p_false = p_data.get('value_true'), p_data.get('value_false')
        if not p_true or not p_false: return False

        res_true, url_true = self._send_payload(point, p_true)
        res_false, _ = self._send_payload(point, p_false)

        if not got_response(res_true) or not got_response(res_false): return False

        true_vs_baseline_ratio = SequenceMatcher(None, res_true.text, baseline['response'].text).ratio()
        true_vs_false_ratio = SequenceMatcher(None, res_true.text, res_false.text).ratio()

        if true_vs_baseline_ratio > self.diff_ratio_threshold and true_vs_false_ratio < self.diff_ratio_threshold:
            proof = f"TRUE response was {true_vs_baseline_ratio:.2f} similar to baseline. FALSE response was {true_vs_false_ratio:.2f} similar to TRUE."
            self._report("SQL Injection (Boolean-Based Blind)", point, p_data, url_true, {'proof': proof})
            return True
        return False

    def _report(self, vuln_type: str, point: Dict, p_data: Dict, url: str, extra_evidence: Optional[Dict] = None):
        """يقوم بالإبلاغ عن الثغرة باستخدام self.context."""
        evidence = {'url': url, 'method': point['method'].upper(), 'parameter': point['param'],
                    'payload': p_data.get('value') or p_data.get('value_true')}
        if extra_evidence:
            evidence.update(extra_evidence)

        self.context.add_vulnerability(
            name=vuln_type,
            severity="Critical",
            description=f"Potential {vuln_type} in parameter '{point['param']}'.",
            cwe=p_data.get('cwe', 'CWE-89'),
            remediation="Use parameterized queries (prepared statements) and validate all user inputs.",
            evidence=evidence,
            cve=p_data.get('cve_example')
        )
