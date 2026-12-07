# /scanner/modules/SQLInjectionModuleV5.py

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from difflib import SequenceMatcher
from typing import Optional, Dict, Any

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment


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
        self.max_workers = int(self.context.options.get('thread_count', 20))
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
        if is_safe_assessment(self.context.options):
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
            method = str(point.get("method", "get")).lower()
            location = str(point.get("input_location", "query")).lower()
            if method not in {"get", "post"} or location not in {"query", "body"}:
                continue
            if self._is_sensitive_parameter(point.get("param", "")):
                continue
            if method == "post":
                path = urlparse(str(point.get("url", ""))).path.lower()
                if not re.search(r"/(?:graphql|search|query|filter|lookup|preview|validate|calculate)(?:/|$)", path):
                    continue
                point.setdefault("context", {})["assessment_read_only"] = True
            points.append(point)

        summary = {
            "mode": "adaptive_non_destructive",
            "points_discovered": len(points),
            "points_tested": 0,
            "candidate_count": 0,
            "timing_tests": 0,
            "boolean_extraction_tests": 0,
            "union_or_data_extraction_tests": 0,
            "read_only_post_points": sum(1 for point in points if point.get("method") == "post"),
        }

        for point in points[:30]:
            if self.context.remaining_scan_seconds <= 0:
                break
            method = str(point.get("method", "get")).lower()
            original = self._baseline_value(point)
            original = "" if original is None else str(original)
            if method == "get":
                baseline_response = self.context.make_request("get", point["url"])
            else:
                baseline_response, _ = self._send_payload(point, original)
            if not got_response(baseline_response):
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

        self.context.set_shared_data("sqli_safe_assessment", summary)
        self.logger.info("Adaptive SQL assessment summary: %s", summary)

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
        hit = any(p.search(response.text) for p in self.error_patterns)
        in_baseline = any(p.search(baseline_text) for p in self.error_patterns)

        if hit and not in_baseline:
            self._report("SQL Injection (Error-Based)", point, p_data, test_url)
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
