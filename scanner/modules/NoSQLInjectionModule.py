# /scanner/modules/NoSQLInjectionModule.py

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment


class NoSQLInjectionModule(ScannerModule):
    """
    [تطوير 2026-12] فحص NoSQL Injection (MongoDB/JS-eval — تقنيات Node.js
    الشائعة، وذات انتشار واسع إقليمياً في تطبيقات JSON APIs).

    الفحوصات:
    1. Operator injection: بارامتر[$ne]=operand (أو $gt/$regex) — مع عينة
       ضابطة: بارامتر[zz]=operand بنفس الطول. المرشّح الحقيقي يغيّر السلوك
       **فوق ما يفعله الانعكاس وحده** (عينة الضابطة تعزل أثر صدى النص).
    2. JS injection: حقن عبارات JS — بنفس عينة الضابطة بنفس الطول: مقارنة
       الفرق عن الخط الأساس ليست دليلاً إن كان مجرد انعكاس النص في الصفحة
       (كان يولّد ضجيجاً على كل بارامتر عاكس).
    3. Error-based: أثر أخطاء Mongo/BSON الفارق عن الخط الأساس (Certain).

    كل النتائج بدرجات ثقة صادقة (Medium/High/Certain حسب الدليل).
    """
    PHASE = 4

    MONGO_ERROR_PATTERNS = [
        re.compile(p, re.I) for p in [
            r'MongoError', r'mongo:\s', r'BSON', r'errmsg', r'bad query',
            r'document must be', r'\$ne.*not allowed', r'Query failed'
        ]
    ]

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(12, int(self.context.options.get('thread_count', 10)))
        self.length_ratio = 0.05

    def run(self):
        self.logger.info("Starting NoSQL Injection module...")
        if is_safe_assessment(self.context.options):
            self._inventory_query_shape_inputs()
            return

        payloads = self.context.payloads.get('nosql', [])
        if not payloads:
            self.logger.warning("No NoSQL payloads found. Skipping.")
            return

        points = self._collect_injection_points()
        if not points:
            self.logger.info("No injection points for NoSQL module.")
            return

        self.logger.info(f"Testing {len(points)} points for NoSQL injection...")
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._test_point, point, payloads): point for point in points}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"NoSQL test error: {e}")

        self.logger.info("NoSQL module finished.")


    def _inventory_query_shape_inputs(self):
        """Inventory query-shaped input names without sending NoSQL operators or JS expressions."""
        pattern = re.compile(
            r"(?i)(?:filter|query|where|criteria|selector|condition|sort|order|aggregate|pipeline|projection)"
        )
        candidates = []
        seen = set()
        for point in self._collect_injection_points():
            name = str(point.get("param", ""))
            if not pattern.search(name):
                continue
            key = (str(point.get("url", "")), str(point.get("method", "GET")).upper(), name)
            if key in seen:
                continue
            seen.add(key)
            candidates.append({
                "url": key[0],
                "method": key[1],
                "parameter": name,
                "input_location": point.get("input_location", "query"),
                "candidate_only": True,
                "operator_probe_sent": False,
                "data_extraction_attempted": False,
            })

        self.context.set_shared_data("nosql_query_shape_inventory", candidates)
        self.logger.info(
            "Non-destructive NoSQL inventory completed: %s query-shaped input(s); no operators sent.",
            len(candidates),
        )

    def _test_point(self, point: Dict[str, Any], payloads: List[Dict]):
        base_resp, _ = self._send_payload(point, self._baseline_value(point) or 'test')
        if not got_response(base_resp):
            return
        baseline_text = base_resp.text or ''
        baseline_len = len(baseline_text)
        baseline_status = base_resp.status_code

        for p_data in payloads:
            p_type = p_data.get('type')

            # ---------------- 1) Operator injection ----------------
            if p_type == 'operator':
                operator = p_data.get('operator', '$ne')
                operand = p_data.get('operand', 'zz-invalid')

                # الحملة + عينة ضابطة بنفس الطول (اسم قوس خامل)
                probe_key = f"{point['param']}[{operator}]"
                control_key = f"{point['param']}[zz{'z' * max(0, len(operator) - 2)}]"

                r1, test_url = self._send_operators(point, {probe_key: operand})
                rc, _ = self._send_operators(point, {control_key: operand})
                if not got_response(r1) or not got_response(rc):
                    continue

                # التغيير يجب أن يتجاوز أثر الانعكاس (عينة الضابطة)
                semantic = self._changed(r1, baseline_status, baseline_len) \
                    and not self._same(r1, rc)

                if not semantic:
                    continue

                # تأكيد ثانٍ بمشغل مختلف ($gt/$regex)
                confirm_op = '$gt' if operator != '$gt' else '$ne'
                r2, _ = self._send_operators(point, {f"{point['param']}[{confirm_op}]": 'zz-confirm'})
                if not got_response(r2) or not self._changed(r2, baseline_status, baseline_len):
                    continue

                self.context.add_vulnerability(
                    name="NoSQL Injection (Operator Injection)",
                    severity="High",
                    description=(f"The parameter '{point['param']}' passes query operators "
                                 f"({probe_key}={operand}) into the NoSQL query layer, beyond mere "
                                 "value reflection (verified with a same-length control probe). "
                                 "Attackers bypass authentication and data-access controls with "
                                 "$ne/$gt/$regex (e.g. {user: {$ne: 'invalid'}} matches every other account)."),
                    cwe=p_data.get('cwe', 'CWE-943'),
                    remediation=("Whitelist and type-check inputs (string/number only); reject keys containing "
                                 "'$' or '.'. Use an ORM/ODM that enforces typed operators, and sanitize "
                                 "JSON bodies deeply (express-mongo-sanitize)."),
                    evidence={
                        'url': test_url, 'method': point['method'].upper(),
                        'parameter': point['param'],
                        'payload_sent': f"{probe_key}={operand}",
                        'control_sent': f"{control_key}={operand}",
                        'proof': ("Injected operator altered the response while an inert same-length "
                                  "operator control did not — semantic effect, not reflection.")
                    },
                    confidence='High'
                )
                return

            # ---------------- 2) JS injection + 3) Error-based ----------------
            elif p_type in ('js', 'error-based'):
                value = p_data.get('value', '')
                response, test_url = self._send_payload(point, value)
                if not got_response(response) or not response.text:
                    continue

                # Error-based: أثر خطأ Mongo فارق عن الخط الأساس
                if any(p.search(response.text) for p in self.MONGO_ERROR_PATTERNS) \
                        and not any(p.search(baseline_text) for p in self.MONGO_ERROR_PATTERNS):
                    self.context.add_vulnerability(
                        name="NoSQL Injection (Error-Based)",
                        severity="Critical",
                        description=(f"Injecting '{value}' into '{point['param']}' triggered a database error "
                                     "revealing a NoSQL/MongoDB backend that concatenates user input into the "
                                     "query layer."),
                        cwe=p_data.get('cwe', 'CWE-943'),
                        remediation=("Never build queries by string concatenation. Use the driver's typed "
                                     "query DSL and validate input strictly."),
                        evidence={
                            'url': test_url, 'method': point['method'].upper(),
                            'parameter': point['param'], 'payload_sent': value,
                            'proof': 'Database error pattern appeared in response and absent from baseline.'
                        },
                        confidence='Certain'
                    )
                    return

                # JS boolean: تغيّر دلالي فوق أثر الانعكاس — عينة ضابطة بنفس الطول.
                # شرط الصدق: الاستجابة الناتجة ليست خطأ خادم (5xx) — الأخطاء ملك
                # فحص Error-Based، والسلوك المنطقي البولي استجابة تطبيق طبيعية.
                if response.status_code < 500 and self._changed(response, baseline_status, baseline_len):
                    control = 'x' * len(value)
                    rc, _ = self._send_payload(point, control)
                    if got_response(rc) and not self._same(response, rc):
                        self.context.add_vulnerability(
                            name="NoSQL Injection (JS-based Boolean)",
                            severity="High",
                            description=(f"Injecting a JavaScript boolean expression into '{point['param']}' "
                                         "changes the response beyond mere reflection (verified with a "
                                         "same-length inert control) — the query layer evaluates the injected "
                                         "expression (typical of $where/eval-style NoSQL usage)."),
                            cwe=p_data.get('cwe', 'CWE-943'),
                            remediation=("Avoid $where and server-side JS evaluation entirely; use typed "
                                         "query operators and strict input validation."),
                            evidence={
                                'url': test_url, 'method': point['method'].upper(),
                                'parameter': point['param'], 'payload_sent': value,
                                'control_sent': control,
                                'proof': 'Payload response differs from same-length inert control response.'
                            },
                            confidence='Medium'
                        )
                        return

    def _send_operators(self, point: Dict[str, Any], operator_params: Dict[str, str]):
        """يرسل بارامتر بأسماء مثل param[$ne] — GET يعدل الرابط، POST يعدل الجسم."""
        url, method = point['url'], point['method'].lower()
        try:
            if method == 'get':
                p = urlparse(url)
                params = parse_qs(p.query, keep_blank_values=True)
                flat = {k: v[0] for k, v in params.items()}
                flat.update(operator_params)
                test_url = urlunparse(p._replace(query=urlencode(flat)))
                return self.context.make_request('get', test_url), test_url
            else:
                data = {i.get('name'): 'test-value' for i in point['context'].get('inputs', []) if i.get('name')}
                data.update(operator_params)
                if point.get('is_json'):
                    return self.context.make_request(method, url, json=data), url
                return self.context.make_request(method, url, data=data), url
        except Exception as e:
            self.logger.debug(f"Operator send failed: {e}")
            return None, point['url']

    def _changed(self, response, base_status: int, base_len: int) -> bool:
        if response.status_code != base_status:
            return True
        length = len(response.text or '')
        if base_len == 0:
            return length > 0
        return abs(length - base_len) / base_len > self.length_ratio

    @staticmethod
    def _same(r1, r2) -> bool:
        """هل الاستجابتان متطابقتان جوهرياً (نفس الرمز وطول متقارب جداً)؟"""
        try:
            if r1.status_code != r2.status_code:
                return False
            l1, l2 = len(r1.text or ''), len(r2.text or '')
            return abs(l1 - l2) <= max(3, 0.01 * max(l1, l2))
        except Exception:
            return False
