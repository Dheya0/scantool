# /scanner/modules/SSTIModule.py

import random
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint, is_critical_route_active_test_allowed


class SSTIModule(ScannerModule):
    """
    [النسخة النهائية V4 — بعد فحص 2026-12]
    وحدة فحص ثغرات Server-Side Template Injection.
    - [نتيجة الفحص C11] نتيجة العملية الحسابية (مثل "49") يجب أن تكون جديدة عن الخط
      الأساس: صفحة تعرض سعراً "$49.00" أو "(49 comments)" لم تعد تُبلَّغ وهمياً.
    - توحيد مفاتيح المحرك: يقرأ tech أو engine (كان التعارض يُعطّل حمولات RCE كلياً).
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 15))

    def run(self):
        self.logger.info("Starting Server-Side Template Injection (SSTI) module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_adaptive_math_checks()
            return

        all_ssti_payloads = self.context.payloads.get('ssti', [])
        if not all_ssti_payloads:
            self.logger.warning("No SSTI payloads found. Skipping.")
            return

        injection_points = self._collect_injection_points()
        if not injection_points:
            self.logger.info("No potential injection points found for SSTI.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for SSTI in parallel...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_point_for_ssti, point, all_ssti_payloads): point for point in
                               injection_points}

            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing SSTI point: {e}")

        self.logger.info("SSTI module finished.")


    @staticmethod
    def _generate_math_canaries():
        """Generate unique constant-only arithmetic expressions; no object or environment access."""
        a, b, c, d = (random.randint(31, 97) for _ in range(4))
        return [
            (f"{{{{{a}*{b}}}}}", str(a * b), "curly_arithmetic_product"),
            (f"{{{{{c}+{d}}}}}", str(c + d), "curly_arithmetic_sum"),
        ]

    @staticmethod
    def _is_read_only_template_point(point):
        method = str(point.get("method", "get")).lower()
        if method == "get":
            return True
        if method != "post":
            return False
        context = point.get("context", {}) or {}
        return is_read_only_assessment_endpoint(
            point.get("url", ""),
            context,
            ("search", "query", "filter", "lookup", "preview", "validate", "calculate"),
        )

    def _run_adaptive_math_checks(self):
        """Prove template evaluation with harmless arithmetic; do not attempt RCE."""
        points = []
        for point in self._collect_injection_points():
            if not is_critical_route_active_test_allowed(str(point.get("url") or ""), getattr(self.context, "options", {})):
                continue
            location = str(point.get("input_location", "query")).lower()
            if location not in {"query", "body"} or not self._is_read_only_template_point(point):
                continue
            if re.search(
                r"(?i)password|passwd|secret|token|session|auth|csrf|api.?key|command|shell|exec",
                str(point.get("param", "")),
            ):
                continue
            if str(point.get("method", "get")).lower() == "post":
                point.setdefault("context", {})["assessment_read_only"] = True
            points.append(point)

        summary = {
            "mode": "adaptive_math_only",
            "points_discovered": len(points),
            "points_tested": 0,
            "evaluations_confirmed": 0,
            "rce_attempted": False,
            "data_access_attempted": False,
        }
        for point in points[:30]:
            if self.context.remaining_scan_seconds <= 0:
                break
            baseline_value = self._baseline_value(point)
            baseline, _ = self._send_payload(point, baseline_value)
            if not got_response(baseline) or not baseline.text:
                continue
            summary["points_tested"] += 1
            baseline_text = str(baseline.text or "")

            confirmations = []
            for expression, expected, kind in self._generate_math_canaries():
                if self.context.remaining_scan_seconds <= 0:
                    break
                response, test_url = self._send_payload(point, expression)
                if not got_response(response) or not response.text:
                    continue
                body = str(response.text or "")
                if expected in body and expression not in body and expected not in baseline_text:
                    confirmations.append({
                        "expression": expression,
                        "expected": expected,
                        "kind": kind,
                        "url": test_url,
                        "status": response.status_code,
                    })

            # Two independently generated arithmetic results reduce accidental
            # number matches and distinguish evaluation from ordinary reflection.
            if len(confirmations) >= 2:
                summary["evaluations_confirmed"] += 1
                evidence = confirmations[:2]
                self.context.add_vulnerability(
                    name="Server-Side Template Injection (Arithmetic Evaluation Confirmed)",
                    severity="High",
                    description=(
                        "Two independent constant-only arithmetic expressions were evaluated by the "
                        "server-side template layer. No object traversal, environment access, command "
                        "execution, file access, or external callback was attempted."
                    ),
                    cwe="CWE-1336",
                    remediation=(
                        "Do not interpolate user-controlled strings into template source. Pass values "
                        "as data variables and use the template engine's context-aware escaping."
                    ),
                    evidence={
                        "url": point.get("url"),
                        "method": str(point.get("method", "GET")).upper(),
                        "parameter": point.get("param"),
                        "input_location": point.get("input_location", "query"),
                        "independent_math_proofs": [
                            {
                                "expression": item["expression"],
                                "expected_result": item["expected"],
                                "observed_status": item["status"],
                            }
                            for item in evidence
                        ],
                        "baseline_did_not_contain_results": True,
                        "rce_attempted": False,
                        "file_access_attempted": False,
                        "oast_callback_attempted": False,
                    },
                    confidence=0.90,
                )

        self.context.set_shared_data("ssti_adaptive_summary", summary)
        self.logger.info("Adaptive SSTI summary: %s", summary)

    def _get_baseline_text(self, point: Dict) -> str:
        """[فحص 2026-12] نص الخط الأساس: نفس الطلب بقيمة بريئة."""
        response, _ = self._send_payload(point, self._baseline_value(point))
        return (response.text if got_response(response) else '') or ''

    def _test_point_for_ssti(self, point: Dict[str, Any], payloads: List[Dict]):
        """يختبر نقطة واحدة. يبدأ بالعمليات الحسابية ثم ينتقل للـ RCE إذا نجح."""
        self.logger.debug(f"Testing SSTI on param '{point['param']}' at '{point['url']}'")

        detected_engine = None
        math_payloads = [p for p in payloads if p.get('type') == 'math-based']
        baseline_text = self._get_baseline_text(point)

        # --- 1. الكشف الأولي (Math-based) مع مقارنة فرقية عن الخط الأساس ---
        for p_data in math_payloads:
            payload_value = p_data.get('value')
            expected_result = p_data.get('expected')

            if not payload_value or not expected_result: continue

            # [فحص 2026-12] تعشيق العملية الحسابية: ناتج فريد (مثل 384*561) يكاد لا يوجد في
            # صفحة أصلاً، فتصبح المقارنة بالخط الأساس حاسمة بدل ناتج ثابت "49" شائع جداً.
            m = re.search(r'(\d+)\s*\*\s*(\d+)', payload_value)
            if m and str(int(m.group(1)) * int(m.group(2))) == str(expected_result):
                a, b = random.randint(101, 997), random.randint(101, 997)
                payload_value = payload_value[:m.start()] + f"{a}*{b}" + payload_value[m.end():]
                expected_result = str(a * b)

            response, test_url = self._send_payload(point, payload_value)

            if got_response(response) and response.text:
                evaluated = expected_result in response.text and payload_value not in response.text
                pre_existing = expected_result in baseline_text  # [فحص C11] كان موجوداً أصلاً؟
                if evaluated and not pre_existing:
                    detected_engine = p_data.get('tech') or p_data.get('engine') or 'Generic'

                    self.context.add_vulnerability(
                        name=f"Template Injection - {detected_engine} (Math Evaluation)",
                        severity="High",
                        description=f"The application evaluates user input as a server-side template. The math payload '{payload_value}' was evaluated to '{expected_result}'.",
                        cwe=p_data.get('cwe', "CWE-1336"),
                        remediation="Do not pass raw user input to template engines. Use logic-less templates or proper context-aware escaping.",
                        evidence={
                            'url': test_url,
                            'method': point['method'].upper(),
                            'parameter': point['param'],
                            'payload_sent': payload_value,
                            'proof': f"Server evaluated the payload and returned: {expected_result} (absent in baseline)"
                        }
                    )
                    break  # توقف عن تجربة حمولات حسابية أخرى، وجدنا المحرك!

        # --- 2. تصعيد الهجوم (RCE Escalation) ---
        if detected_engine:
            self.logger.warning(f"Confirmed SSTI ({detected_engine}). Escalating to RCE...")

            rce_payloads = [p for p in payloads if p.get('type') == 'rce-poc'
                            and detected_engine in (p.get('tech'), p.get('engine'))]
            for p_data in rce_payloads:
                if self._test_rce_via_oast(point, p_data):
                    return  # نجح الـ RCE، انتهينا من هذا البارامتر

    def _test_rce_via_oast(self, point: Dict[str, Any], p_data: Dict) -> bool:
        """يختبر القدرة على تنفيذ أوامر الخادم (RCE) عبر استدعاء OAST."""
        payload_template = p_data.get('value', '')

        if '{{oob_url}}' not in payload_template:
            return False

        oob_manager = self.context.oob_manager
        if not oob_manager:
            self.logger.debug("OAST manager not available. Skipping RCE confirmation.")
            return False

        interaction_id, oob_url = oob_manager.generate_payload_url(prefix="ssti-rce", param=point['param'])
        final_payload = payload_template.replace('{{oob_url}}', oob_url)

        self.logger.info(f"Attempting RCE with OAST payload on {point['url']}")

        # إرسال حمولة RCE
        response, test_url = self._send_payload(point, final_payload)

        # انتظار التفاعل
        time.sleep(4)

        if oob_manager.check_interaction(interaction_id):
            self.logger.warning(f"[CRITICAL] RCE via SSTI Confirmed! ID: {interaction_id}")
            self.context.add_vulnerability(
                name=f"SSTI leading to Remote Code Execution ({p_data.get('tech') or p_data.get('engine')})",
                severity="Critical",
                description="A template injection payload successfully executed a system command (RCE) that resulted in an out-of-band interaction.",
                cwe="CWE-94",  # Improper Control of Generation of Code
                remediation="Ensure templates do not have access to insecure native functions (like `os` or `subprocess`). Sanitize all input.",
                evidence={
                    'url': test_url,
                    'method': point['method'].upper(),
                    'parameter': point['param'],
                    'payload_sent': final_payload,
                    'oob_interaction_id': interaction_id,
                    'proof': 'Out-of-Band (OAST) DNS/HTTP interaction received after executing system command.'
                }
            )
            return True
        return False
