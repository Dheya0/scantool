# /scanner/modules/SSTIModule.py

import random
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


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
        self.max_workers = int(self.context.options.get('thread_count', 15))

    def run(self):
        self.logger.info("Starting Server-Side Template Injection (SSTI) module...")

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
