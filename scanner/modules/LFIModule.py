# /scanner/modules/LFIModule.py

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


class LFIModule(ScannerModule):
    """
    [النسخة النهائية V4 — بعد فحص 2026-12]
    وحدة فحص ثغرات إدراج الملفات (LFI/RFI).
    - [نتيجة الفحص H1] محتوى "المتوقع" (root:x:0:0:، localhost...) يجب أن يكون جديداً
      بالنسبة للخط الأساس: صفحة تحتوي كلمة localhost طبيعياً لم تعد تُبلَّغ LFI وهمياً.
    - استقبال استجابات 4xx/5xx كأدلة عبر got_response.
    """
    PHASE = 4  # مرحلة الهجوم النشط

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(self.context.options.get('thread_count', 20))

        # رسائل خطأ تشير بقوة لاحتمالية ثغرة LFI/RFI (PHP & Java & ASP)
        self.error_signatures = [
            "failed to open stream: no such file or directory",
            "include(): failed opening",
            "require(): failed opening",
            "warning: file_get_contents",
            "java.io.FileNotFoundException",
            "System.IO.FileNotFoundException"
        ]

    def run(self):
        self.logger.info("Starting Local File Inclusion (LFI) module...")

        all_lfi_payloads = self.context.payloads.get('lfi', [])
        if not all_lfi_payloads:
            self.logger.warning("No LFI payloads found. Skipping module.")
            return

        techs = self.context.get_shared_data('technologies', {})
        target_os = techs.get('os_type') or ('windows' if 'iis' in techs.get('webserver', '').lower() else None)

        payloads_to_test = self._filter_payloads_by_os(all_lfi_payloads, target_os)

        injection_points = self._collect_injection_points()
        if not injection_points:
            self.logger.info("No potential injection points found for LFI.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for LFI in parallel...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_point_for_lfi, point, payloads_to_test): point for point in
                               injection_points}

            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing LFI point: {e}")

        self.logger.info("LFI module finished.")

    def _filter_payloads_by_os(self, all_payloads: list, target_os: Optional[str]) -> list:
        """يقلل عدد الطلبات باختيار الحمولات المتوافقة مع الخادم."""
        if target_os:
            self.logger.info(f"Target OS inferred as '{target_os}'. Filtering LFI payloads.")
            return [p for p in all_payloads if not p.get('os') or p.get('os') == target_os]
        else:
            self.logger.info("No specific OS detected. Using all generic LFI payloads.")
            return all_payloads

    def _get_baseline_text(self, point: Dict) -> str:
        """[فحص 2026-12] نص الخط الأساس: نفس الطلب بقيمة بريئة (للمقارنة الفرقية)."""
        response, _ = self._send_payload(point, self._baseline_value(point))
        return (response.text if got_response(response) else '') or ''

    def _test_point_for_lfi(self, point: Dict, payloads: List[Dict]) -> bool:
        """
        يختبر نقطة حقن واحدة بحمولات متعددة. يتوقف عند أول اكتشاف للثغرة
        تجنباً لإرهاق الخادم أو تكرار الإبلاغ عن نفس البارامتر.
        """
        self.logger.debug(f"Testing LFI on param '{point['param']}' at '{point['url']}'")

        baseline_text = self._get_baseline_text(point).lower()

        for p_data in payloads:
            payload_value = p_data.get('value')
            expected_content = (p_data.get('expected') or '').lower()

            response, test_url = self._send_payload(point, payload_value)

            if not got_response(response) or not response.text:
                continue

            resp_text_lower = response.text.lower()

            # --- 1. الكشف القطعي (High Confidence): محتوى متوقع جديد عن الخط الأساس ---
            if expected_content and expected_content in resp_text_lower and expected_content not in baseline_text:
                self._report_vulnerability(
                    name="Local File Inclusion (Confirmed)",
                    severity="High",
                    description=f"The parameter '{point['param']}' is vulnerable to LFI. The payload '{payload_value}' successfully included a local file.",
                    cwe=p_data.get('cwe', "CWE-22"),
                    remediation="Sanitize user input. Avoid passing raw user input to filesystem APIs. Use indirect object references (e.g., mapped IDs) instead of filenames.",
                    point=point,
                    url=test_url,
                    payload=payload_value,
                    proof=f"Found expected file content string '{expected_content}' in response (absent in baseline)."
                )
                return True

            # --- 2. الكشف الاستدلالي: خطأ نظام ملفات جديد عن الخط الأساس ---
            if not expected_content and any(sig in resp_text_lower for sig in self.error_signatures) \
                    and not any(sig in baseline_text for sig in self.error_signatures):
                self._report_vulnerability(
                    name="Potential LFI (Error Revealed)",
                    severity="Medium",
                    description=f"The application returned a revealing file system error when testing '{point['param']}' with an LFI payload.",
                    cwe="CWE-22",
                    remediation="Disable display_errors in production. Validate input strictly against an allowlist.",
                    point=point,
                    url=test_url,
                    payload=payload_value,
                    proof="Response contained a filesystem inclusion error message (absent in baseline)."
                )
                return True

        return False

    def _report_vulnerability(self, name: str, severity: str, description: str, cwe: str, remediation: str, point: dict,
                              url: str, payload: str, proof: str):
        """دالة مساعدة لإرسال التقرير إلى ScanContext بشكل نظيف."""
        self.context.add_vulnerability(
            name=name,
            severity=severity,
            description=description,
            cwe=cwe,
            remediation=remediation,
            evidence={
                'url': url,
                'method': point['method'].upper(),
                'parameter': point['param'],
                'payload': payload,
                'proof_of_concept': proof
            }
        )
