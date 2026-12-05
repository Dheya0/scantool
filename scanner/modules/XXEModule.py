# /scanner/modules/XXEModule.py

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin
from copy import deepcopy

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


class XXEModule(ScannerModule):
    """
    [V1 - Initial]
    تكتشف ثغرات XML External Entity (XXE) Injection.
    - تركز على الـ APIs والنماذج التي تقبل أو ترسل بيانات بصيغة XML.
    - تستخدم In-Band للكشف المحلي (مثل قراءة /etc/passwd).
    - تدعم OAST (Out-of-Band) للكشف الأعمى إذا توفر الخادم.
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(self.context.options.get('thread_count', 10))

    def run(self):
        self.logger.info("Starting XML External Entity (XXE) Injection module...")

        all_xxe_payloads = self.context.payloads.get('xxe', [])
        if not all_xxe_payloads:
            self.logger.warning("No XXE payloads found. Skipping.")
            return

        injection_points = self._collect_xxe_points()
        if not injection_points:
            self.logger.info("No endpoints matching XML content types found. Skipping XXE.")
            return

        self.logger.info(f"Testing {len(injection_points)} points for XXE...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_point = {executor.submit(self._test_xxe_on_point, point, all_xxe_payloads): point for point in
                               injection_points}

            for future in as_completed(future_to_point):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing XXE point: {e}")

        self.logger.info("XXE module finished.")

    def _collect_xxe_points(self) -> list:
        """يبحث عن الروابط والنماذج التي يبدو أنها تتعامل مع XML."""
        points = []

        # 1. النماذج التي نوع محتواها صراحة XML (غالباً من APIDiscovery)
        forms_found = self.context.get_shared_data('forms_found', [])
        for form in forms_found:
            content_type = form.get('content_type', '').lower()
            source = form.get('source', '').lower()

            # إذا كان APIDiscovery أو Crawler قد علم النموذج بأنه XML
            if 'xml' in content_type or 'xml' in source:
                # نحتاج إلى تحديد بارامتر "وهمي" أو اسم الجذر لإرسال البايلود كامل كـ Body
                points.append({
                    'url': form['url'],
                    'method': form['method'].lower(),
                    'param': 'xml_body',  # نستخدمه كعلامة في دالة _send_payload المخصصة هنا
                    'is_xml': True
                })

        return points

    def _send_xml_payload(self, point: dict, xml_payload: str):
        """يرسل الـ Payload كجسم (Body) كامل للطلب بـ Content-Type مناسب."""
        url = point['url']
        method = point['method']

        headers = {'Content-Type': 'application/xml'}

        try:
            # نرسل XML كـ data (raw string) وليس json
            response = self.context.make_request(method, url, data=xml_payload, headers=headers, timeout=10)
            return response, url
        except Exception as e:
            self.logger.debug(f"XML request failed to {url}: {e}")
            return None, url

    def _test_xxe_on_point(self, point: dict, payloads: list):
        for p_data in payloads:
            payload_type = p_data.get('type', 'inband')
            payload_template = p_data.get('value', '')
            expected_content = p_data.get('expected', '').lower()

            # --- 1. الكشف الخارجي (OOB) ---
            if payload_type == 'oob':
                if not self.context.oob_manager:
                    continue

                interaction_id, oob_url = self.context.oob_manager.generate_payload_url(prefix="xxe", param="body")
                # تعويض رابط OOB في ملف XML Payload
                final_payload = payload_template.replace('{{oob_url}}', oob_url)

                self._send_xml_payload(point, final_payload)
                time.sleep(3)

                if self.context.oob_manager.check_interaction(interaction_id):
                    self._report_vulnerability(
                        name="XML External Entity (XXE) Injection (OOB/Blind Confirmed)",
                        severity="Critical",
                        description=f"The endpoint '{point['url']}' parses XML input insecurely, allowing external entity resolution. An out-of-band request was received.",
                        point=point, payload=final_payload,
                        proof=f"Received interaction for unique ID: {interaction_id}"
                    )
                    return

            # --- 2. الكشف الداخلي (In-Band) مثل قراءة ملف محلي ---
            elif payload_type == 'inband':
                response, _ = self._send_xml_payload(point, payload_template)

                # [فحص 2026-12 — C4] got_response: استجابة 5xx قد تحمل محتوى الملف
                if got_response(response) and response.text and expected_content:
                    if expected_content in response.text.lower():
                        self._report_vulnerability(
                            name="XML External Entity (XXE) Injection (In-Band Confirmed)",
                            severity="Critical",
                            description=f"The endpoint '{point['url']}' parses XML input insecurely and returns the contents of local files (like /etc/passwd) in the response.",
                            point=point, payload=payload_template,
                            proof=f"Found expected file content string '{expected_content}' in response."
                        )
                        return

    def _report_vulnerability(self, name: str, severity: str, description: str, point: dict, payload: str, proof: str):
        self.context.add_vulnerability(
            name=name, severity=severity, description=description, cwe="CWE-611",
            remediation="Disable resolution of External Entities (XXE) and Document Type Declarations (DTDs) in your XML parser configuration.",
            evidence={
                'url': point['url'],
                'method': point['method'].upper(),
                'payload_sent': payload,
                'proof_of_concept': proof
            }
        )