# /scanner/modules/WAFDetectionModule.py

import time
import uuid
from urllib.parse import urljoin, quote
from typing import Dict, Any, Optional

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class WAFDetectionModule(ScannerModule):
    """
    [V5 - The Masterpiece Edition]
    - تنفيذ متتابع (Sequential) للطلبات لاحترام polite_delay وتجنب حظر Rate-Limiting.
    - نظام إعادة محاولة (Retry) موحد لجميع الحمولات (المرجعية والخبيثة).
    - تشفير URL آمن باستخدام quote.
    """
    PHASE = 1

    SCORE_BEHAVIORAL_BLOCK = 10
    SCORE_HEADER_PRESENCE = 5
    SCORE_BODY_SIGNATURE = 3
    DETECTION_THRESHOLD = 8

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.polite_delay = float(self.context.options.get('polite_delay', 0.1))

        self.fingerprints = {
            "headers": {
                "server": {
                    "cloudflare": "Cloudflare", "awselb": "AWS WAF", "aws-waf": "AWS WAF",
                    "sucuri": "Sucuri CloudProxy", "shield": "CloudShield", "f5": "F5 BIG-IP", "akamai": "Akamai"
                },
                "set-cookie": {
                    "incap_ses": "Imperva (Incapsula)", "visid_incap": "Imperva (Incapsula)",
                    "__cfduid": "Cloudflare", "cf_clearance": "Cloudflare",
                    "f5_cspm": "F5 BIG-IP", "ak_bmsc": "Akamai"
                },
                "x-waf-event-info": {"-": "Reblaze WAF"}, "cf-ray": {"-": "Cloudflare"},
                "x-iinfo": {"-": "Imperva (Incapsula)"}, "x-sucuri-id": {"-": "Sucuri CloudProxy"},
                "x-mod-security": {"-": "ModSecurity"}, "x-amz-cf-id": {"-": "AWS CloudFront/WAF"},
                "x-fw-id": {"-": "Generic WAF"}
            },
            "body": {
                "cloudflare": "Cloudflare", "check the box to proceed": "Cloudflare Bot Management",
                "powered by sucuri": "Sucuri CloudProxy", "incapsula incident id": "Imperva (Incapsula)",
                "violates the security policy": "AWS WAF", "request rejected": "Generic WAF/Firewall",
                "access denied": "Generic WAF/Firewall", "waf-block": "Generic WAF/Firewall",
                "mod_security": "ModSecurity"
            }
        }

    def _fetch_with_retry_and_delay(self, data: Any, retries: int = 3) -> Optional[Any]:
        """دالة موحدة لإرسال الطلب مع احترام التأخير وإعادة المحاولة عند الفشل."""
        for attempt in range(retries):
            if self.polite_delay > 0:
                time.sleep(self.polite_delay)

            try:
                if isinstance(data, dict):
                    resp = self.context.make_request('get', data['url'], headers=data['headers'])
                else:
                    resp = self.context.make_request('get', data)

                # [فحص 2026-12 — C4] استجابة 403/4xx دليل حجب وليست "لا استجابة"
                if resp is not None:
                    return resp
            except Exception as e:
                self.logger.debug(f"Fetch attempt {attempt + 1} failed: {e}")

            time.sleep(1)  # تأخير إضافي (Backoff) قبل إعادة المحاولة
        return None

    def run(self):
        self.logger.info("Starting advanced WAF detection (Sequential Mode)...")
        base_url = self.context.target_url

        # 1. جلب الطلب المرجعي
        normal_url = urljoin(base_url, f"/waf-test-normal-{uuid.uuid4().hex[:4]}")
        resp_norm = self._fetch_with_retry_and_delay(normal_url)

        # [فحص 2026-12 — C4] 404/403 خط أساس صالح — الفشل الحقيقي هو عدم وصول أي استجابة
        if resp_norm is None:
            self.logger.warning("WAF detection inconclusive: Could not get a normal baseline response.")
            return

        # 2. تجهيز الحمولات
        xss_payload = quote("<script>alert('waf-test')</script>")
        sqli_payload = quote("1' UNION SELECT NULL,NULL--")

        probes = {
            'xss': urljoin(base_url, f"?param={xss_payload}"),
            'lfi': urljoin(base_url, "?file=../../../../etc/passwd"),
            'sqli': urljoin(base_url, f"?id={sqli_payload}"),
            'bad_ua': {'url': base_url, 'headers': {'User-Agent': 'sqlmap/1.5'}}
        }

        # 3. إرسال الحمولات بشكل متتابع (Sequential)
        # هذا يحمينا من حظر الـ Rate Limiting ويضمن دقة اختبار الـ WAF
        responses = {'normal': resp_norm}
        for name, data in probes.items():
            resp = self._fetch_with_retry_and_delay(data)
            if resp is not None:
                responses[name] = resp

        # 4. تحليل النتائج
        self._analyze_responses(responses)
        self.logger.info("WAF detection finished.")

    def _analyze_responses(self, responses: dict):
        score = 0
        clues = set()
        detected_waf_name = "Generic WAF"
        resp_norm = responses.get('normal')

        for probe_name in ['xss', 'lfi', 'sqli', 'bad_ua']:
            resp_mal = responses.get(probe_name)
            if resp_mal is None: continue

            if resp_norm.status_code not in [403, 406, 501] and resp_mal.status_code in [403, 406, 429, 501]:
                score += self.SCORE_BEHAVIORAL_BLOCK
                clues.add(f"Behavioral Block: Probe '{probe_name}' blocked with status {resp_mal.status_code}")

            waf_from_headers = self._analyze_headers(resp_mal.headers)
            waf_from_body = self._analyze_body(resp_mal)

            if waf_from_headers:
                score += self.SCORE_HEADER_PRESENCE
                clues.update([f"Header Signature: Detected '{w}'" for w in waf_from_headers])
                detected_waf_name = list(waf_from_headers)[0]

            if waf_from_body:
                score += self.SCORE_BODY_SIGNATURE
                clues.update([f"Body Signature: Detected '{w}'" for w in waf_from_body])
                if detected_waf_name == "Generic WAF":
                    detected_waf_name = list(waf_from_body)[0]

        if score >= self.DETECTION_THRESHOLD:
            confidence = "High" if score >= self.SCORE_BEHAVIORAL_BLOCK else "Medium"
            self.logger.warning(f"WAF DETECTED: {detected_waf_name} (Score: {score})")

            techs = self.context.get_shared_data('technologies', {})
            techs['waf'] = detected_waf_name
            self.context.set_shared_data('technologies', techs)

            self.context.add_vulnerability(
                name=f"WAF Detected: {detected_waf_name}",
                severity="Info",
                description=f"The application is protected by a '{detected_waf_name}' WAF.",
                cwe="CWE-693",
                remediation="Ensure IP whitelisting if performing an authenticated scan.",
                evidence={
                    'detected_waf': detected_waf_name,
                    'confidence_score': f"{score}/{self.DETECTION_THRESHOLD}",
                    'detection_clues': sorted(list(clues))
                }
            )

    def _analyze_headers(self, headers: Dict[str, str]) -> set:
        found = set()
        if not headers: return found

        for h_name, sig_map in self.fingerprints['headers'].items():
            header_value = headers.get(h_name, headers.get(h_name.title(), headers.get(h_name.upper())))
            if not header_value: continue

            for sig, waf_name in sig_map.items():
                if sig == "-" or sig in header_value.lower():
                    found.add(waf_name)
        return found

    def _analyze_body(self, response) -> set:
        found = set()
        if response is None or not response.text: return found

        content_type = response.headers.get('Content-Type', '').lower()
        if not any(t in content_type for t in ['text', 'json', 'xml']):
            return found

        body_lower = response.text.lower()
        for sig, waf_name in self.fingerprints['body'].items():
            if sig in body_lower:
                found.add(waf_name)

        return found