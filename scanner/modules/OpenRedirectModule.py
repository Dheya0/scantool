# /scanner/modules/OpenRedirectModule.py

import re
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_critical_route_active_test_allowed


class OpenRedirectModule(ScannerModule):
    """
    [تطوير 2026-12] كشف إعادة التوجيه المفتوحة (CWE-601).

    الأسلوب:
    - يجمع البارامترات المرشحة (redirect/url/next/return/continue/dest/target/
      rurl/forward/goto/out/view/callback/to/link/exit/u + أي بارامتر يقبل قيمة
      تبدو مساراً بشرطة مائلة).
    - لكل حمولة من payloads.json (open_redirect): يرسل قيمة توجيه لنطاق خارجي
      مع nonce فريد، ثم يتحقق من رأس Location:
        * رمز 3xx + Location يشير للنطاق الخارجي (وليس الهدف) → الثغرة مؤكدة
          بدرجة High — وأثبتنا أن الخادم يحوّل للمهاجم من اختياره.
    - يتحقق من أساليب bypass (protocol-relative // و /\\ و URL-encoded) لأن
      المرشحات غالباً تفحص https:// فقط.
    - مقارنة بالخط الأساس: لا إبلاغ إن كان التحويل يبقى داخل نطاق الهدف.
    """
    PHASE = 4

    REDIRECT_PARAM_NAMES = re.compile(
        r'redirect|redir|url|uri|next|return|continue|dest|destination|target|rurl|'
        r'forward|goto|out|view|callback|link|exit|u|to|goto|window|jump', re.I)

    MAX_POINTS = 60  # سقف موحّد للنقاط المختبرة نشطاً (متسق مع مسار الفحص التكيفي)

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(10, int(getattr(self.context, "options", {}).get('thread_count', 10)))
        self.external_host = 'example.org'  # نطاق تجريبي خارجي آمن للإبلاغ فقط

    def run(self):
        self.logger.info("Starting Open Redirect module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_inert_redirect_checks()
            return
        payloads = self.context.payloads.get('open_redirect', [])
        if not payloads:
            self.logger.warning("No open_redirect payloads. Skipping.")
            return

        points = self._collect_redirect_points()
        if not points:
            self.logger.info("No redirect-like parameters found.")
            return

        # ترتيب حتمي قبل السقف حتى يكون الاختيار قابلاً للتكرار بين الفحوصات.
        points = sorted(
            points,
            key=lambda p: (str(p.get("url", "")), str(p.get("param", "")))
        )[:self.MAX_POINTS]

        self.logger.info(f"Testing {len(points)} redirect-capable points...")
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._test_point, point, payloads): point for point in points}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Open redirect test error: {e}")

        self.logger.info("Open Redirect module finished.")


    def _run_inert_redirect_checks(self):
        """Use an unroutable .invalid destination and never follow the redirect."""
        points = [
            point for point in self._collect_redirect_points()
            if str(point.get("method", "get")).lower() == "get"
            and str(point.get("input_location", "query")).lower() == "query"
            and is_critical_route_active_test_allowed(
                str(point.get("url") or ""), getattr(self.context, "options", {})
            )
        ]
        summary = {
            "mode": "adaptive_no_follow",
            "points_discovered": len(points),
            "points_tested": 0,
            "open_redirects_confirmed": 0,
            "external_redirect_followed": False,
        }

        for point in points[:30]:
            if self.context.remaining_scan_seconds <= 0:
                break
            point.setdefault("context", {})["allow_redirects"] = False
            baseline_value = self._baseline_value(point) or "home"
            baseline, _ = self._send_payload(point, baseline_value)
            baseline_location = (
                str(baseline.headers.get("Location", "") or "")
                if got_response(baseline) else ""
            )

            nonce = uuid.uuid4().hex[:16]
            host = f"esscan-{nonce}.invalid"
            canary = f"https://{host}/assessment-probe"
            response, test_url = self._send_payload(point, canary)
            if not got_response(response):
                continue
            summary["points_tested"] += 1

            location = str(response.headers.get("Location", "") or "")
            parsed_location = urlparse(location)
            if (
                response.status_code in (301, 302, 303, 307, 308)
                and parsed_location.hostname == host
                and location != baseline_location
            ):
                summary["open_redirects_confirmed"] += 1
                self.context.add_vulnerability(
                    name="Unvalidated Open Redirect (No-Follow Confirmed)",
                    severity="Medium",
                    description=(
                        "The endpoint returned a redirect to a unique external canary destination "
                        "controlled by the scanner. Redirect following was disabled, so no external "
                        "site was contacted."
                    ),
                    cwe="CWE-601",
                    remediation=(
                        "Allow only relative destinations or validate absolute destinations against "
                        "a strict server-side allowlist. Prefer opaque destination identifiers."
                    ),
                    evidence={
                        "url": test_url,
                        "method": "GET",
                        "parameter": point.get("param"),
                        "status_code": response.status_code,
                        "location_host": parsed_location.hostname,
                        "baseline_location_present": bool(baseline_location),
                        "external_redirect_followed": False,
                        "canary_domain": ".invalid",
                    },
                    confidence=0.95,
                )

        self.context.set_shared_data("open_redirect_adaptive_summary", summary)
        self.logger.info("Adaptive open-redirect summary: %s", summary)

    def _collect_redirect_points(self) -> List[Dict[str, Any]]:
        """كل نقاط الحقن (روابط + نماذج + بارامترات معدّنة) التي يبدو اسمها توجيهاً."""
        points = []
        for point in self._collect_injection_points():
            if self.REDIRECT_PARAM_NAMES.search(point.get('param', '') or ''):
                points.append(point)
        return points

    def _redirect_stays_internal(self, location: str) -> bool:
        """مقارنة أسماء المضيفين المُحلَّلة؛ المطابقة النصية الجزئية تفبرك «داخلية» كاذبة.
        مثال: Location: https://target.evil.tld/?next=app.target.test لا يُعد داخلياً.
        """
        target_host = (urlparse(self.context.target_url).hostname or '').lower()
        location_host = (urlparse(str(location or '')).hostname or '').lower()
        if not target_host or not location_host:
            return False
        return location_host == target_host or location_host.endswith('.' + target_host)

    def _test_point(self, point: Dict[str, Any], payloads: List[Dict]):
        baseline_resp, _ = self._send_payload(point, self._baseline_value(point) or 'home')
        baseline_location = ''
        if got_response(baseline_resp):
            baseline_location = baseline_resp.headers.get('Location', '')

        for p_data in payloads:
            raw_value = p_data.get('value') if isinstance(p_data, dict) else None
            if not isinstance(raw_value, str) or not raw_value:
                # حمولة تالفة يجب ألا تُجهض بقية الفحص على هذه النقطة.
                continue
            nonce = uuid.uuid4().hex[:8]
            payload_value = raw_value.replace('{{nonce}}', nonce)

            response, test_url = self._send_payload(point, payload_value)
            if not got_response(response):
                continue

            location = response.headers.get('Location', '') or ''
            status = response.status_code

            # إعادة توجيه فعلية (3xx أو ترويسة Location موجودة)
            is_redirect = status in (301, 302, 303, 307, 308) or bool(location)
            points_external = self.external_host in location
            stays_internal = self._redirect_stays_internal(location)

            if is_redirect and points_external and not stays_internal:
                self.context.add_vulnerability(
                    name="Open Redirect (Unvalidated Forwarding)",
                    severity="Medium",
                    description=(f"The parameter '{point['param']}' redirects users to an arbitrary external "
                                 "domain. Open redirects are heavily abused in phishing campaigns (the URL "
                                 "looks like your trusted domain) and in OAuth/token-stealing flows."),
                    cwe=p_data.get('cwe', 'CWE-601'),
                    remediation=("Validate the redirect destination against a strict allowlist of trusted "
                                 "domains/paths. Prefer server-side mapping of opaque keys (e.g. ?next=home) "
                                 "instead of raw URLs. Never accept protocol-relative (//) destinations."),
                    evidence={
                        'url': test_url,
                        'method': point['method'].upper(),
                        'parameter': point['param'],
                        'payload_sent': payload_value,
                        'status_code': status,
                        'location_header': location[:300],
                        'proof': (f"Server responded {status} with Location header pointing outside the "
                                  f"scanned target ('{self.external_host}').")
                    },
                    confidence='High'
                )
                return  # نقطة واحدة تكفي

            # تحويل في المتصفح عبر meta-refresh أو JS location (أضعف دلالة)
            if response.text:
                body = response.text[:5000]
                if self.external_host in body and nonce in body:
                    dom_based = re.search(
                        rf'(content=["\'][^"\']*url=|location\.(?:href|replace)\s*[=(])[^"\')]*'
                        rf'{re.escape(self.external_host)}', body, re.I)
                    if dom_based and nonce in body:
                        self.context.add_vulnerability(
                            name="Potential DOM/Client-Side Open Redirect",
                            severity="Low",
                            description=(f"The parameter '{point['param']}' appears to be reflected into a "
                                         "client-side redirect mechanism (meta-refresh or JS location) with "
                                         "an external destination."),
                            cwe=p_data.get('cwe', 'CWE-601'),
                            remediation="Validate redirect targets client and server-side; avoid reflecting raw URLs into redirect logic.",
                            evidence={
                                'url': test_url, 'parameter': point['param'],
                                'payload_sent': payload_value,
                                'proof': f"External host reflected into redirect logic: {dom_based.group(0)[:120]}"
                            },
                            confidence='Low'
                        )
                        return
