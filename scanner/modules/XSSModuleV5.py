# /scanner/modules/XSSModuleV5.py

import re
import uuid
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Any, Optional

from bs4 import BeautifulSoup
from selenium.common.exceptions import TimeoutException

try:
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
except ImportError:
    WebDriverWait = EC = None

# [1. التغيير المعماري] استيراد الفئات الأساسية
from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment, is_read_only_assessment_endpoint, is_critical_route_active_test_allowed


class XSSModuleV5(ScannerModule):
    """
    [النسخة النهائية V5] وحدة كشف XSS (Reflected, Stored, DOM).
    - تعتمد على ScanContext لفك الارتباط.
    - ترث وتوسع (Extend) وظائف ScannerModule لدعم فحص الرؤوس (Headers).
    - تستخدم Selenium للتحقق الدقيق.
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = int(getattr(self.context, "options", {}).get('thread_count', 20))
        self.dom_xss_sources = r"(\.location|\.documentURI|window\.name|localStorage|sessionStorage)"
        self.dom_xss_sinks = r"(\.innerHTML|\.outerHTML|\.html\(|\.append\(|document\.write\(|eval\()"
        self.dom_xss_pattern = re.compile(f"{self.dom_xss_sources}.*?{self.dom_xss_sinks}", re.I | re.DOTALL)
        self.already_checked_dom_xss = set()

    def run(self):
        self.logger.info("Starting advanced XSS module (Reflected, Stored, DOM, Headers)...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._run_non_destructive_checks()
            return

        # [2. استخدام السياق]
        xss_payloads = self.context.payloads.get('xss', [])
        if not xss_payloads:
            return self.logger.warning("No XSS payloads found. Skipping.")

        # استدعاء الدالة (التي قمنا بتوسيعها في الأسفل)
        injection_points = self._collect_injection_points()

        if not injection_points:
            return self.logger.info("No potential injection points found for XSS.")

        self.logger.info(f"Testing {len(injection_points)} points for Reflected and Stored XSS in parallel...")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # استخدام as_completed لالتقاط الأخطاء إن وجدت
            futures = {executor.submit(self._test_injection_point, point, xss_payloads): point for point in
                       injection_points}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"Error testing point: {e}")

        self.logger.info("Analyzing pages for DOM-Based XSS patterns...")
        for url in list(self.context.get_shared_data('urls_found', [])):
            self._test_dom_based_xss(url)

        self.logger.info("XSS module finished.")


    def _run_non_destructive_checks(self):
        """Test inert HTML parsing first, then a constrained browser-only DOM canary."""
        points = []
        for point in self._collect_injection_points():
            if not is_critical_route_active_test_allowed(str(point.get("url") or ""), getattr(self.context, "options", {})):
                continue
            method = str(point.get("method", "get")).lower()
            location = str(point.get("input_location", "query")).lower()
            if method not in {"get", "post"} or location not in {"query", "body"}:
                continue
            if point.get("type") == "header":
                continue
            if re.search(
                r"(?i)password|passwd|secret|token|session|auth|csrf|api.?key|command|shell|exec",
                str(point.get("param", "")),
            ):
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
            "mode": "adaptive_html_and_dom_canary",
            "points_discovered": len(points),
            "points_tested": 0,
            "html_injection_candidates": 0,
            "script_execution_attempted": False,
            "script_execution_confirmed": 0,
            "stored_input_attempted": False,
            "browser_verification_available": False,
            "read_only_post_points": sum(1 for point in points if point.get("method") == "post"),
        }

        for point in points[:30]:
            if self.context.remaining_scan_seconds <= 0:
                break

            nonce = uuid.uuid4().hex[:16]
            marker = f"esscan-{nonce}"
            inert_probe = f'<esscan-canary data-esscan="{marker}"></esscan-canary>'
            response, test_url = self._send_payload(point, inert_probe)
            if not got_response(response) or not response.text:
                continue
            summary["points_tested"] += 1

            soup = BeautifulSoup(response.text, "html.parser")
            element = soup.find("esscan-canary", attrs={"data-esscan": marker})
            if element is None:
                continue

            summary["html_injection_candidates"] += 1
            executed = False
            script_attempted_for_point = False
            dom_nonce = uuid.uuid4().hex[:16]

            # Initialize the browser lazily, only after a real HTML reflection
            # candidate exists. Ordinary scans without such a candidate remain
            # HTTP-only and do not pay the Selenium startup cost.
            canary_browser_available = False
            if (
                str(point.get("method", "get")).lower() == "get"
                and str(point.get("input_location", "query")).lower() == "query"
                and WebDriverWait
                and self.context.remaining_scan_seconds > 0
            ):
                canary_browser_available = bool(self.context.selenium_driver)
                summary["browser_verification_available"] = (
                    summary["browser_verification_available"] or canary_browser_available
                )

            # It writes one random attribute; it does not alert, navigate, fetch,
            # read storage/cookies, or persist data.
            if canary_browser_available:
                dom_probe = (
                    '<svg xmlns="http://www.w3.org/2000/svg" '
                    f"onload=\"document.documentElement.setAttribute('data-esscan-xss','{dom_nonce}')\"></svg>"
                )
                dom_point = dict(point)
                dom_point["context"] = dict(point.get("context", {}) or {})
                dom_point["context"]["assessment_probe_kind"] = "xss_dom_canary"
                dom_point["context"]["allow_redirects"] = False
                summary["script_execution_attempted"] = True
                script_attempted_for_point = True
                dom_response, dom_test_url = self._send_payload(dom_point, dom_probe)
                if (
                    got_response(dom_response)
                    and 200 <= int(getattr(dom_response, "status_code", 0) or 0) < 300
                    and urlparse(str(getattr(dom_response, "url", dom_test_url))).netloc
                    == urlparse(dom_test_url).netloc
                ):
                    executed = self._verify_dom_canary(dom_test_url, dom_nonce)
                test_url = dom_test_url

            if executed:
                summary["script_execution_confirmed"] += 1
                self.context.add_vulnerability(
                    name="Reflected Cross-Site Scripting (Constrained DOM Canary Confirmed)",
                    severity="High",
                    description=(
                        "A reflected SVG event handler executed in the scanner-owned browser and "
                        "set a unique DOM attribute. The canary performed no network request, "
                        "data access, storage access, alert, navigation, or persistent write."
                    ),
                    cwe="CWE-79",
                    remediation=(
                        "Apply context-aware output encoding for the HTML/SVG/attribute context. "
                        "Prefer safe DOM APIs and disallow executable markup in untrusted input."
                    ),
                    evidence={
                        "url": test_url,
                        "method": "GET",
                        "parameter": point.get("param"),
                        "input_location": "query",
                        "probe_kind": "scanner_dom_attribute_canary",
                        "nonce": dom_nonce,
                        "dom_attribute_observed": True,
                        "execution_context": "scanner_owned_browser",
                        "network_callback_attempted": False,
                        "cookie_or_storage_access_attempted": False,
                        "stored_input_attempted": False,
                        "candidate_only": False,
                    },
                    confidence=0.95,
                )
            else:
                self.context.add_vulnerability(
                    name="Potential HTML Injection / XSS Candidate",
                    severity="Info",
                    description=(
                        "A unique inert custom element was reflected as parsed markup. This confirms "
                        "HTML-context interpretation, but JavaScript execution was not verified."
                    ),
                    cwe="CWE-79",
                    remediation=(
                        "Apply context-aware output encoding and review the template or client-side "
                        "sink. Verify executable contexts with a scanner-owned browser canary."
                    ),
                    evidence={
                        "url": test_url,
                        "method": str(point.get("method", "GET")).upper(),
                        "parameter": point.get("param"),
                        "input_location": point.get("input_location", "query"),
                        "probe_kind": "inert_custom_element_canary",
                        "marker": marker,
                        "parsed_as_html_element": True,
                        "script_execution_attempted": script_attempted_for_point,
                        "stored_input_attempted": False,
                        "candidate_only": True,
                    },
                    confidence=0.50,
                )

        for url in list(self.context.get_shared_data("urls_found", []) or [])[:80]:
            if self.context.remaining_scan_seconds <= 0:
                break
            if not is_critical_route_active_test_allowed(str(url or ""), getattr(self.context, "options", {})):
                continue
            self._test_dom_based_xss(url)

        self.context.set_shared_data("xss_safe_assessment", summary)
        self.logger.info("Adaptive XSS summary: %s", summary)

    def _verify_dom_canary(self, url: str, nonce: str) -> bool:
        """Observe the exact DOM-only marker in the scanner-owned Selenium browser."""
        driver = self.context.selenium_driver
        if not driver or not WebDriverWait:
            return False
        try:
            parsed = urlparse(str(url or ""))
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return False
            self.context.resolve_outbound_endpoint(
                parsed.hostname,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                parsed.scheme,
                "http",
            )
            if not self.context.consume_network_operation("browser_navigation"):
                return False
            driver.set_page_load_timeout(
                max(0.05, min(20.0, self.context.remaining_scan_seconds))
            )
            driver.get(url)
            WebDriverWait(
                driver, max(0.1, min(3.0, self.context.remaining_scan_seconds))
            ).until(
                lambda browser: browser.execute_script(
                    "return document.documentElement && "
                    "document.documentElement.getAttribute('data-esscan-xss');"
                ) == nonce
            )
            return True
        except TimeoutException:
            return False
        except Exception as exc:
            self.logger.debug("Constrained DOM canary verification failed: %s", exc)
            return False

    def _collect_injection_points(self) -> List[Dict[str, Any]]:
        """
        [3. التوسيع بدلاً من التكرار - OOP Magic]
        يحصل على النقاط العادية من الفئة الأم، ثم يضيف نقاط الرؤوس (Headers).
        """
        # 1. احصل على الروابط (GET) والنماذج (POST) من الفئة الأساسية ScannerModule
        points = super()._collect_injection_points()

        # 2. أضف الرؤوس (Headers) الخاصة بهذه الوحدة فقط
        headers_to_test = ['User-Agent', 'Referer', 'X-Forwarded-For']
        base_url = self.context.target_url

        for header_name in headers_to_test:
            # نستخدم 'param' بدلاً من 'param_name' لتوحيد الأسماء مع الفئة الأساسية
            points.append({
                'type': 'header',
                'url': base_url,
                'method': 'get',
                'param': header_name,
                'context': {}
            })

        # ضمان إضافة نوع 'param' للنقاط القادمة من الفئة الأساسية
        for p in points:
            if 'type' not in p:
                p['type'] = 'param'

        return points

    def _send_payload(self, point: dict, payload: str):
        """
        [4. التوسيع في الإرسال]
        يتعامل مع الرؤوس بنفسه، ويمرر الباقي (GET/POST) للفئة الأساسية.
        """
        if point.get('type') == 'header':
            headers = {point['param']: payload}
            # استدعاء make_request من السياق
            return self.context.make_request('get', point['url'], headers=headers), point['url']
        else:
            # دع الفئة الأساسية تتعامل مع تعقيدات GET/POST
            return super()._send_payload(point, payload)

    def _test_injection_point(self, point: dict, payloads: list):
        if not self._test_reflected_xss(point, payloads):
            self._test_stored_xss(point, payloads)

    def _test_reflected_xss(self, point: dict, payloads: list) -> bool:
        # [فحص 2026-12 — C5] كل الحمولات غير المخزنة تصبح مسبارات انعكاس
        # (كانت attribute-based/waf-bypass ميتة إطلاقاً) — التحقق يبقى عبر Selenium
        # فلا ترتفع الإيجابيات الكاذبة.
        poc_payloads = [p for p in payloads if p.get('type') != 'stored']
        for p_data in poc_payloads:
            payload = p_data['value']
            response, test_url = self._send_payload(point, payload)

            if got_response(response) and response.text and payload in response.text:
                # التحقق باستخدام Selenium (الذي نجيب عليه من السياق)
                if self._verify_with_selenium(test_url, p_data):
                    self.context.add_vulnerability(
                        name="Reflected Cross-Site Scripting (Verified)",
                        severity="High",
                        description=f"A malicious script was executed in a browser, confirming a reflected XSS in the '{point['param']}' {point['type']}.",
                        cwe="CWE-79",
                        remediation="Implement context-aware output encoding for all user-supplied data.",
                        evidence={'url': test_url, 'injection_point': f"{point['type']}:{point['param']}",
                                  'payload': payload}
                    )
                    return True
        return False

    def _verify_with_selenium(self, url: str, p_data: dict) -> bool:
        """يستخدم Selenium من السياق للتحقق."""
        driver = self.context.selenium_driver
        # إذا لم يكن Selenium متاحاً، نعتبر التحقق فاشلاً لمنع النتائج الإيجابية الخاطئة
        if not driver or not WebDriverWait:
            return False

        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            self.context.resolve_outbound_endpoint(
                parsed.hostname or "",
                parsed.port or (443 if parsed.scheme == "https" else 80),
                parsed.scheme,
                "http",
            )
            if not self.context.consume_network_operation("browser_navigation"):
                return False
            driver.set_page_load_timeout(
                max(0.05, min(30.0, self.context.remaining_scan_seconds))
            )
            driver.get(url)
            expected_alert_text = re.search(r"alert\('([^']+)'\)", p_data['value'])
            if expected_alert_text:
                WebDriverWait(driver, 3).until(EC.alert_is_present())
                alert = driver.switch_to.alert
                if alert.text == expected_alert_text.group(1):
                    alert.accept()
                    self.logger.warning(f"XSS CONFIRMED via alert on {url}")
                    return True
                alert.dismiss()
        except TimeoutException:
            pass  # لم يظهر الـ Alert، وهذا طبيعي إذا لم يكن هناك XSS
        except Exception as e:
            self.logger.error(f"Error during Selenium verification: {e}")
        return False

    def _test_stored_xss(self, point: dict, payloads: list):
        """يحقن حمولة بـ Nonce ويحفظها في السياق المشترك ليتم التحقق منها لاحقًا."""
        p_data = next((p for p in payloads if p.get('type') == 'stored'), None)
        if not p_data: return

        nonce = f"st-xss-probe-{uuid.uuid4().hex[:8]}"
        payload = p_data['value'].replace('{{nonce}}', nonce)

        # [5. إدارة الحالة المشتركة] تخزين الـ Nonce في السياق
        shared_nonces = self.context.get_shared_data('stored_xss_nonces', {})
        shared_nonces[nonce] = {
            'injection_url': point['url'],
            'method': point['method'],
            'parameter': point['param']
        }
        self.context.set_shared_data('stored_xss_nonces', shared_nonces)

        self.logger.debug(f"Injecting stored XSS probe with nonce '{nonce}' into param '{point['param']}'")
        self._send_payload(point, payload)

    def _test_dom_based_xss(self, url: str):
        """التحليل الثابت لكود JavaScript للبحث عن DOM XSS."""
        if url in self.already_checked_dom_xss: return
        self.already_checked_dom_xss.add(url)

        response = self.context.make_request('get', url)
        if response is None or not response.text: return

        soup = BeautifulSoup(response.text, 'html.parser')
        scripts_content = "".join(str(s.string) for s in soup.find_all('script') if s.string)
        if not scripts_content: return

        matches = self.dom_xss_pattern.finditer(scripts_content)
        for match in matches:
            evidence = match.group(0).strip()
            self.context.add_vulnerability(
                name="Potential DOM-Based XSS",
                severity="Info",
                description="Static source-to-sink indicators were observed. This is a review candidate, not proof that attacker-controlled data reaches the sink at runtime.",
                cwe="CWE-79",
                remediation="Sanitize all client-side data using trusted libraries like DOMPurify.",
                evidence={'url': url, 'evidence_snippet': f"{evidence[:150]}...", 'candidate_only': True, 'dynamic_execution_attempted': False},
                confidence=0.45,
            )
            return  # نكتفي بالإبلاغ مرة واحدة لكل صفحة لتقليل الضوضاء