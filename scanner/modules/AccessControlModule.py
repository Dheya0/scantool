# /scanner/modules/AccessControlModule.py

import re
import time
import requests
from difflib import SequenceMatcher
from typing import Set, Tuple, Dict, Any, Optional
from copy import deepcopy
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

from ..base_module import ScannerModule
from ..scan_context import ScanContext
from ..safe_assessment import (
    is_safe_assessment,
    is_critical_route,
    is_critical_route_test_authorized,
)


class AccessControlModule(ScannerModule):
    """
    [V4 - The Hybrid Masterpiece]
    - فحص مسارات URL (REST APIs: /users/123).
    - فحص المعلمات (GET/POST).
    - تسجيل دخول آلي للضحية إذا لزم الأمر.
    - فلترة ذكية لتجنب الملفات الثابتة.
    """
    PHASE = 4

    def __init__(self, context: ScanContext):
        super().__init__(context)

        # جلسة المهاجم (نسخة من الجلسة الأساسية للمحرك)
        self.attacker_session = self._build_session(
            getattr(self.context, "options", {}).get('cookies'),
            role="attacker",
        )
        self.victim_session = None

        self.suspicious_params = re.compile(r'id|user|profile|account|doc|file|order|ticket|invoice', re.I)
        self.ignore_exts = ('.css', '.js', '.png', '.jpg', '.gif', '.svg', '.woff', '.woff2', '.ttf', '.ico')
        self.offsets = [-2, -1, 1, 2, 10]

    @staticmethod
    def _normalize_cookie_records(cookies):
        if not cookies:
            return []
        if isinstance(cookies, str):
            return [cookies]
        if isinstance(cookies, dict):
            if "name" in cookies and "value" in cookies:
                return [cookies]
            return [
                {"name": str(name), "value": str(value)}
                for name, value in cookies.items()
            ]
        if isinstance(cookies, (list, tuple, set)):
            return list(cookies)
        return []

    def _build_session(
        self, cookies: list, role: str = "primary",
        authentication_state: str | None = None,
    ) -> requests.Session:
        session = self.context.create_scoped_session()
        state = authentication_state or (
            "authentication_configured_unverified" if cookies else "unauthenticated"
        )
        safe_role = role if role in {"attacker", "victim", "primary"} else "primary"
        session._scanner_auth_context = f"{safe_role}:{state}"[:64]
        session.headers.update({'User-Agent': 'EthicalScanner/12.0 (Access Control)'})
        for cookie in self._normalize_cookie_records(cookies):
            if isinstance(cookie, dict):
                name, value = cookie.get("name"), cookie.get("value")
                if name and value is not None:
                    session.cookies.set(
                        str(name), str(value), domain=cookie.get("domain") or None,
                        path=cookie.get("path", "/"),
                    )
            elif isinstance(cookie, str) and "=" in cookie:
                key, val = cookie.split("=", 1)
                session.cookies.set(key.strip(), val.strip())
        return session

    def _login_as_victim(self) -> bool:
        """[مُستوحى من الكود الأول] تسجيل دخول آلي للضحية باستخدام متصفح السياق."""
        # 1. إذا وفر المحرك كوكيز الضحية مسبقاً، استخدمها فوراً
        victim_cookies = getattr(self.context, "options", {}).get('victim_cookies')
        if victim_cookies:
            self.victim_session = self._build_session(
                victim_cookies, role="victim",
                authentication_state="authentication_configured_unverified",
            )
            return True

        # 2. إذا لم يوفرها المحرك، قم بتسجيل الدخول هنا (Fallback)
        v_username = getattr(self.context, "options", {}).get('username_value_2')
        v_password = getattr(self.context, "options", {}).get('password_value_2')
        login_url = getattr(self.context, "options", {}).get('login_url')
        u_selector = getattr(self.context, "options", {}).get('username_field')
        p_selector = getattr(self.context, "options", {}).get('password_field')
        s_selector = getattr(self.context, "options", {}).get('submit_button')

        if not all([v_username, v_password, login_url, u_selector, p_selector, s_selector]):
            self.logger.warning("Victim credentials or login selectors missing. Skipping IDOR scan.")
            return False

        driver = self.context.selenium_driver
        if not driver:
            self.logger.warning("Selenium driver not available for victim login. Skipping IDOR.")
            return False

        try:
            self.logger.info(f"Automated victim login for '{v_username}'...")
            # مسح كوكيز المهاجم الحالية من المتصفح لضمان نظافة الجلسة
            driver.delete_all_cookies()

            driver.get(login_url)
            WebDriverWait(driver, 10).until(EC.presence_of_element_located((By.CSS_SELECTOR, u_selector)))

            driver.find_element(By.CSS_SELECTOR, u_selector).send_keys(v_username)
            driver.find_element(By.CSS_SELECTOR, p_selector).send_keys(v_password)
            driver.find_element(By.CSS_SELECTOR, s_selector).click()

            time.sleep(3)  # انتظار التوجيه واستقرار الكوكيز

            new_cookies = driver.get_cookies()
            self.victim_session = self._build_session(
                new_cookies, role="victim",
                authentication_state="authentication_attempted_unverified",
            )
            self.logger.info(f"Successfully created victim session for '{v_username}'.")

            # (اختياري) يمكنك استعادة كوكيز المهاجم للمتصفح إذا كانت وحدات أخرى ستحتاجه
            return True
        except Exception as e:
            self.logger.error(f"Victim automated login failed: {e}")
            return False

    def _is_content_similar(self, content1: str, content2: str, threshold: float = 0.95) -> bool:
        """[مُستوحى من الكود الأول] عتبة 0.95 دقيقة جداً لتقليل الـ False Positives."""
        if not content1 or not content2:
            return False
        return SequenceMatcher(None, content1, content2).ratio() >= threshold

    def run(self):
        self.logger.info("Starting Broken Access Control (IDOR) module...")
        if is_safe_assessment(getattr(self.context, "options", {})):
            self._inventory_object_reference_candidates()
            self._verify_read_only_cross_account_access()
            return

        if not self._login_as_victim():
            return

        urls_found = self.context.get_shared_data('urls_found', set())
        forms_found = self.context.get_shared_data('forms_found', [])

        tested_attacks: Set[Tuple[str, str]] = set()

        for url in urls_found:
            if url.lower().endswith(self.ignore_exts): continue

            parsed = urlparse(url)

            # --- 1. فحص مسار الرابط (URL Path) ---
            # [الإضافة الحاسمة من الكود 1]
            self._test_idor_in_path(url, parsed, tested_attacks)

            # --- 2. فحص بارامترات الـ Query ---
            params = parse_qs(parsed.query, keep_blank_values=True)
            for param_name, values in params.items():
                if not values: continue
                val = values[0]
                if self.suspicious_params.search(param_name) or val.isdigit():
                    self._test_idor_get(url, parsed, params, param_name, val, tested_attacks)

        # --- 3. فحص النماذج (POST) ---
        for form in forms_found:
            if form['method'] == 'post':
                for inp in form['inputs']:
                    name = inp.get('name', '')
                    val = inp.get('value', '1')
                    if self.suspicious_params.search(name) or str(val).isdigit():
                        self._test_idor_post(form, name, val, tested_attacks)

        self.logger.info("Access Control module finished.")


    def _inventory_object_reference_candidates(self):
        """Identify reference surfaces without swapping IDs or requesting foreign objects."""
        candidates = []
        seen = set()
        urls = self.context.get_shared_data("urls_found", set()) or set()
        for url in urls:
            if not isinstance(url, str) or url.lower().endswith(self.ignore_exts):
                continue
            parsed = urlparse(url)
            numeric_path = bool(re.search(r"(?<=/)\d+(?=/|$)", parsed.path))
            params = parse_qs(parsed.query, keep_blank_values=True)
            numeric_params = [
                name for name, values in params.items()
                if values and (self.suspicious_params.search(name) or str(values[0]).isdigit())
            ]
            if not numeric_path and not numeric_params:
                continue

            safe_query = urlencode([(name, "[REDACTED]") for name in params])
            safe_url = urlunparse(parsed._replace(query=safe_query))
            identity = (safe_url, tuple(sorted(numeric_params)), numeric_path)
            if identity in seen:
                continue
            seen.add(identity)
            candidates.append({
                "url": safe_url,
                "numeric_path_identifier": numeric_path,
                "candidate_parameters": numeric_params,
                "candidate_only": True,
                "foreign_object_requested": False,
            })

        self.context.set_shared_data("authorization_review_candidates", candidates)
        if candidates:
            self.context.add_vulnerability(
                name="Object-Level Authorization Review Candidate",
                severity="Info",
                description=(
                    "Numeric object identifiers or identifier-like parameters were observed. "
                    "Their presence does not prove IDOR; no identity swapping or foreign-object read was attempted."
                ),
                cwe="CWE-639",
                remediation=(
                    "Verify server-side ownership checks on every object read and write. Use "
                    "two dedicated test accounts and synthetic records in staging for controlled validation."
                ),
                evidence={
                    "candidate_count": len(candidates),
                    "candidate_endpoints": candidates[:25],
                    "candidate_only": True,
                    "cross_account_request_sent": False,
                    "foreign_data_read": False,
                },
                confidence=0.25,
            )

        self.logger.info(
            "Non-destructive authorization inventory completed: %s candidate endpoints; no identity swapping.",
            len(candidates),
        )

    def _verify_read_only_cross_account_access(self):
        """Compare two operator-provided test identities on existing GET object references only."""
        attacker_cookies = getattr(self.context, "options", {}).get("cookies")
        victim_cookies = getattr(self.context, "options", {}).get("victim_cookies")
        summary = {
            "mode": "read_only_two_account_comparison",
            "configured_test_accounts": bool(attacker_cookies and victim_cookies),
            "endpoints_tested": 0,
            "same_resource_access_candidates": 0,
            "critical_routes_skipped_without_approval": 0,
            "state_changing_requests_sent": False,
            "identifier_mutation_attempted": False,
            "redirects_followed": False,
        }
        if not attacker_cookies or not victim_cookies:
            self.context.set_shared_data("access_control_comparison_summary", summary)
            self.logger.info(
                "Cross-account authorization comparison skipped: provide two distinct test-account cookie sets."
            )
            return

        def cookie_fingerprint(cookies):
            values = []
            for cookie in self._normalize_cookie_records(cookies):
                if isinstance(cookie, dict):
                    name, value = str(cookie.get("name", "")), str(cookie.get("value", ""))
                elif isinstance(cookie, str) and "=" in cookie:
                    name, value = cookie.split("=", 1)
                else:
                    continue
                if name and value:
                    values.append((name.strip(), value.strip()))
            return tuple(sorted(values))

        attacker_fp = cookie_fingerprint(attacker_cookies)
        victim_fp = cookie_fingerprint(victim_cookies)
        if not attacker_fp or not victim_fp or attacker_fp == victim_fp:
            summary["configured_test_accounts"] = False
            summary["skip_reason"] = "two_distinct_cookie_sets_required"
            self.context.set_shared_data("access_control_comparison_summary", summary)
            return

        self.victim_session = self._build_session(
            victim_cookies, role="victim",
            authentication_state="authentication_configured_unverified",
        )
        stateful_tokens = {
            "logout", "signout", "delete", "remove", "destroy", "reset",
            "transfer", "payment", "checkout", "purchase", "unsubscribe",
            "revoke", "confirm", "submit", "create", "update", "upload",
        }
        sensitive_keys = {
            "password", "passwd", "secret", "token", "session", "authorization",
            "cookie", "csrf", "apikey", "api_key", "signature",
        }
        seen = set()
        findings = []

        for url in self.context.get_shared_data("urls_found", set()) or set():
            if self.context.remaining_scan_seconds <= 0:
                break
            if not isinstance(url, str) or not self.context.is_in_scope(url):
                continue
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or parsed.path.lower().endswith(self.ignore_exts):
                continue
            route_tokens = {
                token.casefold()
                for token in re.split(r"[/_.\-]+", parsed.path or "")
                if token
            }
            if route_tokens.intersection(stateful_tokens):
                continue
            params = parse_qs(parsed.query, keep_blank_values=True)
            if any(name.casefold() in sensitive_keys for name in params):
                continue
            has_object_ref = bool(re.search(r"(?<=/)\d+(?=/|$)", parsed.path)) or any(
                values and (
                    self.suspicious_params.search(name)
                    or str(values[0]).isdigit()
                )
                for name, values in params.items()
            )
            if not has_object_ref:
                continue
            if is_critical_route(url) and not is_critical_route_test_authorized(url, getattr(self.context, "options", {})):
                summary["critical_routes_skipped_without_approval"] += 1
                continue

            # Keep query value handling local; do not retain record identifiers in the report.
            route_key = (parsed.scheme, parsed.netloc, parsed.path, tuple(sorted(params.keys())))
            if route_key in seen:
                continue
            seen.add(route_key)

            try:
                attacker_response = self.context.make_scoped_session_request(
                    self.attacker_session, "GET", url,
                    timeout=10, allow_redirects=False,
                )
                victim_response = self.context.make_scoped_session_request(
                    self.victim_session, "GET", url,
                    timeout=10, allow_redirects=False,
                )
            except Exception as exc:
                self.logger.debug("Read-only cross-account comparison failed: %s", exc)
                continue

            if (
                attacker_response is None or victim_response is None
                or attacker_response.status_code != 200
                or victim_response.status_code != 200
            ):
                continue

            attacker_body = str(attacker_response.text or "")[:50000]
            victim_body = str(victim_response.text or "")[:50000]
            if min(len(attacker_body), len(victim_body)) < 120:
                continue
            if re.search(r"(?i)(login|sign in|session expired|unauthorized)", attacker_body[:1000]):
                continue
            if re.search(r"(?i)(login|sign in|session expired|unauthorized)", victim_body[:1000]):
                continue

            normalized_attacker = re.sub(
                r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
                "<uuid>", attacker_body, flags=re.I,
            )
            normalized_victim = re.sub(
                r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
                "<uuid>", victim_body, flags=re.I,
            )
            similarity = SequenceMatcher(
                None, normalized_attacker, normalized_victim, autojunk=True
            ).ratio()
            if similarity < 0.985:
                continue

            summary["endpoints_tested"] += 1
            summary["same_resource_access_candidates"] += 1
            import hashlib
            item = {
                "url": urlunparse(parsed._replace(query="")),
                "method": "GET",
                "query_parameter_names": sorted(params.keys()),
                "attacker_status": attacker_response.status_code,
                "second_account_status": victim_response.status_code,
                "normalized_content_similarity": round(similarity, 4),
                "attacker_body_sha256": hashlib.sha256(
                    normalized_attacker.encode("utf-8", "replace")
                ).hexdigest(),
                "second_account_body_sha256": hashlib.sha256(
                    normalized_victim.encode("utf-8", "replace")
                ).hexdigest(),
                "candidate_only": True,
                "state_change_attempted": False,
                "identifier_mutation_attempted": False,
            }
            findings.append(item)
            self.context.add_vulnerability(
                name="Potential Broken Object-Level Authorization (Two-Account Read)",
                severity="Info",
                description=(
                    "The same object-like GET endpoint returned highly similar protected-looking "
                    "content to two distinct operator-provided test accounts. This is a candidate "
                    "for object ownership review; public resources and intentionally shared records "
                    "must be ruled out before confirming IDOR."
                ),
                cwe="CWE-639",
                remediation=(
                    "Enforce object ownership or explicit sharing policy on every read endpoint. "
                    "Verify with synthetic records deliberately owned by only one of the two test accounts."
                ),
                evidence=item,
                confidence=0.60,
            )

        self.context.set_shared_data("access_control_comparison_summary", summary)
        self.context.set_shared_data("access_control_cross_account_candidates", findings)
        self.logger.info("Read-only cross-account access summary: %s", summary)

    def _test_idor_in_path(self, original_url: str, parsed, tested_attacks: set):
        """[ميزة مدمجة من الكود الأول] يستخرج الأرقام من المسار ويستبدلها."""
        # البحث عن أرقام محاطة بشرط مائلة أو نهاية الرابط (مثل /123/ أو /123)
        # هذا يمنع استبدال أرقام ضمن كلمات (مثل style_v2)
        numeric_matches = list(re.finditer(r'(?<=/)\d+(?=/|$)', parsed.path))

        if not numeric_matches: return

        # نقوم بعكس القائمة لنستبدل من اليمين لليسار، لكي لا تتغير المؤشرات
        for match in reversed(numeric_matches):
            user_id = match.group(0)

            for offset in self.offsets:
                victim_id = str(int(user_id) + offset)
                if victim_id == user_id or int(victim_id) <= 0: continue

                # استبدال الرقم في المسار بناءً على مؤشراته الدقيقة
                new_path = parsed.path[:match.start()] + victim_id + parsed.path[match.end():]
                attack_url = urlunparse(parsed._replace(path=new_path))

                attack_key = (attack_url, "GET")
                if attack_key in tested_attacks: continue
                tested_attacks.add(attack_key)

                self._execute_and_verify_attack(attack_url, 'get', None, user_id, victim_id, 'URL_PATH')

    def _test_idor_get(self, original_url: str, parsed, params: dict, param_name: str, original_val: str,
                       tested_attacks: set):
        if not original_val.isdigit(): return

        for offset in self.offsets:
            victim_id = str(int(original_val) + offset)
            if victim_id == original_val or int(victim_id) <= 0: continue

            attack_params = deepcopy(params)
            attack_params[param_name] = [victim_id]
            attack_url = urlunparse(parsed._replace(query=urlencode(attack_params, doseq=True)))

            attack_key = (attack_url, "GET")
            if attack_key in tested_attacks: continue
            tested_attacks.add(attack_key)

            self._execute_and_verify_attack(attack_url, 'get', None, original_val, victim_id, param_name)

    def _test_idor_post(self, form: dict, param_name: str, original_val: str, tested_attacks: set):
        if not str(original_val).isdigit(): return
        target_url = form['url']

        for offset in self.offsets:
            victim_id = str(int(original_val) + offset)
            if victim_id == str(original_val) or int(victim_id) <= 0: continue

            attack_data = {inp['name']: inp.get('value', 'test') for inp in form['inputs'] if inp.get('name')}
            attack_data[param_name] = victim_id

            attack_key = (target_url, f"POST:{param_name}={victim_id}")
            if attack_key in tested_attacks: continue
            tested_attacks.add(attack_key)

            self._execute_and_verify_attack(target_url, 'post', attack_data, original_val, victim_id, param_name)

    def _execute_and_verify_attack(self, url: str, method: str, data: Optional[Dict], original_id: str,
                                   manipulated_id: str, param_name: str):
        # Each identity uses its own cookie jar but the same pinned transport policy.
        try:
            if method == 'get':
                res_attacker = self.context.make_scoped_session_request(
                    self.attacker_session, 'get', url, timeout=10
                )
                res_victim = self.context.make_scoped_session_request(
                    self.victim_session, 'get', url, timeout=10
                )
            else:
                res_attacker = self.context.make_scoped_session_request(
                    self.attacker_session, 'post', url, data=data, timeout=10
                )
                res_victim = self.context.make_scoped_session_request(
                    self.victim_session, 'post', url, data=data, timeout=10
                )

            if (res_attacker is not None and res_victim is not None
                    and res_attacker.status_code == 200 and res_victim.status_code == 200):
                if self._is_content_similar(res_attacker.text, res_victim.text):
                    self.context.add_vulnerability(
                        name="Insecure Direct Object References (IDOR)",
                        severity="High",
                        description=f"User is able to access/modify resources belonging to another user by manipulating '{param_name}' from '{original_id}' to '{manipulated_id}'.",
                        cwe="CWE-639",
                        remediation="Implement strict server-side authorization checks for every object access.",
                        evidence={
                            'url': url,
                            'method': method.upper(),
                            'parameter_manipulated': param_name,
                            'original_id': original_id,
                            'manipulated_id': manipulated_id,
                        }
                    )

        except requests.RequestException as e:
            self.logger.debug(f"Request failed during IDOR check for {url}: {e}")