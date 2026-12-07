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
from ..safe_assessment import is_safe_assessment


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
        self.attacker_session = self._build_session(self.context.options.get('cookies'))
        self.victim_session = None

        self.suspicious_params = re.compile(r'id|user|profile|account|doc|file|order|ticket|invoice', re.I)
        self.ignore_exts = ('.css', '.js', '.png', '.jpg', '.gif', '.svg', '.woff', '.woff2', '.ttf', '.ico')
        self.offsets = [-2, -1, 1, 2, 10]

    def _build_session(self, cookies: list) -> requests.Session:
        session = self.context.create_scoped_session()
        session.headers.update({'User-Agent': 'EthicalScanner/12.0 (Access Control)'})
        if cookies:
            for cookie in cookies:
                if isinstance(cookie, dict):
                    session.cookies.set(cookie['name'], cookie['value'], domain=cookie.get('domain'))
                elif isinstance(cookie, str):
                    key, val = cookie.split('=', 1)
                    session.cookies.set(key.strip(), val.strip())
        return session

    def _login_as_victim(self) -> bool:
        """[مُستوحى من الكود الأول] تسجيل دخول آلي للضحية باستخدام متصفح السياق."""
        # 1. إذا وفر المحرك كوكيز الضحية مسبقاً، استخدمها فوراً
        victim_cookies = self.context.options.get('victim_cookies')
        if victim_cookies:
            self.victim_session = self._build_session(victim_cookies)
            return True

        # 2. إذا لم يوفرها المحرك، قم بتسجيل الدخول هنا (Fallback)
        v_username = self.context.options.get('username_value_2')
        v_password = self.context.options.get('password_value_2')
        login_url = self.context.options.get('login_url')
        u_selector = self.context.options.get('username_field')
        p_selector = self.context.options.get('password_field')
        s_selector = self.context.options.get('submit_button')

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
            self.victim_session = self._build_session(new_cookies)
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
        if is_safe_assessment(self.context.options):
            self._inventory_object_reference_candidates()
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