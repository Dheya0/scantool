import json
import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3
import pkgutil

# إصلاح توافق Python 3.12 مع المكتبات القديمة (undetected_chromedriver)
if not hasattr(pkgutil, 'ImpImporter'):
    pkgutil.ImpImporter = None

from . import db, redis_client
from .base_module import OOBInteractionManager
from .models import Scan, Vulnerability
from .utils import clean_for_json
from .scan_context import ScanContext
from .network_policy import NetworkScopePolicy, ScopeViolation, PinnedScopeHTTPAdapter

# إعدادات ثابتة
SCANNER_DIR = os.path.dirname(os.path.abspath(__file__))
PAYLOADS_FILE = os.path.join(SCANNER_DIR, '..', 'payloads', 'payloads.json')
SEVERITY_SCORES = {'Critical': 15, 'High': 10, 'Medium': 5, 'Low': 2, 'Info': 0}

# [V8 — تقدير كمي] قيم CVSS تقريبية مشتقة من درجة الخطورة، تُرفق بكل ثغرة
# (في RBVM والتقارير) إلى أن يُدمج حاسِب CVSS v3.1 كامل في موجة لاحقة.
APPROX_CVSS_SCORES = {'Critical': 9.3, 'High': 7.5, 'Medium': 5.4, 'Low': 3.1, 'Info': 0.0}


class _ScopedSession(requests.Session):
    """[فحص 2026-12 — H2] جلسة ترفض متابعة إعادة توجيه تخرج عن النطاق المصرح به."""

    def __init__(self, is_in_scope):
        super().__init__()
        self._scope_check = is_in_scope

    def get_redirect_target(self, resp):
        target = super().get_redirect_target(resp)
        if target and self._scope_check(urljoin(resp.url, target)):
            return target
        return None


class EthicalSecurityScannerV7:
    """المايسترو: المحرك المطور والمستقر لإدارة عمليات الفحص."""

    def __init__(self, app_context, target_url: str, scan_id: str, scan_options: Dict):
        self.app = app_context
        self.target_url = target_url if '://' in target_url else 'https://' + target_url
        self.domain = (urlparse(self.target_url).hostname or '').lower()
        self.scan_id = scan_id
        self.logger = logging.getLogger(f"ScannerCore-{scan_id[:8]}")

        # الإعدادات
        self.options = scan_options.copy()
        self.options['project_root'] = os.path.dirname(SCANNER_DIR)

        # [فحص 2026-12 — نتيجة H2] النطاق المسموح لكل الطلبات الصادرة عبر المحرك
        # (الهدف + scope_domains). أي طلب خارج النطاق يُحجب ويُحصى.
        base_host = (urlparse(self.target_url).hostname or '').lower()
        self.allowed_hosts = {base_host} if base_host else set()
        for entry in (self.options.get('scope_domains') or '').split(','):
            entry = entry.strip()
            if not entry:
                continue
            parsed_scope = urlparse(entry if '://' in entry else '//' + entry)
            scope_host = (parsed_scope.hostname or '').lower().rstrip('.')
            if scope_host:
                self.allowed_hosts.add(scope_host)

        # Policy shared by all target-facing network paths. DNS is resolved
        # and checked before a socket is opened; HTTP transport pins the socket
        # to the validated numeric address.
        self.network_policy = NetworkScopePolicy(
            target_url=self.target_url,
            allowed_hosts=self.allowed_hosts,
            scope_ports=self.options.get('scope_ports', []),
            port_scan_authorized=self.options.get('port_scan_authorized', False),
        )

        # الجلسة وأدوات الـ OOB
        self.session = self._create_session()
        oob_url = self.options.get('oob_url', '').strip()
        self.oob_manager = OOBInteractionManager(oob_url) if oob_url else None

        # إدارة النتائج
        self.results = self._initialize_results()
        self.vulnerability_lock = threading.Lock()
        self.payloads = self.load_payloads()

        # إدارة Selenium (Lazy Loading)
        self._selenium_driver = None
        self._driver_lock = threading.Lock()

        # سياق الفحص والمراقبين
        self.context = ScanContext(self)
        self.passive_instances = []

        # Flag to prevent double finalization
        self._finalized = False

    def _create_scoped_session(self) -> requests.Session:
        pool_size = min(max(4, int(self.options.get('thread_count', 20))), 32)
        session = _ScopedSession(self._is_in_scope)
        session.trust_env = False
        adapter = PinnedScopeHTTPAdapter(
            self.network_policy,
            pool_connections=pool_size,
            pool_maxsize=pool_size,
            max_retries=0,
        )
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        session.headers.update({'User-Agent': os.getenv('SCANNER_USER_AGENT', 'EthicalScanner/12.0')})
        return session

    def _create_session(self) -> requests.Session:
        return self._create_scoped_session()

    def create_scoped_session(self) -> requests.Session:
        """Create an isolated cookie jar that retains the central scope policy."""
        return self._create_scoped_session()

    @property
    def selenium_driver(self):
        """تحميل Selenium عند الحاجة فقط مع معالجة أخطاء بايثون 3.12."""
        with self._driver_lock:
            if self._selenium_driver is None:
                try:
                    proxy_url = os.getenv('SCANNER_EGRESS_PROXY', '').strip()
                    proxy_enforces_scope = (
                        os.getenv('SCANNER_EGRESS_PROXY_ENFORCES_SCOPE', '0').strip() == '1'
                    )
                    if not proxy_url or not proxy_enforces_scope:
                        self.logger.warning(
                            "Selenium disabled before driver installation: configure "
                            "SCANNER_EGRESS_PROXY and set SCANNER_EGRESS_PROXY_ENFORCES_SCOPE=1 "
                            "only for a scope-enforcing proxy."
                        )
                        return None

                    import chromedriver_autoinstaller
                    import undetected_chromedriver as uc
                    chrome_options = uc.ChromeOptions()
                    chrome_options.add_argument("--headless=new")
                    chrome_options.add_argument("--no-sandbox")
                    chrome_options.add_argument("--disable-dev-shm-usage")
                    chrome_options.add_argument(f"--proxy-server={proxy_url}")
                    chrome_options.set_capability('goog:loggingPrefs', {'performance': 'ALL'})

                    self._selenium_driver = uc.Chrome(options=chrome_options, enable_performance_log=True)
                except Exception as e:
                    self.logger.error(f"Selenium Init Error: {e}")
                    return None
            return self._selenium_driver

    def start(self):
        """نقطة الدخول الرئيسية للفحص."""
        try:
            # 1. تهيئة حالة البداية
            with self.app.app_context():
                db.session.query(Scan).filter_by(id=self.scan_id).update({"status": "running"})
                db.session.commit()
            self._update_progress(1, "Engine started. Orchestrating modules...")

            # 2. تحميل وتصنيف الوحدات
            from . import modules
            all_classes = {n: c for n, c in modules.__dict__.items()
                           if isinstance(c, type) and issubclass(c,
                                                                 modules.ScannerModule) and c is not modules.ScannerModule}

            selected_names = self.options.get('modules', [])
            active_modules = []

            for name in selected_names:
                cls = all_classes.get(name)
                if not cls: continue
                if getattr(cls, 'IS_PASSIVE', False):
                    self.passive_instances.append(cls(self.context))
                    # [فحص 2026-12 — نتيجة C9] الوحدات الهجينة (سلبي + نشط) مثل HttpsModule
                    # التي تعرف run() خاصاً بها: تُراقب سلباً وتُجدول نشطاً معاً.
                    if 'run' in cls.__dict__:
                        active_modules.append(cls)
                else:
                    active_modules.append(cls)

            # 3. ترتيب الفحص حسب المراحل (Phases)
            phases = {1: [], 2: [], 3: [], 4: [], 5: []}
            for cls in active_modules:
                phases.get(getattr(cls, 'PHASE', 4), []).append(cls)

            # 4. تنفيذ المراحل بالتسلسل
            max_workers = int(self.options.get('thread_count', 50))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                # تنفيذ تسجيل الدخول الآلي
                executor.submit(self._perform_automated_logins)

                for p_num in sorted(phases.keys()):
                    if self._check_if_aborted(): break
                    p_name = {1: "Recon", 2: "Discovery", 3: "Crawling", 4: "Attack", 5: "Enrichment"}.get(p_num,
                                                                                                           "Scan")
                    self._run_parallel_phase(executor, phases[p_num], p_name, 10 + (p_num * 15))
                    # [فحص 2026-12 — نتيجة H9] حفظ تدريجي بعد كل مرحلة:
                    # موت الخيط لا يضيع ما أُنجز قبل الانهيار.
                    self._snapshot_results()

        except Exception as e:
            self.logger.critical(f"Fatal Orchestration Error: {e}", exc_info=True)
        finally:
            self.shutdown_selenium_driver()
            self._finalize_scan()

    def _run_parallel_phase(self, executor, module_classes, phase_name, progress):
        if not module_classes: return
        self._update_progress(progress, f"Starting Phase: {phase_name}")

        # ربط المهام بسياق المحرك
        if self._check_if_aborted():
            self.logger.warning(f"Abort detected before starting {phase_name}. Stopping.")
            return
        futures = {executor.submit(cls(self.context).run): cls.__name__ for cls in module_classes}

        try:
            # مهلة قصوى للمرحلة 15 دقيقة
            for future in as_completed(futures, timeout=900):
                if self._check_if_aborted():
                    self.logger.warning(f"Abort detected during {phase_name}. Stopping.")
                    return

                name = futures[future]
                try:
                    future.result()
                    self.logger.info(f"Module {name} finished.")
                except Exception as e:
                    self.logger.error(f"Module {name} failed: {e}")
        except Exception as e:
            self.logger.error(f"Phase {phase_name} execution error: {e}")

    def _is_in_scope(self, url: str) -> bool:
        """Return True only when host, scheme, port and resolved IP are approved."""
        return self.network_policy.is_url_allowed(url)

    def resolve_outbound_endpoint(self, host: str, port: int, scheme: str = "https",
                                  purpose: str = "http"):
        """Resolve a socket destination through the same policy used by HTTP."""
        return self.network_policy.resolve_endpoint(host, port, scheme, purpose)

    def make_scoped_session_request(self, session: requests.Session, method: str,
                                    url: str, **kwargs) -> Optional[requests.Response]:
        """Run an isolated-auth request through scan accounting and the pinned adapter."""
        if self._check_if_aborted():
            return None
        with self.vulnerability_lock:
            self.results['scan_stats']['requests_made'] += 1
        try:
            kwargs.setdefault('timeout', (5.0, float(self.options.get('timeout', 20))))
            kwargs.setdefault('allow_redirects', False)
            response = session.request(method.upper(), url, **kwargs)
            self._observe_response(response)
            return response
        except ScopeViolation as exc:
            with self.vulnerability_lock:
                self.results['scan_stats']['requests_blocked'] += 1
            self.logger.warning("Blocked scoped-session request: %s", exc)
            return None
        except requests.RequestException as exc:
            with self.vulnerability_lock:
                self.results['scan_stats']['errors_encountered'] = (
                    self.results['scan_stats'].get('errors_encountered', 0) + 1
                )
            self.logger.debug("Scoped-session request failed: %s", exc)
            return None

    def _observe_response(self, response):
        if response is None or response.status_code == 0:
            return
        for passive_module in self.passive_instances:
            try:
                passive_module.analyze_response(response)
            except Exception:
                self.logger.exception("Passive response observer failed: %s",
                                      type(passive_module).__name__)

    def make_request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Central target request path with DNS-pinned transport and scan accounting."""
        if self._check_if_aborted():
            return None

        with self.vulnerability_lock:
            self.results['scan_stats']['requests_made'] += 1

        try:
            timeout = kwargs.pop('timeout', None)
            if timeout is None:
                timeout = (5.0, float(self.options.get('timeout', 20)))
            elif isinstance(timeout, (int, float)):
                timeout = (5.0, float(timeout))

            response = self.session.request(method.upper(), url, timeout=timeout, **kwargs)
            self._observe_response(response)
            return response
        except ScopeViolation as exc:
            with self.vulnerability_lock:
                self.results['scan_stats']['requests_blocked'] += 1
            self.logger.warning("Blocked out-of-scope request to %s: %s", url, exc)
            return None
        except requests.RequestException as exc:
            with self.vulnerability_lock:
                self.results['scan_stats']['errors_encountered'] = (
                    self.results['scan_stats'].get('errors_encountered', 0) + 1
                )
            self.logger.debug("HTTP request failed for %s: %s", url, exc)
            return None

    def _snapshot_results(self):
        """[فحص 2026-12 — نتيجة H9] حفظ وسيط للنتائج في قاعدة البيانات بعد كل مرحلة."""
        try:
            with self.vulnerability_lock:
                payload = json.dumps(clean_for_json(self.results))
            with self.app.app_context():
                db.session.query(Scan).filter_by(id=self.scan_id).update({"results": payload})
                db.session.commit()
        except Exception as e:
            self.logger.error(f"Snapshot save failed: {e}")

    def _check_if_aborted(self) -> bool:
        """يتحقق من Redis بلمح البصر إذا طلب المستخدم الإيقاف."""
        if redis_client:
            status = redis_client.hget(f"scan:{self.scan_id}", 'status')
            if status == 'aborted' and not self._finalized:
                self.logger.warning("Abort signal detected. Finalizing scan immediately.")
                self._finalize_scan()
            return status == 'aborted'

        # Fallback to DB check if no Redis
        with self.app.app_context():
            scan = db.session.get(Scan, self.scan_id)
            if scan and scan.status == 'aborted':
                if not self._finalized:
                    self.logger.warning("Abort signal detected (DB). Finalizing scan immediately.")
                    self._finalize_scan()
                return True
        return False

    def _finalize_scan(self):
        """الحفظ النهائي والمقدس لكل البيانات."""
        if self._finalized:
            self.logger.warning("Double finalization attempt detected.")
            return

        # [فحص 2026-12] المراقبون السلبيون يصدرون قرارهم النهائي بعد رؤية كل الاستجابات
        self._finalize_passive()

        status = 'completed'
        # Directly check abort status without calling _check_if_aborted to avoid recursion
        aborted = False
        if redis_client:
            scan_status = redis_client.hget(f"scan:{self.scan_id}", 'status')
            aborted = scan_status == 'aborted'
        else:
            with self.app.app_context():
                scan = db.session.get(Scan, self.scan_id)
                aborted = scan and scan.status == 'aborted'

        if aborted:
            status = 'aborted'
            self.logger.warning("Finalizing as ABORTED.")

        # تجميد البيانات داخل القفل لضمان سلامتها من الضياع
        with self.vulnerability_lock:
            self.results["scan_stats"]["end_time"] = time.time()
            duration = self.results["scan_stats"]["end_time"] - self.results["scan_stats"]["start_time"]
            self.results["scan_stats"]["duration"] = f"{duration:.2f} seconds"

            # تنظيف البيانات
            ctx = self.results.get('context', {})
            for key in ['urls_found', 'interesting_paths', 'js_endpoints', 'apis_found']:
                if key in ctx and isinstance(ctx[key], set):
                    ctx[key] = list(ctx[key])

            final_data_json = json.dumps(clean_for_json(self.results))
            vuln_count = len(self.results.get('vulnerabilities', []))
            # [V8 — RBVM] نسخة مجمّدة من النتائج لتفادي سباق البيانات أثناء الحفظ الجدولي
            findings_snapshot = list(self.results.get('vulnerabilities', []))

        # التحديث في قاعدة البيانات (Atomic Update) مع إعادة المحاولة
        save_success = False
        for attempt in range(3):
            with self.app.app_context():
                try:
                    db.session.query(Scan).filter_by(id=self.scan_id).update({
                        "status": status,
                        "results": final_data_json
                    })
                    db.session.commit()
                    self.logger.info(f"DB: Saved {vuln_count} findings successfully (attempt {attempt+1}).")
                    save_success = True
                    break
                except Exception as e:
                    db.session.rollback()
                    self.logger.error(f"DB Error (attempt {attempt+1}): {e}")
                    time.sleep(1.0)

        if not save_success:
            self.logger.critical(f"[CRITICAL] Failed to save scan results to DB after 3 attempts! Scan ID: {self.scan_id}")

        # [V8 — RBVM] استنساخ الثغرات إلى جدول vulnerability لإدارة المخاطر والتتبع.
        # فشل آمن: أي خطأ هنا لا يمس تقرير JSON المحفوظ في scan.results.
        if save_success:
            self._persist_vulnerabilities(findings_snapshot)

        if redis_client:
            redis_client.hset(f"scan:{self.scan_id}", 'status', status)
            self._update_progress(100, f"Scan finalized. {vuln_count} findings found.")

        # Set the finalized flag to True
        self._finalized = True

    def _persist_vulnerabilities(self, findings: List[dict]):
        """[V8 — RBVM] حفظ الثغرات المكتشفة كصفوف قابلة للتتبع في جدول vulnerability.

        كان التقرير يُحفظ JSON خاماً داخل scan.results وحسب؛ الآن كل ثغرة تُستنسخ
        أيضاً كصف مستقل (name/severity/cwe/cvss/confidence/evidence) بدعم
        first_seen/last_seen/status — أساس إدارة المخاطر والفروق الزمنية بين الفحوصات.
        """
        try:
            with self.app.app_context():
                try:
                    # إعادة حفظ نظيفة (idempotent): نحذف صفوف هذا الفحص أولاً إن وُجدت
                    Vulnerability.query.filter_by(scan_id=self.scan_id).delete()
                    for f in findings:
                        db.session.add(Vulnerability(
                            name=str(f.get('name', 'Finding'))[:200],
                            severity=str(f.get('severity', 'Info')),
                            cwe=f.get('cwe'),
                            description=str(f.get('description', '')),
                            remediation=str(f.get('remediation', '')),
                            evidence=json.dumps(clean_for_json(f.get('evidence', {})), ensure_ascii=False),
                            cvss_score=f.get('cvss_score'),
                            confidence=f.get('confidence'),
                            scan_id=self.scan_id,
                        ))
                    db.session.commit()
                    self.logger.info(f"RBVM: persisted {len(findings)} findings into the vulnerability table.")
                except Exception:
                    db.session.rollback()
                    raise
        except Exception as e:
            self.logger.error(f"RBVM persist failed (JSON report remains intact): {e}")

    def _finalize_passive(self):
        """[فحص 2026-12] يمنح المراقبين السلبيين قراراً نهائياً بعد اكتمال الفحص
        (مثل أمان الرؤوس: التمييز بين "مفقود" و"غائب على بعض الاستجابات" فقط)."""
        for p_mod in self.passive_instances:
            finalize = getattr(p_mod, 'finalize', None)
            if callable(finalize):
                try:
                    finalize()
                except Exception as e:
                    self.logger.error(f"Passive finalize failed for {type(p_mod).__name__}: {e}")

    def add_vulnerability(self, name, severity, description, cwe, remediation, evidence, cve=None, confidence=None):
        """تسجيل الثغرة داخل الذاكرة مع منع التكرار.

        [V8] معلمة confidence اختيارية (0..1): يقين الوحدة بكشفها. عند غيابها
        يُقدَّر من اسم الثغرة (مؤكد/OOB = 0.95، محتمل = 0.55، كشف سلبِي = 0.75).
        وتُرفق قيمة cvss_score تقريبية بكل نتيجة لتغذية RBVM والتقارير كمياً.
        """
        with self.vulnerability_lock:
            # بناء مفتاح فريد يعتمد على الاسم والمكان
            url_key = evidence.get('url', evidence.get('vulnerable_url', ''))
            param_key = evidence.get('parameter', '')
            key = (name, url_key, param_key)

            if any(key == (v['name'], v['evidence'].get('url', v['evidence'].get('vulnerable_url', '')),
                           v['evidence'].get('parameter', ''))
                   for v in self.results['vulnerabilities']):
                return

            self.results['vulnerabilities'].append({
                'name': name, 'severity': severity, 'description': description,
                'cwe': cwe, 'remediation': remediation, 'evidence': evidence, 'cve': cve,
                'confidence': round(self._coerce_confidence(confidence, name), 2),
                'cvss_score': APPROX_CVSS_SCORES.get(severity, 0.0),
                'detected_at': datetime.now().isoformat()
            })
            self.results['risk_score'] += SEVERITY_SCORES.get(severity, 0)
            if redis_client: redis_client.hincrby(f"scan:{self.scan_id}", "vulnerabilities_found", 1)

    @staticmethod
    def _coerce_confidence(confidence, name: str) -> float:
        """[V8 — إصلاح ظهر في العرض الحي] يقبل اليقين رقماً (0..1) أو مستوى نصياً.

        وحدات الموجة الأولى (NoSQL/OpenRedirect/ParameterMining/RaceCondition)
        تمرر مستويات نصية ('High'/'Certain'/'Medium'/'Low') — كان float('High')
        ينهار فتضيع نتيجة الكشف بالكامل (خطأ "could not convert string to float").
        الآن: خريطة المستويات + الرقم مباشرة + الرجوع للتقدير من الاسم.
        """
        if confidence is None:
            return EthicalSecurityScannerV7._estimate_confidence(name)
        if isinstance(confidence, str):
            level = {'Certain': 0.95, 'Confirmed': 0.95, 'High': 0.85,
                     'Medium': 0.55, 'Low': 0.35, 'Info': 0.3}.get(confidence.strip().title())
            if level is not None:
                return level
            try:
                return float(confidence)
            except (TypeError, ValueError):
                return EthicalSecurityScannerV7._estimate_confidence(name)
        return float(confidence)

    @staticmethod
    def _estimate_confidence(name: str) -> float:
        """[V8] تقدير يقين الكشف من اسم الثغرة حين لا تمرر الوحدة قيمة صريحة.

        المسميات في قاعدة الشيفرة تتبع اصطلاحاً ثابتاً (Confirmed/OOB للقطعيات،
        Potential للمؤشرات الوقتية...) فنستثمره بدون لمس أي وحدة قائمة.
        """
        n = (name or '').lower()
        if 'confirmed' in n or 'interaction' in n or 'blind' in n:
            return 0.95
        if 'potential' in n or 'possible' in n or 'suspected' in n or 'time-based' in n:
            return 0.6
        if 'detected' in n or 'missing' in n or 'enabled' in n or 'exposed' in n or 'revealed' in n or 'weak' in n:
            return 0.75
        return 0.8

    def _update_progress(self, progress: int, message: str):
        if not redis_client: return
        try:
            pipe = redis_client.pipeline()
            if progress > -1: pipe.hset(f"scan:{self.scan_id}", 'progress', min(progress, 100))
            log_msg = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
            pipe.rpush(f"scan_log:{self.scan_id}", log_msg)
            pipe.execute()
        except:
            pass

    def shutdown_selenium_driver(self):
        with self._driver_lock:
            if self._selenium_driver:
                try:
                    self._selenium_driver.quit()
                except:
                    pass
                self._selenium_driver = None

    def _perform_automated_logins(self):
        """تسجيل الدخول للمستخدم والضحية لتفعيل فحص IDOR."""
        u1, p1 = self.options.get('username_value'), self.options.get('password_value')
        if u1 and p1:
            cookies = self._execute_selenium_login(u1, p1)
            if cookies:
                self.options['cookies'] = cookies
                for c in cookies: self.session.cookies.set(c['name'], c['value'], domain=c.get('domain'))

        u2, p2 = self.options.get('username_value_2'), self.options.get('password_value_2')
        if u2 and p2:
            self.options['victim_cookies'] = self._execute_selenium_login(u2, p2)

    def _execute_selenium_login(self, username, password) -> List[Dict]:
        """دالة تسجيل دخول احترافية عبر Selenium."""
        login_url = self.options.get('login_url')
        u_sel = self.options.get('username_field')
        p_sel = self.options.get('password_field')
        btn_sel = self.options.get('submit_button')

        if not all([login_url, u_sel, p_sel, btn_sel]): return []

        driver = self.selenium_driver  # استخدام الـ Lazy Loader
        if not driver: return []

        try:
            driver.get(login_url)
            time.sleep(2)
            driver.find_element("css selector", u_sel).send_keys(username)
            driver.find_element("css selector", p_sel).send_keys(password)
            driver.find_element("css selector", btn_sel).click()
            time.sleep(4)
            return driver.get_cookies()
        except:
            return []

    def _initialize_results(self) -> dict:
        return {
            "scan_id": self.scan_id, "target": self.target_url,
            "scan_time": datetime.now(timezone.utc).isoformat(), "vulnerabilities": [], "risk_score": 0,
            "scan_stats": {"start_time": time.time(), "requests_made": 0, "requests_blocked": 0, "errors_encountered": 0},
            "context": {"urls_found": set(), "forms_found": [], "technologies": {}, "interesting_paths": set()}
        }

    def load_payloads(self) -> dict:
        try:
            with open(PAYLOADS_FILE, 'r', encoding="utf-8") as f:
                return json.load(f)
        except:
            return {}
