# /scanner/scan_context.py (ملف جديد)

from typing import TYPE_CHECKING, Optional, Any, Set, List, Dict
import requests

# [إصلاح 1] استيراد الكلاسات المطلوبة للتلميحات النوعية (Type Hinting)
# سيتم استيراد الكلاس الفعلي فقط أثناء فحص الأنواع (مثلما تفعل أدوات مثل mypy)
# وهذا يمنع حدوث استيراد دائري (Circular Import) في وقت التشغيل.
if TYPE_CHECKING:
    from .scanner_core import EthicalSecurityScannerV7
    from .base_module import OOBInteractionManager
    from redis import Redis


class ScanContext:
    """
    [النسخة النهائية V2]
    الوسيط الآمن والمحدد بين محرك الفحص الأساسي والوحدات.
    يوفر واجهة نظيفة للوصول إلى الوظائف والبيانات المشتركة، ويمنع الوحدات
    من الوصول المباشر إلى منطق المحرك الرئيسي.
    """

    def __init__(self, scanner_instance: 'EthicalSecurityScannerV7'):
        """
        يتم تهيئة السياق بكائن المحرك الرئيسي (scanner_instance) لتفويض المهام إليه.
        """
        self._scanner = scanner_instance
        # هذا يمثل مرجعاً (reference) لقاموس context داخل results،
        # أي تغيير هنا سينعكس هناك مباشرة.
        self.shared_data: Dict[str, Any] = self._scanner.results['context']

    # --- خصائص الوصول للبيانات الأساسية (Read-only Properties) ---

    @property
    def target_url(self) -> str:
        """يُرجع عنوان URL المستهدف للفحص."""
        return self._scanner.target_url

    @property
    def domain(self) -> str:
        """يُرجع النطاق الرئيسي (domain) للهدف."""
        return self._scanner.domain

    @property
    def payloads(self) -> Dict[str, List[str]]:
        """يُرجع قاموس الحمولات (payloads) المتاحة للفحص."""
        return self._scanner.payloads

    @property
    def selenium_driver(self) -> Optional[Any]:  # Any لتجنب استيراد Selenium هنا
        """يُرجع كائن متصفح Selenium المشترك (إذا كان متاحاً)."""
        return self._scanner.selenium_driver

    @property
    def oob_manager(self) -> Optional['OOBInteractionManager']:
        """يُرجع مدير التفاعلات خارج النطاق (OOB) (إذا كان متاحاً)."""
        return self._scanner.oob_manager

    @property
    def options(self) -> Dict[str, Any]:
        """[إضافة جديدة] يوفر وصولاً آمناً (للقراءة فقط) لإعدادات الفحص."""
        # نرجع نسخة (copy) لضمان عدم قدرة الوحدات على تعديل الإعدادات الأصلية
        return self._scanner.options.copy()

    @property
    def vulnerabilities(self) -> List[dict]:
        """
        [فحص 2026-12 — نتيجة C8] الوصول المباشر لقائمة الثغرات الحية في المحرك.
        كان ThreatIntel يقرأ context['vulnerabilities'] غير الموجودة فتتخطى دائماً.
        القائمة المرجعة هي نفس كائن results['vulnerabilities'] — تعديل عناصرها ينعكس فوراً.
        """
        return self._scanner.results.get('vulnerabilities', [])

    @property
    def is_in_scope(self):
        """Scope predicate for modules that need a quick allow/deny decision."""
        return self._scanner._is_in_scope

    @property
    def port_scan_ports(self) -> tuple[int, ...]:
        """Ports explicitly authorized for a network port scan."""
        return self._scanner.network_policy.port_scan_ports

    def resolve_outbound_endpoint(self, host: str, port: int, scheme: str = "https",
                                  purpose: str = "http"):
        """Resolve and authorize a target endpoint before raw-socket operations."""
        return self._scanner.resolve_outbound_endpoint(host, port, scheme, purpose)

    def consume_network_operation(self, operation_type: str = "module_network") -> bool:
        """Consume one unit from the scan-wide outbound-operation budget."""
        return self._scanner.consume_network_operation(operation_type)

    @property
    def remaining_scan_seconds(self) -> float:
        """Read-only wall-clock budget remaining for this scan."""
        return self._scanner.remaining_scan_seconds()

    def create_scoped_session(self) -> requests.Session:
        """Create a separate cookie jar with the same pinned outbound policy."""
        return self._scanner.create_scoped_session()

    def make_scoped_session_request(self, session: requests.Session, method: str,
                                    url: str, **kwargs) -> Optional[requests.Response]:
        """Send an isolated-auth request through central scan accounting."""
        return self._scanner.make_scoped_session_request(session, method, url, **kwargs)

    # --- دوال العمليات (Action Methods) ---

    def make_request(self, *args, **kwargs) -> Optional[requests.Response]:
        """
        يُمرر طلبات الشبكة إلى المحرك الأساسي ليتم تسجيلها وإرسالها
        عبر جلسة (Session) الفحص الموحدة.
        """
        return self._scanner.make_request(*args, **kwargs)

    @property
    def browser_replay_forms(self) -> list:
        """Transient request bodies captured by the browser, excluded from report JSON."""
        return self._scanner.get_browser_replay_forms()

    def add_browser_replay_form(self, form: dict) -> bool:
        return self._scanner.add_browser_replay_form(form)

    def clear_browser_replay_forms(self):
        self._scanner.clear_browser_replay_forms()

    def add_vulnerability(self, *args, **kwargs):
        """
        يُمرر الثغرات المكتشفة إلى المحرك الأساسي ليتم تسجيلها وحساب النقاط.
        """
        self._scanner.add_vulnerability(*args, **kwargs)

    def update_progress(self, message: str, progress: int = -1):
        """
        [إضافة جديدة] يسمح للوحدات بتحديث رسالة التقدم في واجهة المستخدم.
        """
        self._scanner._update_progress(progress, message)

    # --- دوال إدارة البيانات المشتركة (Shared Data Management) ---

    def get_shared_data(self, key: str, default: Any = None) -> Any:
        """
        طريقة آمنة لقراءة البيانات المشتركة بين الوحدات (مثل urls_found).
        """
        # القراءة تتم بشكل غير متزامن، لذا لا تحتاج إلى قفل (lock)
        return self.shared_data.get(key, default)

    def set_shared_data(self, key: str, value: Any):
        """
        طريقة آمنة لكتابة البيانات المشتركة.
        تحذير: هذه العملية ليست آمنة للتزامن (thread-safe) بمفردها.
        يجب على الوحدة التي تستدعيها استخدام قفل إذا كانت تعمل في بيئة متوازية.
        """
        self.shared_data[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        """Atomically merge phase-2 discovery results shared by parallel modules."""
        lock = self._scanner.vulnerability_lock
        with lock:
            if urls:
                current_urls = self.shared_data.setdefault("urls_found", set())
                if not isinstance(current_urls, set):
                    current_urls = set(current_urls or [])
                current_urls.update(urls)
                self.shared_data["urls_found"] = current_urls
            if forms:
                current_forms = self.shared_data.setdefault("forms_found", [])
                if not isinstance(current_forms, list):
                    current_forms = list(current_forms or [])
                existing = {repr(item) for item in current_forms}
                for form in forms:
                    marker = repr(form)
                    if marker not in existing:
                        current_forms.append(form)
                        existing.add(marker)
                self.shared_data["forms_found"] = current_forms

    # --- الوصول إلى الخدمات الخارجية (External Services Access) ---

    def get_redis_client(self) -> Optional['Redis']:
        """
        [إضافة جديدة] يوفر وصولاً إلى كائن Redis المشترك إذا كان متاحاً.
        """
        # يفترض أن المحرك الرئيسي لديه خاصية redis_client العامة أو يرجعها من متغير عام
        return self._scanner.redis_client