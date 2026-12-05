# /scanner/base_module.py

import logging
from urllib.parse import urlparse, urljoin, parse_qs, urlunparse, urlencode
from copy import deepcopy
import requests
from typing import List, Dict, Any, Optional
from .scan_context import ScanContext
from .oob_client import InteractshClient


def got_response(resp) -> bool:
    """
    [فحص 2026-12 — نتيجة C4] "هل وصلتنا استجابة HTTP فعلية؟"
    `if response:` على كائن requests.Response تساوي status<400، فكانت الثغرات
    التي يردّ خادمها 5xx تُفوَّت، والأخطاء 4xx تتخفى. استخدم هذه الدالة بدلاً من الحقيقة المنطقية.
    """
    return resp is not None


class OOBInteractionManager:
    """
    يدير تفاعلات Out-of-Band (OAST) عبر خادم Interactsh حقيقي.

    [فحص 2026-12 — نتيجة C3] كانت check_interaction تعيد نتيجة عشوائية 50% دون أي
    اتصال (ثغرات وهمية ضخمة). الآن: عميل interactsh فعلي، وعند فشل التسجيل تبقى
    الوحدة معطلة بأمانة (False دائماً) — لا نتائج مختلقة إطلاقاً.
    """

    def __init__(self, oob_server_url: str):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.enabled = False
        self._client = None

        server = (oob_server_url or "").strip()
        if not server:
            self.logger.warning("OOB manager created without a server URL; OOB checks are disabled (honest mode).")
            return

        if "://" not in server:
            server = "https://" + server

        self._client = InteractshClient(server, logger=self.logger)
        # [فحص 2026-12] اختبار ذاتي إلزامي: التسجيل وحده لا يكفي — يجب إثبات أن التفاعلات
        # تصل فعلاً (DNS/الشبكة قد تكون مفلترة) وإلا يُعطَّل OOB بأمانة.
        if self._client.register() and self._client.self_test():
            self.enabled = True
            self.logger.info(f"OOB manager active (interactsh, self-tested): *.{self._client.correlation_domain}")
        else:
            self.logger.warning(
                f"OOB disabled (honest mode): server '{server}' registered but interactions were not "
                f"retrievable (DNS/network filtering or server-side issue). No OOB findings will be reported.")

    def generate_payload_url(self, prefix: str, param: str, base_payload: str = None) -> tuple[str, str]:
        """
        ينشئ معرف تفاعل فريد ويعيد (معرف_التفاعل, نطاق_التفاعل).
        - بدون base_payload: يعاد اسم المضيف وحده (الوحدات تبني عليه http://...).
        - مع base_payload: يُستبدل {{oob_domain}} داخل النص الممرر.
        """
        if not self.enabled:
            return "oob-disabled", "oob-disabled.invalid"
        unique, host = self._client.new_interaction(prefix, param)
        if base_payload:
            host = base_payload.replace("{{oob_domain}}", host)
        return unique, host

    def check_interaction(self, interaction_id: str) -> bool:
        """يتحقق من وصول تفاعل DNS/HTTP فعلي لهذا المعرف عبر خادم interactsh."""
        if not self.enabled or interaction_id == "oob-disabled":
            return False
        return self._client.poll_for(interaction_id)


class ScannerModule:
    """
    [النسخة النهائية]
    الكلاس الأساسي لجميع وحدات الفحص. يعتمد على ScanContext لفك الارتباط (Decoupling)
    وتوفير واجهة نظيفة ومحدودة للوصول إلى وظائف المحرك الأساسي.
    """
    PHASE: int = 4  # المرحلة الافتراضية هي الهجوم

    def __init__(self, context: ScanContext):
        """
        تغيير معماري: بدلاً من استقبال المحرك الكامل (scanner_core)،
        تستقبل الوحدة الآن كائن ScanContext الذي يوفر فقط ما تحتاجه.
        """
        self.context = context
        self.logger = logging.getLogger(self.__class__.__name__)

    def run(self):
        """يجب على كل وحدة تنفيذ هذه الدالة."""
        raise NotImplementedError("Each module must implement the 'run' method.")

    # --- وظائف مساعدة مشتركة لوحدات الحقن ---

    def _collect_injection_points(self) -> List[Dict[str, Any]]:
        """
        يجمع ويعيد قائمة فريدة بجميع نقاط الحقن المحتملة
        من الروابط (GET) والنماذج (POST/GET) باستخدام ScanContext.
        """
        points, seen_keys = [], set()

        # 1. من بارامترات URL (الوصول عبر context)
        # استخدام الطريقة الآمنة للوصول إلى البيانات المشتركة
        for url in list(self.context.get_shared_data('urls_found', set())):
            if '?' in url:
                parsed = urlparse(url)
                params = parse_qs(parsed.query, keep_blank_values=True)
                for param_name in params:
                    key = (parsed.path, 'get', param_name)
                    if key not in seen_keys:
                        points.append({'url': url, 'method': 'get', 'param': param_name, 'context': {'params': params}})
                        seen_keys.add(key)

        # 2. من حقول النماذج (الوصول عبر context)
        for form in list(self.context.get_shared_data('forms_found', [])):
            parsed_form_url = urlparse(form['url'])
            for field in form.get('inputs', []):
                param_name = field.get('name')
                if param_name:
                    key = (parsed_form_url.path, form['method'].lower(), param_name)
                    if key not in seen_keys:
                        points.append({'url': form['url'], 'method': form['method'].lower(), 'param': param_name,
                                       'context': {'inputs': form['inputs']}})
                        seen_keys.add(key)
        return points

    def _baseline_value(self, point: dict) -> str:
        """[فحص 2026-12] القيمة الأصلية/البريئة للبارامتر لاستخدامها كخط أساس للمقارنة."""
        if point['method'] == 'get':
            return point['context'].get('params', {}).get(point['param'], [''])[0]
        return next((i.get('value', '') for i in point['context'].get('inputs', []) if i.get('name') == point['param']),
                    '')

    def _send_payload(self, point: dict, payload: str) -> tuple[Optional[requests.Response], str]:
        url, method, param, context = point['url'], point['method'], point['param'], point['context']
        is_json = point.get('is_json', False)  # قراءة العلم الجديد

        try:
            if method.lower() == 'get':
                params = deepcopy(context.get('params', {}))
                params[param] = payload
                test_url = urlunparse(urlparse(url)._replace(query=urlencode(params, doseq=True)))
                return self.context.make_request('get', test_url), test_url
            else:  # POST / PUT
                data = {p.get('name'): 'test-value' for p in context.get('inputs', []) if p.get('name')}
                data[param] = payload

                # استخدام json= أو data= بناءً على النقطة (Point)
                if is_json:
                    return self.context.make_request(method, url, json=data), url
                else:
                    return self.context.make_request(method, url, data=data), url
        except Exception as e:
            self.logger.debug(f"HTTP request failed during payload injection: {e}")
            return None, point['url']
