# /scanner/modules/PortScanningModule.py

import asyncio
import socket
from typing import List
from urllib.parse import urlparse

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class PortScanningModule(ScannerModule):
    """
    [النسخة النهائية V3 - معمارية ScanContext]
    وحدة فحص منافذ فائقة الأداء تعتمد على asyncio.
    - تتعامل بأمان مع حلقات الأحداث (Event Loops) المتداخلة.
    - قائمة منافذ استراتيجية موسعة (أهم 50 منفذ تقريباً).
    - تُحدث السياق المشترك بالمنافذ المكتشفة لاستخدامها لاحقاً.
    """
    PHASE = 2  # مرحلة الاستطلاع

    def __init__(self, context: ScanContext):
        super().__init__(context)

        # [إصلاح 1] الحصول على المهلة الزمنية من إعدادات السياق بأمان
        self.timeout = float(self.context.options.get('port_scan_timeout', 1.5))

        # [إصلاح 4] توسيع قائمة المنافذ لتشمل قواعد البيانات والخدمات الشائعة
        self.ports_to_scan = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
            6379, 8000, 8008, 8080, 8443, 8888, 9000, 9200, 27017, 27018
        ]

    async def _scan_port_async(self, target_ip: str, port: int) -> int | None:
        """Coroutine يفحص منفذًا واحدًا ويرجع رقمه إذا كان مفتوحًا."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port),
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            self.logger.debug(f"Port {port} is OPEN on {target_ip}")
            return port
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None
        except Exception as e:
            self.logger.debug(f"Unexpected error scanning port {port}: {e}")
            return None

    async def _run_async_scan(self, target_ip: str) -> List[int]:
        """يُنشئ ويدير جميع مهام فحص المنافذ بالتوازي."""
        self.logger.info(
            f"Asynchronously scanning {len(self.ports_to_scan)} ports on {target_ip} (Timeout: {self.timeout}s)...")

        tasks = [self._scan_port_async(target_ip, port) for port in self.ports_to_scan]
        results = await asyncio.gather(*tasks)

        open_ports = [port for port in results if port is not None]
        return open_ports

    def _execute_async_safely(self, coro):
        """
        [إصلاح 3] دالة مساعدة حاسمة:
        تضمن تشغيل الكود غير المتزامن (Async) بأمان سواء كنا داخل
        تطبيق يستخدم asyncio بالفعل (مثل FastAPI/Celery Workers) أو في سكربت عادي.
        """
        try:
            # نحاول الحصول على حلقة الأحداث الحالية
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # لا توجد حلقة أحداث تعمل في هذا الـ Thread، هذا هو السيناريو الطبيعي
            loop = None

        if loop and loop.is_running():
            # إذا كنا داخل حلقة أحداث (مثل FastAPI endpoint)، استخدام asyncio.run سيرمي خطأ.
            # الحل الأفضل (والأكثر أماناً في هذه البيئات) هو تشغيله كـ Task متزامنة
            # لكن بما أننا في دالة متزامنة (run)، هذا يتطلب حيل معمارية.
            # أبسط حل في الـ Workers هو إنشاء حلقة جديدة كلياً
            self.logger.warning("Existing event loop detected. Creating an isolated loop for port scanning.")
            new_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(new_loop)
            try:
                return new_loop.run_until_complete(coro)
            finally:
                new_loop.close()
        else:
            # السيناريو الآمن والطبيعي: لا توجد حلقة أحداث
            return asyncio.run(coro)

    def run(self):
        """نقطة الدخول الرئيسية للوحدة."""
        self.logger.info("Starting Port Scanning module...")
        self.context.update_progress("Scanning for open network ports...", -1)

        try:
            # [فحص 2026-12 — نتيجة C13] استخراج المضيف فقط: domain كان netloc شاملاً
            # المنفذ ('127.0.0.1:8080') فيفشل gethostbyname دائماً لأي هدف بمنفذ صريح.
            host = (urlparse(self.context.target_url).hostname or self.context.domain).lower()
            target_ip = socket.gethostbyname(host)
        except socket.gaierror:
            self.logger.error(f"Cannot resolve hostname for '{self.context.domain}'. Port scanning aborted.")
            return

        # [إصلاح 3] استخدام الدالة الآمنة لتشغيل الكود غير المتزامن
        open_ports = self._execute_async_safely(self._run_async_scan(target_ip))

        if open_ports:
            open_ports.sort()

            # [إصلاح 5] تحديث السياق المشترك ليراه الجميع
            techs = self.context.get_shared_data('technologies', {})
            techs['open_ports'] = open_ports
            self.context.set_shared_data('technologies', techs)

            self.context.add_vulnerability(
                name="Network Ports Exposed",
                severity="Info",
                description=f"The host has common network ports open. Open ports expose services to the internet, significantly increasing the attack surface if these services are vulnerable or misconfigured.",
                cwe="CWE-200",
                remediation="Apply the principle of least privilege. Review all open ports and use a firewall to close or restrict access to any port that is not strictly required for public application functionality.",
                evidence={
                    'host': host,
                    'resolved_ip': target_ip,
                    'open_ports_discovered': open_ports
                }
            )
            self.logger.info(f"Port scanning completed. Found open ports: {open_ports}")
        else:
            self.logger.info(f"Port scanning completed. No common open ports found on {target_ip}.")