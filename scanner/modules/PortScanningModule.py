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

        # Port scanning is disabled unless the operator explicitly authorizes
        # a concrete list of ports in the scan scope.
        self.ports_to_scan = list(self.context.port_scan_ports)

    async def _scan_port_async(self, target_ip: str, port: int) -> int | None:
        """Coroutine يفحص منفذًا واحدًا ويرجع رقمه إذا كان مفتوحًا."""
        if not self.context.consume_network_operation("port_scan_tcp"):
            return None
        try:
            remaining = self.context.remaining_scan_seconds
            connect_timeout = max(0.05, min(self.timeout, remaining))
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port),
                timeout=connect_timeout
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

    async def _run_async_scan(self, target_ip: str, authorized_ports: List[int]) -> List[int]:
        """Scan only ports that were individually authorized by NetworkScopePolicy."""
        self.logger.info(
            "Asynchronously scanning %s explicitly authorized ports on %s (Timeout: %ss)...",
            len(authorized_ports), target_ip, self.timeout
        )

        tasks = [
            self._scan_port_async(target_ip, port)
            for port in authorized_ports
        ]
        results = await asyncio.gather(*tasks)
        return [port for port in results if port is not None]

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
        self.logger.info("Starting explicitly authorized port scan...")
        self.context.update_progress("Checking explicitly authorized ports...", -1)

        if not self.ports_to_scan:
            self.logger.info(
                "Port scanning skipped: explicitly authorize port scanning and list approved ports."
            )
            return

        parsed = urlparse(self.context.target_url)
        host = (parsed.hostname or '').lower()
        scheme = parsed.scheme.lower()
        target_port = parsed.port or (443 if scheme == 'https' else 80)

        # Authorize every (host, port) pair through the same policy before
        # opening any socket. The actual TCP connection uses the returned
        # numeric IP, so asyncio cannot perform a second DNS lookup.
        approved_ports_by_ip = {}
        for port in self.ports_to_scan:
            try:
                endpoint = self.context.resolve_outbound_endpoint(
                    host, port, scheme, "port_scan"
                )
            except Exception as exc:
                self.logger.warning("Port %s blocked by scope policy: %s", port, exc)
                continue
            for approved_ip in endpoint.addresses:
                approved_ports_by_ip.setdefault(approved_ip, set()).add(port)

        if not approved_ports_by_ip:
            self.logger.warning("No explicitly authorized host/port pairs passed the scope policy.")
            return

        open_ports = []
        scanned_addresses = sorted(approved_ports_by_ip)
        for target_ip, approved_ports in approved_ports_by_ip.items():
            open_ports.extend(
                self._execute_async_safely(
                    self._run_async_scan(target_ip, sorted(approved_ports))
                )
            )

        open_ports = sorted(set(open_ports))

        if open_ports:
            techs = self.context.get_shared_data('technologies', {})
            techs['open_ports'] = open_ports
            self.context.set_shared_data('technologies', techs)

            self.context.add_vulnerability(
                name="Network Ports Exposed",
                severity="Info",
                description=(
                    "The host has explicitly authorized network ports open. Review whether "
                    "each exposed service is required and appropriately restricted."
                ),
                cwe="CWE-200",
                remediation=(
                    "Apply least privilege. Restrict or close any port that is not required "
                    "for the approved application or service."
                ),
                evidence={
                    'host': host,
                    'resolved_ips': scanned_addresses,
                    'ports_authorized': self.ports_to_scan,
                    'open_ports_discovered': open_ports
                }
            )
            self.logger.info(
                f"Port scanning completed. Found open ports: {open_ports} across {scanned_addresses}"
            )
        else:
            self.logger.info(
                f"Port scanning completed. No approved open ports found on {scanned_addresses}."
            )
