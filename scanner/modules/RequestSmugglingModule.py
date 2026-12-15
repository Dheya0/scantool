"""[V8 — وحدة جديدة] تهريب طلبات HTTP (Request Smuggling) — CL.TE و TE.CL.

المشكلة: requests لا يسمح بتعارض Content-Length مع Transfer-Encoding،
لذا يُبنى الجسّ عبر مقبس خام مباشرة (يعمل مع HTTPS عبر ssl).

الأمان والصدق:
  - المضيف هو الهدف نفسه (فحص is_in_scope قبل الاتصال).
  - جسّان فقط (CL.TE ثم TE.CL) على الهدف، ثم الإغلاق فوراً (Connection: close).
  - مهلة 8 ثوانٍ، قراءة بحد 8KB.
  - دليل القبول الوحيد: ظهور استجابتي HTTP واضحتين (سطرا حالة) في نفس
    الاتصال — أي Desync مؤكد. لا استجابة مزدوجة = لا ثغرة مُبلَّغة.

CL.TE: الواجهة الأمامية تقرأ CL (تستهلك جسم "0\\r\\n\\r\\nX" كاملاً) بينما
الخلفية تقرأ TE (تنهي الجسم عند "0\\r\\n\\r\\n") فتلتقط "XGET /..." كطلب تالٍ.
TE.CL: الواجهة تقرأ TE (كتلة واحدة تلتهم الطلب المهرب) بينما الخلفية تقرأ
CL (4 بايت فقط) فتعدّ الطلب المهرب طلباً تالياً وتنفذه — فتردّ استجابتين.
"""

import socket
import ssl
import time
from urllib.parse import urlparse

from ..base_module import ScannerModule, got_response
from ..safe_assessment import is_safe_assessment


SMUGGLE_PROBE_TOKEN = b'V8SMUGGLEPROBE'


class RequestSmugglingModule(ScannerModule):
    PHASE = 4

    SOCKET_TIMEOUT = 8
    MAX_READ = 8192

    def run(self):
        self.logger.info("RequestSmuggling module: starting (2 probes max)...")
        if is_safe_assessment(self.context.options):
            self._inventory_request_framing_surface()
            return

        # خط أساس: الهدف يستجيب أصلاً عبر make_request، وإلا فلا معنى للجس
        baseline = self.context.make_request('get', self.context.target_url)
        if not got_response(baseline):
            self.logger.info("RequestSmuggling: target unresponsive; skipping.")
            return

        if not self.context.is_in_scope(self.context.target_url):
            self.logger.warning("RequestSmuggling: target not in scope; aborting.")
            return

        parsed = urlparse(self.context.target_url)
        host, port = parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80)

        # أجسام الجسّ من ترسانة الحمولات (مع قيم حتمية عند الغياب)
        smuggling_payloads = self.context.payloads.get('request_smuggling', [])
        cl_te_body = next(
            (str(p['value']) for p in smuggling_payloads
             if p.get('type') == 'cl-te' and isinstance(p.get('value'), str) and p['value']),
            '0\r\n\r\nX',
        )

        smuggled = (b'GET / HTTP/1.1\r\n'
                    b'Host: ' + host.encode() + b'\r\n'
                    b'User-Agent: v8\r\n'
                    b'X-Smuggle-Probe: ' + SMUGGLE_PROBE_TOKEN + b'\r\n\r\n')

        try:
            endpoint = self.context.resolve_outbound_endpoint(host, port, parsed.scheme, "http")
        except Exception as exc:
            self.logger.warning("RequestSmuggling blocked by scope policy: %s", exc)
            return

        for variant, request in (
                ('CL.TE', self._build_cl_te(host, cl_te_body.encode('latin-1', 'ignore'), smuggled)),
                ('TE.CL', self._build_te_cl(host, smuggled))):
            try:
                buffer = b''
                for approved_ip in endpoint.addresses:
                    buffer = self._send_raw(
                        parsed.scheme, approved_ip, host, port, request
                    )
                    if buffer:
                        break
                self._evaluate(parsed, variant, buffer)
            except Exception as e:
                self.logger.debug(f"RequestSmuggling probe {variant} error: {e}")

        self.logger.info("RequestSmuggling module finished.")


    def _inventory_request_framing_surface(self):
        """Report protocol review hints without opening a raw socket or sending ambiguous framing."""
        technologies = self.context.get_shared_data("technologies", {}) or {}
        proxy_hints = [
            str(technologies.get(key, ""))
            for key in ("webserver", "reverse_proxy", "cdn", "load_balancer")
            if technologies.get(key)
        ]
        self.context.set_shared_data("request_framing_review", {
            "target": self.context.target_url,
            "transport": urlparse(self.context.target_url).scheme,
            "observed_proxy_hints": proxy_hints,
            "candidate_only": True,
            "raw_socket_probe_sent": False,
            "ambiguous_http_framing_sent": False,
        })
        self.logger.info(
            "Non-destructive request-framing review completed; no raw HTTP smuggling probe sent."
        )

    # ------------------------------------------------------------ بناء الجسسين

    def _build_cl_te(self, host: str, body: bytes, smuggled: bytes) -> bytes:
        """الواجهة (CL) تستهلك len(body)؛ الخلفية (TE) تنهي عند 0-chunk فترى XGET."""
        headers = (f"POST / HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"Content-Type: application/x-www-form-urlencoded\r\n"
                   f"Content-Length: {len(body)}\r\n"
                   f"Transfer-Encoding: chunked\r\n"
                   f"Connection: close\r\n\r\n").encode()
        return headers + body + smuggled

    def _build_te_cl(self, host: str, smuggled: bytes) -> bytes:
        """الواجهة (TE) تبتلع الطلب المهرب داخل كتلة واحدة؛ الخلفية (CL=4) تعدّه طلباً تالياً."""
        chunk_header = format(len(smuggled), 'x') + '\r\n'
        body = chunk_header.encode() + smuggled + b'0\r\n\r\n'
        headers = (f"POST / HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"Content-Type: application/x-www-form-urlencoded\r\n"
                   f"Content-Length: 4\r\n"
                   f"Transfer-Encoding: chunked\r\n"
                   f"Connection: close\r\n\r\n").encode()
        return headers + body

    # ---------------------------------------------------------------- التقييم

    def _evaluate(self, parsed, variant: str, buffer: bytes):
        if not buffer:
            return

        status_lines = sum(buffer.count(marker) for marker in (b'HTTP/1.1 ', b'HTTP/1.0 ', b'HTTP/2 '))
        if status_lines >= 2:
            self.context.add_vulnerability(
                name=f"HTTP Request Smuggling ({variant}) Confirmed",
                severity="Critical",
                description=f"Two distinct HTTP responses arrived on one connection after a {variant} "
                            "conflicting-length probe — front-end and back-end disagree on request framing.",
                cwe="CWE-444",
                remediation="Normalize framing: reject requests carrying both Content-Length and "
                            "Transfer-Encoding (RFC 7230 §3.3.1), reject ambiguous TE header values, "
                            "and prefer HTTP/2 end-to-end.",
                evidence={'url': self.context.target_url,
                         'variant': variant,
                         'responses_seen': status_lines,
                         'response_snippet': buffer[:220].decode('latin-1', 'replace'),
                         'proof_of_concept': f'{status_lines} HTTP responses on a single socket.'},
                confidence=0.95
            )
        else:
            self.logger.info(f"RequestSmuggling: {variant} did not desync (single response). No finding.")

    # ----------------------------------------------------------------- الشبكة

    def _send_raw(self, scheme: str, connect_ip: str, server_hostname: str,
                  port: int, raw_request: bytes) -> bytes:
        """Connect to the validated numeric IP while preserving the original TLS SNI."""
        if not self.context.consume_network_operation("request_smuggling_tcp"):
            return b''
        socket_timeout = max(0.05, min(self.SOCKET_TIMEOUT, self.context.remaining_scan_seconds))
        sock = None
        try:
            sock = socket.create_connection((connect_ip, port), timeout=socket_timeout)
            if scheme == 'https':
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=server_hostname)
        except (OSError, ssl.SSLError) as e:
            # فشل مصافحة TLS يترك مقبس TCP الخام مفتوحاً — يُغلق دائماً هنا.
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            self.logger.debug(f"RequestSmuggling connect failed: {e}")
            return b''

        received = b''
        try:
            sock.settimeout(socket_timeout)
            sock.sendall(raw_request)
            deadline = time.time() + socket_timeout
            while time.time() < deadline and len(received) < self.MAX_READ:
                try:
                    chunk = sock.recv(1024)
                except socket.timeout:
                    break
                if not chunk:
                    break
                received += chunk
        except (OSError, ssl.SSLError) as e:
            self.logger.debug(f"RequestSmuggling send/recv error: {e}")
        finally:
            try:
                sock.close()
            except Exception:
                pass
        return received
