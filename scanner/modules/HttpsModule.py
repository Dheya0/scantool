# /scanner/modules/HttpsModule.py

import socket
import ssl
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Set
import threading

# التأكد من التوافق بدون الانهيار إذا لم تكن المكتبة متوفرة
try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import NameOID

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class HttpsModule(ScannerModule):
    """
    [النسخة النهائية V3 - هجين (نشط/سلبي)]
    تفحص تكوين HTTPS وشهادة SSL/TLS (فحص نشط عبر Sockets).
    تفحص رأس HSTS في جميع الاستجابات (مراقبة سلبية).
    """
    PHASE = 1
    # هذه الوحدة هجينة: لها دالة run (نشط) ودالة analyze_response (سلبي)
    IS_PASSIVE = True

    def __init__(self, context: ScanContext):
        super().__init__(context)
        # لتجنب الإبلاغ عن HSTS المفقود آلاف المرات
        self.hsts_reported = False
        self._hsts_lock = threading.Lock()

    def run(self):
        """[الجزء النشط] يحلل شهادة SSL/TLS والبروتوكول عبر اتصال Socket."""
        # لا نقوم بالفحص إذا كان الهدف أصلاً HTTP وليس HTTPS
        if not self.context.target_url.startswith('https'):
            self.logger.info("Target is HTTP. Skipping active SSL/TLS analysis.")
            return

        self.logger.info("Starting active HTTPS/SSL configuration analysis...")

        # 1. أولاً: التحقق مما إذا كانت الشهادة صالحة (موقعة من جهة موثوقة)
        is_trusted = self._verify_certificate_trust()

        # 2. ثانياً: جلب الشهادة (حتى لو كانت غير موثوقة) لتحليل البيانات بداخلها
        self._analyze_certificate_details(is_trusted)

        self.logger.info("HTTPS/SSL module (Active Phase) finished.")

    def _validated_tls_target(self):
        """Return the approved host, port and DNS-pinned addresses for TLS checks."""
        from urllib.parse import urlparse

        parsed = urlparse(self.context.target_url)
        host = (parsed.hostname or '').lower()
        port = parsed.port or 443
        try:
            endpoint = self.context.resolve_outbound_endpoint(host, port, "https", "http")
            return host, port, endpoint.addresses
        except Exception as exc:
            self.logger.warning("TLS socket check blocked by scope policy: %s", exc)
            return None

    def _verify_certificate_trust(self) -> bool:
        """Verify TLS trust while connecting only to a policy-approved numeric IP."""
        target = self._validated_tls_target()
        if not target:
            return False
        host, port, addresses = target
        context = ssl.create_default_context()

        for address in addresses:
            if not self.context.consume_network_operation("tls_certificate_trust"):
                return False
            socket_timeout = max(0.05, min(5.0, self.context.remaining_scan_seconds))
            try:
                with socket.create_connection((address, port), timeout=socket_timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host):
                        return True
            except ssl.SSLCertVerificationError as exc:
                self.context.add_vulnerability(
                    name="SSL Certificate Untrusted / Invalid",
                    severity="High",
                    description=(
                        f"The server's SSL certificate is untrusted or invalid. "
                        f"Reason: {exc.reason}. This can expose users to MitM attacks."
                    ),
                    cwe="CWE-295",
                    remediation="Install a valid SSL certificate signed by a trusted Certificate Authority (CA).",
                    evidence={'host': host, 'port': port, 'ssl_error': str(exc)}
                )
                return False
            except (socket.timeout, OSError, ssl.SSLError) as exc:
                self.logger.debug("TLS trust check failed for %s: %s", address, exc)
        return False

    def _analyze_certificate_details(self, is_trusted: bool):
        """Inspect the TLS peer certificate using only previously approved IPs."""
        target = self._validated_tls_target()
        if not target:
            return
        host, port, addresses = target

        # Certificate verification is intentionally disabled only for this
        # metadata-inspection pass; the trust result is checked separately above.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        for address in addresses:
            if not self.context.consume_network_operation("tls_certificate_details"):
                return
            socket_timeout = max(0.05, min(5.0, self.context.remaining_scan_seconds))
            try:
                with socket.create_connection((address, port), timeout=socket_timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        protocol_version = ssock.version()
                        if protocol_version in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                            self.context.add_vulnerability(
                                name=f"Weak Protocol Enabled ({protocol_version})",
                                severity="High",
                                description=(
                                    f"The server negotiated a connection using {protocol_version}, "
                                    "which is deprecated and insecure."
                                ),
                                cwe="CWE-326",
                                remediation="Disable obsolete protocols and support TLS 1.2 and TLS 1.3.",
                                evidence={'host': host, 'port': port, 'protocol_negotiated': protocol_version}
                            )

                        if CRYPTOGRAPHY_AVAILABLE:
                            cert_binary = ssock.getpeercert(binary_form=True)
                            if cert_binary:
                                cert = x509.load_der_x509_certificate(cert_binary, default_backend())
                                self._check_expiry(cert)
                                if not is_trusted:
                                    self._check_hostname_match(cert)
                            else:
                                self.logger.warning("Could not retrieve binary certificate.")
                        else:
                            self.logger.warning(
                                "Module 'cryptography' not installed. Advanced certificate analysis skipped."
                            )
                        return
            except (OSError, ssl.SSLError) as exc:
                self.logger.debug("TLS certificate detail check failed for %s: %s", address, exc)
    def _check_expiry(self, cert: Any):  # استخدمنا Any لتجنب NameError إذا لم تكن المكتبة مثبتة
        """يتحقق من تاريخ انتهاء الشهادة."""
        days_left = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        if days_left < 30:
            severity = "High" if days_left < 0 else "Medium"
            desc = f"The SSL certificate expired {abs(days_left)} days ago." if days_left < 0 \
                else f"The SSL certificate will expire in {days_left} days."

            self.context.add_vulnerability(
                name="SSL Certificate Expiration Issue",
                severity=severity, description=desc, cwe="CWE-298",
                remediation="Renew the SSL certificate immediately.",
                evidence={'expires_in_days': days_left, 'expiry_date': str(cert.not_valid_after_utc)}
            )

    def _check_hostname_match(self, cert: Any):
        """يتحقق من تطابق اسم النطاق مع الأسماء الموجودة في الشهادة."""
        cert_hostnames: Set[str] = set()

        # 1. استخراج الـ Common Name (CN)
        try:
            for attribute in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
                cert_hostnames.add(attribute.value.lower())
        except Exception:
            pass

        # 2. استخراج الـ Subject Alternative Names (SANs)
        try:
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            cert_hostnames.update([name.value.lower() for name in sans.value.get_values_for_type(x509.DNSName)])
        except Exception:
            pass

        target = self.context.domain.lower()
        match_found = False

        for hostname in cert_hostnames:
            if hostname == target:
                match_found = True;
                break
            # دعم الـ Wildcard (مثال: *.example.com يطابق sub.example.com)
            if hostname.startswith('*.'):
                base_domain = hostname[2:]  # إزالة *.
                if target.endswith(base_domain) and target.count('.') == base_domain.count('.') + 1:
                    match_found = True;
                    break

        if not match_found:
            self.context.add_vulnerability(
                name="SSL Certificate Hostname Mismatch",
                severity="Medium",  # Medium لأنها قد تكون شبكة داخلية، لكنها مشكلة ثقة
                description=f"The hostname '{target}' does not match any of the names in the certificate.",
                cwe="CWE-297",
                remediation="Ensure the certificate includes the correct domain name in the SAN extension.",
                evidence={'target_host': target, 'certificate_hosts': list(cert_hostnames)}
            )

    # --- [الجزء السلبي: مراقبة الـ HSTS في كل استجابة] ---

    def analyze_response(self, response):
        """[مراقب سلبي] يراقب وجود هيدر HSTS في كل الاستجابات الآتية عبر HTTPS."""
        if response is None or response.status_code >= 400: return  # [فحص C4] HSTS يُقيَّم على الاستجابات الطبيعية (صفحات الأخطاء المولّدة قد لا تحمله)

        # إذا كنا فحصنا الهيدر وأبلغنا عنه مسبقاً، لا داعي لتكرار العمل
        if self.hsts_reported: return

        # HSTS ينطبق فقط على استجابات HTTPS
        if not response.url.startswith('https'): return

        hsts_header = response.headers.get('Strict-Transport-Security')

        with self._hsts_lock:
            # التحقق مرة أخرى داخل القفل لمنع الإبلاغ المتعدد (Race condition)
            if self.hsts_reported: return

            if not hsts_header:
                self.context.add_vulnerability(
                    name="Missing HSTS Header",
                    severity="Low",  # Low لأنه Best Practice وليس ثغرة مباشرة
                    description="The HTTP Strict-Transport-Security (HSTS) header is not configured. This leaves users vulnerable to SSL stripping attacks.",
                    cwe="CWE-319",
                    remediation="Implement the HSTS header (e.g., 'Strict-Transport-Security: max-age=31536000; includeSubDomains').",
                    evidence={'url': response.url}
                )
                self.hsts_reported = True
            elif 'max-age=0' in hsts_header.lower():
                self.context.add_vulnerability(
                    name="HSTS Policy is Disabled (max-age=0)",
                    severity="Low",
                    description="The HSTS header is present but 'max-age=0' disables it.",
                    cwe="CWE-319",
                    remediation="Set 'max-age' to a large value (e.g., 31536000 for 1 year).",
                    evidence={'url': response.url, 'header_value': hsts_header}
                )
                self.hsts_reported = True
            elif 'max-age' in hsts_header.lower():
                # إذا وجدنا هيدر HSTS صالح، نسجل أننا وجدناه حتى لا نبلغ بأنه مفقود لاحقاً
                self.hsts_reported = True