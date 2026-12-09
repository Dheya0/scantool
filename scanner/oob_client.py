# /scanner/oob_client.py
"""
عميل Interactsh مصغّر للكشف خارج النطاق (OAST).

[فحص 2026-12 — نتيجة C3] كان `check_interaction` في `base_module` يعيد نتيجة عشوائية
50% دون أي اتصال، مما يولّد ثغرات Critical وهمية في SSRF/XXE/SSTI/Command.
هذا العميل ينفذ البروتوكول الفعلي لـ interactsh:
  تسجيل بمفتاح RSA  →  توليد نطاقات تفاعل فريدة  →  polling  →  فك تشفير AES-GCM.
إذا فشل التسجيل أو تعذر الوصول للخادم، يبقى الكشف معطلاً بأمانة (False دائماً)
بدلاً من اختراع نتائج.
"""

import base64
import logging
import socket
import time
import uuid

import requests
from urllib.parse import urlsplit
from requests.adapters import HTTPAdapter

from .network_policy import NetworkScopePolicy, PinnedScopeHTTPAdapter
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class InteractshClient:
    """عميل interactsh مكتفي الذات (تسجيل + توليد نطاقات + استطلاع وفك تشفير)."""

    def __init__(self, server_url: str, logger: logging.Logger = None, timeout: int = 10):
        self.server = server_url.rstrip('/')
        self.timeout = timeout
        self.logger = logger or logging.getLogger(self.__class__.__name__)

        # OAST is a separately authorized external integration, not part of the
        # target scope. It is still restricted to the configured public endpoint.
        parsed = urlsplit(self.server)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("Interactsh endpoint must be an absolute HTTP(S) URL.")
        scope_ports = [parsed.port] if parsed.port else []
        self.network_policy = NetworkScopePolicy(
            target_url=self.server,
            allowed_hosts=[parsed.hostname],
            scope_ports=scope_ports,
            allow_internal=False,
        )
        self.session = requests.Session()
        self.session.trust_env = False
        adapter = PinnedScopeHTTPAdapter(self.network_policy, max_retries=0)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.correlation_id = None
        self.correlation_domain = None
        self._secret = None
        self._rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # ------------------------------------------------------------- التسجيل
    def register(self) -> bool:
        """يسجل مفتاح RSA العام لدى خادم interactsh ويحصل على معرف الارتباط."""
        try:
            # نفس صيغة عميل interactsh الرسمي: PEM (SPKI) ثم base64 + معرف ارتباط من عندنا
            spki = self._rsa_private.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)
            self._secret = uuid.uuid4().hex
            self.correlation_id = uuid.uuid4().hex
            resp = self.session.post(
                f"{self.server}/register",
                json={
                    "public-key": base64.b64encode(spki).decode(),
                    "secret-key": self._secret,
                    "correlation-id": self.correlation_id,
                },
                timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
            server_id = data.get("correlation-id") or data.get("correlation_id") or self.correlation_id
            if not server_id:
                self.logger.warning(f"Interactsh register: no correlation-id in response from {self.server}")
                return False
            self.correlation_id = server_id
            root = self.server.split("//", 1)[1].split("/")[0].split(":")[0]
            self.correlation_domain = f"{self.correlation_id}.{root}"
            return True
        except Exception as e:
            self.logger.warning(f"Interactsh register failed ({self.server}): {e}")
            return False

    # --------------------------------------------------- توليد نطاق تفاعل
    def new_interaction(self, prefix: str, param: str) -> tuple[str, str]:
        """يعيد (unique_id, نطاق_كامل) — النطاق هو ما يُحقن في الحمولات."""
        safe = f"{prefix}-{param}".lower()
        safe = "".join(c if c.isalnum() or c == '-' else '-' for c in safe)[:40].strip('-')
        unique = f"{safe}-{uuid.uuid4().hex[:6]}"
        return unique, f"{unique}.{self.correlation_domain}"

    # ---------------------------------------------------------- الاستطلاع
    def self_test(self, max_wait: int = 30) -> bool:
        """
        [فحص 2026-12] اختبار ذاتي إلزامي بعد التسجيل: يولّد نطاق تفاعل، يبثّ استعلام
        DNS له بنفسه، ثم يتحقق من وصول التفاعل فعلاً عبر الاستطلاع.
        يجعل فشل مسار DNS/الشبكة (فلترة، مهلات، خادم لا يسجل) ظاهراً فوراً بدل
        صمتٍ يُترجم لاحقاً إلى ثغرات مفقودة.
        """
        uid, host = self.new_interaction("selftest", "probe")
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            pass  # حتى مع فشل الحل المحلي قد يصل الاستعلام للخادم — الاستطلاع هو الحكم
        deadline = time.time() + max_wait
        while time.time() < deadline:
            if self.poll_for(uid, attempts=1):
                return True
            time.sleep(4)
        return False

    def poll_for(self, unique_id: str, attempts: int = 2, pause: float = 1.5) -> bool:
        """يستطلع الخادم ويبحث عن تفاعل يحمل هذا المعرف. صادق تماماً: لا يخترع نتائج."""
        for attempt in range(attempts):
            try:
                resp = self.session.get(
                    f"{self.server}/poll",
                    params={"id": self.correlation_id, "secret": self._secret},
                    timeout=self.timeout)
                if resp.status_code == 200:
                    data = resp.json()
                    aes_key = self._decrypt_aes_key(data.get("aes_key", ""))
                    for item in (data.get("data") or []):
                        plain = self._decrypt_item(item, aes_key)
                        if plain and unique_id in plain:
                            self.logger.info(f"OOB interaction CONFIRMED for '{unique_id}'")
                            return True
            except Exception as e:
                self.logger.debug(f"Interactsh poll error: {e}")
            if attempt < attempts - 1:
                time.sleep(pause)
        return False

    # ------------------------------------------------------------- التشفير
    def _decrypt_aes_key(self, b64_key: str):
        """يفك تشفير مفتاح AES القادم من الخادم (OAEP-SHA256 مع fallback لـ SHA1)."""
        if not b64_key:
            return None
        raw = base64.b64decode(b64_key)
        for digest in (hashes.SHA256(), hashes.SHA1()):
            try:
                return self._rsa_private.decrypt(raw, padding.OAEP(
                    mgf=padding.MGF1(algorithm=digest), algorithm=digest, label=None))
            except Exception:
                continue
        return None

    def _decrypt_item(self, item: str, aes_key) -> str | None:
        """يفك تشفير عنصر تفاعل واحد (AES-256-GCM، nonce 12 بايت مع fallback لـ 16)."""
        if not aes_key or not item:
            return None
        try:
            raw = base64.b64decode(item)
        except Exception:
            return None
        for nonce_len in (12, 16):
            try:
                return AESGCM(aes_key).decrypt(raw[:nonce_len], raw[nonce_len:], None).decode("utf-8", "replace")
            except Exception:
                continue
        return None
