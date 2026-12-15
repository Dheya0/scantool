# /scanner/modules/InformationDisclosureModule.py

import re
from typing import Set
import threading

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class InformationDisclosureModule(ScannerModule):
    """
    [النسخة النهائية V3 - المراقب السلبي]
    وحدة سلبية (Passive) تكتشف تسريب المعلومات من استجابات الخادم.
    - لم تعد ترسل طلبات إضافية (أكثر كفاءة بـ 100%).
    - تستخرج رسائل البريد الإلكتروني.
    - تحلل تعليقات HTML بحثاً عن بيانات حساسة.
    - [ميزة جديدة] تكتشف مفاتيح API (AWS, Google, Stripe, etc.) في الكود المصدري.
    - تم إزالة فحص المسارات لأنه يتم تغطيته بواسطة DirectoryBruteforceModule.
    """
    IS_PASSIVE = True  # هذه الوحدة تستمع للردود ولا ترسل طلباتها الخاصة

    def __init__(self, context: ScanContext):
        super().__init__(context)

        self.email_regex = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
        self.comment_regex = re.compile(r'<!--(.*?)-->', re.DOTALL)
        self.sensitive_keywords = ['debug', 'fixme', 'todo', 'password', 'pwd', 'key', 'secret', 'admin', 'ldap',
                                   'api_key', 'token']

        # لاحقات ملفات الأصول التي يلتقطها تعبير البريد خطأً (logo@2x.png ونحوها)
        self.ASSET_FILE_SUFFIXES = (
            '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico',
            '.css', '.js', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mjs',
        )
        self.PLACEHOLDER_EMAIL_DOMAINS = ('example.com', 'example.org', 'example.net', 'test.com')

        # [ميزة جديدة] تعبيرات نمطية دقيقة لمفاتيح API الشائعة
        self.api_keys_regexes = {
            'AWS Access Key': re.compile(r'(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}'),
            'Google API Key': re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
            'Stripe Standard API Key': re.compile(r'sk_live_[0-9a-zA-Z]{24}'),
            'GitHub Personal Access Token': re.compile(r'ghp_[0-9a-zA-Z]{36}'),
            'Private Key Block': re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----'),
            'Generic Secret/Token': re.compile(
                r'(?i)(secret|token|api_key|password)["\'\s]*[:=]["\'\s]*([a-zA-Z0-9\-_]{16,})["\']')
        }

        # مجموعات لحفظ الحالة ومنع الإبلاغ المكرر
        self.reported_emails: Set[str] = set()
        self.reported_comments: Set[str] = set()
        self.reported_api_keys: Set[str] = set()
        self._data_lock = threading.Lock()

    def analyze_response(self, response):
        """[مراقب سلبي] يحلل كل استجابة تمر عبر المحرك."""
        if response is None or not response.text:
            return

        content_type = response.headers.get('Content-Type', '').lower()

        # الفحص يكون منطقياً فقط في الملفات النصية (HTML, JS, JSON, XML, Text)
        if not any(t in content_type for t in ['text', 'html', 'javascript', 'json', 'xml']):
            return

        content = response.text
        url = response.url

        # 1. فحص الإيميلات
        self._check_content_emails(content, url)

        # 2. فحص مفاتيح API (الأخطر)
        self._check_api_keys(content, url)

        # 3. فحص تعليقات HTML (فقط إذا كانت الاستجابة HTML)
        if 'html' in content_type:
            self._check_content_comments(content, url)

    def _check_content_emails(self, content: str, url: str):
        """يستخرج الإيميلات ويبلغ عن الجديدة منها فقط."""
        found_emails = set(self.email_regex.findall(content))

        if not found_emails: return

        new_emails = []
        with self._data_lock:
            for email in found_emails:
                lowered = email.lower()
                # تجاهل أسماء ملفات الأصول الشائعة (مثل logo@2x.png) — ليست بريداً أبداً
                if any(lowered.endswith(suffix) for suffix in self.ASSET_FILE_SUFFIXES): continue
                # تجاهل إيميلات الأمثلة الوهمية
                if any(domain in lowered for domain in self.PLACEHOLDER_EMAIL_DOMAINS): continue
                if lowered.endswith('.invalid'): continue
                if email not in self.reported_emails:
                    self.reported_emails.add(email)
                    new_emails.append(email)

        if new_emails:
            self.context.add_vulnerability(
                name="Email Address Exposure",
                severity="Info",  # خفضناها إلى Info لأنها غالباً ليست ثغرة، بل استطلاع
                description=f"Found {len(new_emails)} new email address(es) exposed in the page content.",
                cwe="CWE-200",  # Information Exposure
                remediation="Obfuscate email addresses to prevent harvesting by spammers, or use contact forms.",
                evidence={'url': url, 'emails_found': new_emails[:5]}  # عرض أول 5 فقط في الدليل
            )

    def _check_api_keys(self, content: str, url: str):
        """[ميزة جديدة] يبحث عن مفاتيح API المسربة في الكود المصدري (JS/HTML)."""
        for key_name, regex in self.api_keys_regexes.items():
            matches = set(regex.findall(content))

            if not matches: continue

            for match in matches:
                # Generic token regex returns a tuple, handle it
                matched_string = match[1] if isinstance(match, tuple) else match

                # تصفية الكلمات الشائعة التي تتطابق مع Generic Secret
                if len(matched_string) < 16 or matched_string.lower() in ['undefined', 'null', 'false', 'true']:
                    continue

                # منع التكرار
                unique_key = f"{key_name}:{matched_string}"

                with self._data_lock:
                    if unique_key in self.reported_api_keys:
                        continue
                    self.reported_api_keys.add(unique_key)

                # إخفاء جزء من المفتاح في التقرير كأفضل ممارسة أمنية (Redaction)
                masked_key = f"{matched_string[:4]}...{matched_string[-4:]}" if len(matched_string) > 8 else "***"

                self.context.add_vulnerability(
                    name=f"Exposed API Key / Secret ({key_name})",
                    severity="High",  # تسريب المفاتيح خطير جداً
                    description=f"A hardcoded API key or secret token was found in the client-side code. If this is a valid production key, attackers can use it to access third-party services on your behalf or impersonate users.",
                    cwe="CWE-312",  # Cleartext Storage of Sensitive Information
                    remediation="Never hardcode secrets or private API keys in client-side code (HTML/JavaScript). Store them securely in backend environment variables and use backend proxies for API calls.",
                    evidence={'url': url, 'key_type': key_name, 'masked_key': masked_key}
                )

    def _check_content_comments(self, content: str, url: str):
        """يبحث عن تعليقات HTML التي تحتوي على كلمات حساسة."""
        comments = self.comment_regex.findall(content)
        if not comments: return

        for comment in comments:
            comment_lower = comment.lower()

            # تجاهل التعليقات الطويلة جداً (غالباً كود تم إيقافه وليست ملاحظات)
            if len(comment) > 200: continue

            # التحقق من الكلمات الحساسة
            found_keywords = [kw for kw in self.sensitive_keywords if kw in comment_lower]

            if found_keywords:
                # استخدام التعليق نفسه كمفتاح لمنع التكرار (مثلاً تعليق موجود في الهيدر الثابت)
                with self._data_lock:
                    if comment in self.reported_comments:
                        continue
                    self.reported_comments.add(comment)

                self.context.add_vulnerability(
                    name="Sensitive Information in HTML Comment",
                    severity="Low",  # Low لأنها غالباً ما تكون ملاحظات بسيطة
                    description=f"A developer HTML comment containing sensitive keywords ({', '.join(found_keywords)}) was found.",
                    cwe="CWE-615",  # Inclusion of Sensitive Information in Source Code Comments
                    remediation="Remove developer comments, TODO notes, and debugging information from production code.",
                    evidence={'url': url, 'comment_snippet': comment.strip()}
                )
