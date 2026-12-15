# /scanner/compliance.py
"""
تصنيف النتائج وفق المعايير المهنية — OWASP Top 10 (2021) وOWASP WSTG (v4.2).

طبقة تصنيف صرفة (بلا جانب ولا شبكة): تأخذ نتيجة فحص (name/severity/cwe)
وتنتج فئتها في OWASP Top 10 2021 وفصول WSTG ذات الصلة، مع ملخص تغطية
قابل للعرض في الواجهة والتقارير والصادرات الآلية (JSON/CSV/SARIF).

مصادر التصنيف:
- جدول CWE → فئة OWASP Top 10 2021 مبني على قوائم CWE الرسمية لكل فئة.
  عند ورود CWE في أكثر من فئة رسمياً (مثل CWE-522 في A04 وA07) نثبّت
  فئةً أولى واحدة اختيرت لأنها الأقرب لطريقة إنتاج الماسح لهذه النتيجة.
- جدول عائلات أسماء النتائج (بلا CWE) → تصنيف احتياطي موثق يخص هذا
  المحرك، لأن بعض الوحدات تنتج نتائج وصفية بلا رقم CWE.
- الفصول على مستوى WSTG (chapter-level، مثل WSTG-INPV) فقط — دون
  ادعاء دقة على مستوى الاختبار الفردي.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

# ---------------------------------------------------------------------------
# كتالوج الفئات
# ---------------------------------------------------------------------------

OWASP_2021_CATEGORIES: Dict[str, Dict[str, str]] = {
    "A01": {
        "id": "A01:2021",
        "title_en": "Broken Access Control",
        "title_ar": "ضعف التحكم بالوصول",
    },
    "A02": {
        "id": "A02:2021",
        "title_en": "Cryptographic Failures",
        "title_ar": "إخفاقات التشفير",
    },
    "A03": {
        "id": "A03:2021",
        "title_en": "Injection",
        "title_ar": "الحقن",
    },
    "A04": {
        "id": "A04:2021",
        "title_en": "Insecure Design",
        "title_ar": "تصميم غير آمن",
    },
    "A05": {
        "id": "A05:2021",
        "title_en": "Security Misconfiguration",
        "title_ar": "إعداد أمني خاطئ",
    },
    "A06": {
        "id": "A06:2021",
        "title_en": "Vulnerable and Outdated Components",
        "title_ar": "مكونات قديمة أو معروفة الضعف",
    },
    "A07": {
        "id": "A07:2021",
        "title_en": "Identification and Authentication Failures",
        "title_ar": "إخفاقات التعريف والمصادقة",
    },
    "A08": {
        "id": "A08:2021",
        "title_en": "Software and Data Integrity Failures",
        "title_ar": "إخفاقات سلامة البرمجيات والبيانات",
    },
    "A09": {
        "id": "A09:2021",
        "title_en": "Security Logging and Monitoring Failures",
        "title_ar": "إخفاقات التسجيل والمراقبة الأمنية",
    },
    "A10": {
        "id": "A10:2021",
        "title_en": "Server-Site Request Forgery (SSRF)",
        "title_ar": "تزوير الطلبات من جهة الخادم (SSRF)",
    },
}

WSTG_CHAPTERS: Dict[str, Dict[str, str]] = {
    "WSTG-INFO": {"title_en": "Information Gathering", "title_ar": "جمع المعلومات"},
    "WSTG-CONFIG": {
        "title_en": "Configuration and Deployment Management Testing",
        "title_ar": "اختبار الإعداد وإدارة النشر",
    },
    "WSTG-IDNT": {"title_en": "Identity Management Testing", "title_ar": "اختبار إدارة الهوية"},
    "WSTG-ATHN": {"title_en": "Authentication Testing", "title_ar": "اختبار المصادقة"},
    "WSTG-ATHZ": {"title_en": "Authorization Testing", "title_ar": "اختبار التفويض"},
    "WSTG-SESS": {"title_en": "Session Management Testing", "title_ar": "اختبار إدارة الجلسات"},
    "WSTG-INPV": {"title_en": "Input Validation Testing", "title_ar": "اختبار التحقق من المدخلات"},
    "WSTG-ERRH": {"title_en": "Error Handling", "title_ar": "معالجة الأخطاء"},
    "WSTG-CRYP": {"title_en": "Cryptography", "title_ar": "التشفير"},
    "WSTG-BUSLOGIC": {"title_en": "Business Logic Testing", "title_ar": "اختبار منطق الأعمال"},
    "WSTG-CLNT": {"title_en": "Client-side Testing", "title_ar": "اختبار جهة العميل"},
    "WSTG-APIT": {"title_en": "API Testing", "title_ar": "اختبار الواجهات البرمجية"},
}

# ---------------------------------------------------------------------------
# جدول CWE → (فئة OWASP أولى، فصول WSTG)
# ملاحظة: كل CWE يقبل إضافة "cwe" إلى النتيجة إن لم يكن موجوداً.
# ---------------------------------------------------------------------------

_CWE_TO_STANDARDS: Dict[str, Dict[str, Any]] = {
    # A01 — Broken Access Control
    "CWE-22": {"owasp": "A01", "wstg": ["WSTG-INPV"]},
    "CWE-23": {"owasp": "A01", "wstg": ["WSTG-INPV"]},
    "CWE-35": {"owasp": "A01", "wstg": ["WSTG-INPV"]},
    "CWE-59": {"owasp": "A01", "wstg": ["WSTG-INPV"]},
    "CWE-200": {"owasp": "A01", "wstg": ["WSTG-INFO"]},
    "CWE-219": {"owasp": "A01", "wstg": ["WSTG-CONFIG"]},
    "CWE-377": {"owasp": "A01", "wstg": ["WSTG-CONFIG"]},
    "CWE-402": {"owasp": "A01", "wstg": ["WSTG-CONFIG"]},
    "CWE-425": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-441": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-497": {"owasp": "A01", "wstg": ["WSTG-INFO"]},
    "CWE-538": {"owasp": "A01", "wstg": ["WSTG-INFO"]},
    "CWE-540": {"owasp": "A01", "wstg": ["WSTG-INFO"]},
    "CWE-548": {"owasp": "A01", "wstg": ["WSTG-CONFIG"]},
    "CWE-552": {"owasp": "A01", "wstg": ["WSTG-CONFIG"]},
    "CWE-566": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-601": {"owasp": "A01", "wstg": ["WSTG-CLNT"]},
    "CWE-639": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-651": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-668": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-706": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-862": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-863": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-913": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    "CWE-915": {"owasp": "A01", "wstg": ["WSTG-ATHZ"]},
    # A02 — Cryptographic Failures
    "CWE-261": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-296": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-310": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-311": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-319": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-321": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-322": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-323": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-324": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-325": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-326": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-327": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-328": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-329": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-330": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-331": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-335": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-336": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-337": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-338": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-340": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-347": {"owasp": "A02", "wstg": ["WSTG-ATHN"]},
    "CWE-523": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-720": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-757": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    "CWE-759": {"owasp": "A02", "wstg": ["WSTG-CRYP"]},
    # A03 — Injection
    "CWE-20": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-74": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-75": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-77": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-78": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-79": {"owasp": "A03", "wstg": ["WSTG-INPV", "WSTG-CLNT"]},
    "CWE-80": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-83": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-87": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-88": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-89": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-90": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-91": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-93": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-94": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-95": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-96": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-97": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-98": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-99": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-100": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-113": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-116": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-138": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-184": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-470": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-471": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-564": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-643": {"owasp": "A03", "wstg": ["WSTG-CLNT"]},
    "CWE-917": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    "CWE-943": {"owasp": "A03", "wstg": ["WSTG-INPV"]},
    # A04 — Insecure Design
    "CWE-73": {"owasp": "A04", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-183": {"owasp": "A04", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-209": {"owasp": "A04", "wstg": ["WSTG-ERRH"]},
    "CWE-256": {"owasp": "A04", "wstg": ["WSTG-ATHN"]},
    "CWE-501": {"owasp": "A04", "wstg": ["WSTG-ATHZ"]},
    "CWE-840": {"owasp": "A04", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-362": {"owasp": "A04", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-367": {"owasp": "A04", "wstg": ["WSTG-BUSLOGIC"]},
    # A05 — Security Misconfiguration
    "CWE-2": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-11": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-13": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-15": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-16": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-260": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-315": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-444": {"owasp": "A05", "wstg": ["WSTG-INPV"]},
    "CWE-526": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-611": {"owasp": "A05", "wstg": ["WSTG-INPV"]},
    "CWE-614": {"owasp": "A05", "wstg": ["WSTG-SESS"]},
    "CWE-520": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-537": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-541": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-698": {"owasp": "A05", "wstg": ["WSTG-ATHZ"]},
    "CWE-770": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-756": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-772": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-942": {"owasp": "A05", "wstg": ["WSTG-CONFIG"]},
    "CWE-1004": {"owasp": "A05", "wstg": ["WSTG-SESS"]},
    "CWE-1021": {"owasp": "A05", "wstg": ["WSTG-CLNT"]},
    # A06 — Vulnerable and Outdated Components
    "CWE-1104": {"owasp": "A06", "wstg": ["WSTG-CONFIG"]},
    "CWE-1395": {"owasp": "A06", "wstg": ["WSTG-CONFIG"]},
    # A07 — Identification and Authentication Failures
    "CWE-255": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-259": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-287": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-288": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-290": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-294": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-295": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-297": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-300": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-302": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-303": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-305": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-306": {"owasp": "A07", "wstg": ["WSTG-ATHZ"]},
    "CWE-307": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-346": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-384": {"owasp": "A07", "wstg": ["WSTG-SESS"]},
    "CWE-522": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-613": {"owasp": "A07", "wstg": ["WSTG-SESS"]},
    "CWE-620": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-640": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    "CWE-798": {"owasp": "A07", "wstg": ["WSTG-CONFIG"]},
    "CWE-916": {"owasp": "A07", "wstg": ["WSTG-ATHN"]},
    # A08 — Software and Data Integrity Failures
    "CWE-345": {"owasp": "A08", "wstg": ["WSTG-ATHN"]},
    "CWE-353": {"owasp": "A08", "wstg": ["WSTG-ATHN"]},
    "CWE-426": {"owasp": "A08", "wstg": ["WSTG-CONFIG"]},
    "CWE-494": {"owasp": "A08", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-502": {"owasp": "A08", "wstg": ["WSTG-INPV"]},
    "CWE-565": {"owasp": "A08", "wstg": ["WSTG-BUSLOGIC"]},
    "CWE-784": {"owasp": "A08", "wstg": ["WSTG-CONFIG"]},
    "CWE-829": {"owasp": "A08", "wstg": ["WSTG-INPV"]},
    # A09 — Security Logging and Monitoring Failures
    "CWE-117": {"owasp": "A09", "wstg": ["WSTG-ERRH"]},
    "CWE-223": {"owasp": "A09", "wstg": ["WSTG-ERRH"]},
    "CWE-532": {"owasp": "A09", "wstg": ["WSTG-ERRH"]},
    "CWE-695": {"owasp": "A09", "wstg": ["WSTG-CONFIG"]},
    "CWE-778": {"owasp": "A09", "wstg": ["WSTG-CONFIG"]},
    # A10 — SSRF
    "CWE-918": {"owasp": "A10", "wstg": ["WSTG-INPV"]},
}

# ---------------------------------------------------------------------------
# تصنيف احتياطي حسب عائلة اسم النتيجة (للوحدات التي لا تنتج CWE).
# الترتيب مهم: أول نمط يطابق يفوز، والأنماط الأكثر تحديداً أولاً.
# ---------------------------------------------------------------------------

_FAMILY_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": ("sql injection", "sql-injection", "blind sql", "error-based sql"),
        "cwe": "CWE-89",
        "owasp": "A03",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("nosql", "no-sql", "mongo injection"),
        "cwe": "CWE-943",
        "owasp": "A03",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("dom xss", "dom-based xss", "dom_xss"),
        "cwe": "CWE-79",
        "owasp": "A03",
        "wstg": ["WSTG-CLNT"],
    },
    {
        "pattern": ("xss", "cross-site scripting", "cross site scripting"),
        "cwe": "CWE-79",
        "owasp": "A03",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("command injection", "os command", "rce", "remote code execution"),
        "cwe": "CWE-78",
        "owasp": "A03",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("ssti", "template injection"),
        "cwe": "CWE-917",
        "owasp": "A03",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("xxe", "xml external entity"),
        "cwe": "CWE-611",
        "owasp": "A05",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("ssrf", "server-side request", "server side request"),
        "cwe": "CWE-918",
        "owasp": "A10",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("lfi", "rfi", "file inclusion", "path traversal", "directory traversal"),
        "cwe": "CWE-22",
        "owasp": "A01",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("open redirect", "url redirect"),
        "cwe": "CWE-601",
        "owasp": "A01",
        "wstg": ["WSTG-CLNT"],
    },
    {
        "pattern": ("idor", "broken access", "access control", "insecure direct object",
                    "privilege escalation", "unauthorized access", "authorization"),
        "cwe": "CWE-639",
        "owasp": "A01",
        "wstg": ["WSTG-ATHZ"],
    },
    {
        "pattern": ("csrf", "cross-site request forgery", "cross site request forgery"),
        "cwe": "CWE-352",
        "owasp": "A01",
        "wstg": ["WSTG-SESS"],
    },
    {
        "pattern": ("jwt",),
        "cwe": "CWE-347",
        "owasp": "A02",
        "wstg": ["WSTG-ATHN"],
    },
    {
        "pattern": ("request smuggling", "http smuggling", "cl.te", "te.cl", "te.te"),
        "cwe": "CWE-444",
        "owasp": "A05",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("cache poisoning", "cache deception", "web cache"),
        "cwe": None,
        "owasp": "A05",
        "wstg": ["WSTG-CONFIG"],
    },
    {
        "pattern": ("race condition", "toctou", "time-of-check", "concurrency"),
        "cwe": "CWE-367",
        "owasp": "A04",
        "wstg": ["WSTG-BUSLOGIC"],
    },
    {
        "pattern": ("clickjacking", "ui redress"),
        "cwe": "CWE-1021",
        "owasp": "A05",
        "wstg": ["WSTG-CLNT"],
    },
    {
        "pattern": ("cors", "cross-origin resource sharing"),
        "cwe": "CWE-942",
        "owasp": "A05",
        "wstg": ["WSTG-CONFIG"],
    },
    {
        "pattern": ("cookie",),
        "cwe": "CWE-614",
        "owasp": "A05",
        "wstg": ["WSTG-SESS"],
    },
    {
        "pattern": ("security header", "missing header", "csp", "content-security-policy",
                    "hsts", "x-frame-options", "x-content-type", "referrer-policy"),
        "cwe": "CWE-693",
        "owasp": "A05",
        "wstg": ["WSTG-CONFIG"],
    },
    {
        "pattern": ("tls", "ssl", "certificate", "https", "hsts"),
        "cwe": "CWE-327",
        "owasp": "A02",
        "wstg": ["WSTG-CRYP"],
    },
    {
        "pattern": ("session",),
        "cwe": "CWE-613",
        "owasp": "A07",
        "wstg": ["WSTG-SESS"],
    },
    {
        "pattern": ("deserialization", "insecure deserialization"),
        "cwe": "CWE-502",
        "owasp": "A08",
        "wstg": ["WSTG-INPV"],
    },
    {
        "pattern": ("business logic", "logic flaw", "price manipulation", "workflow bypass"),
        "cwe": "CWE-840",
        "owasp": "A04",
        "wstg": ["WSTG-BUSLOGIC"],
    },
    {
        "pattern": ("outdated", "vulnerable component", "known vulnerability", "cve-"),
        "cwe": "CWE-1104",
        "owasp": "A06",
        "wstg": ["WSTG-CONFIG"],
    },
    {
        "pattern": ("error message", "error page", "verbose error", "stack trace",
                     "error handling"),
        "cwe": "CWE-209",
        "owasp": "A04",
        "wstg": ["WSTG-ERRH"],
    },
    {
        "pattern": ("information disclosure", "sensitive information", "information exposure",
                    "debug", "backup file", "source code", "internal ip"),
        "cwe": "CWE-200",
        "owasp": "A01",
        "wstg": ["WSTG-INFO"],
    },
    {
        "pattern": ("graphql",),
        "cwe": "CWE-200",
        "owasp": "A01",
        "wstg": ["WSTG-APIT"],
    },
    {
        "pattern": ("api", "endpoint", "rest"),
        "cwe": "CWE-668",
        "owasp": "A01",
        "wstg": ["WSTG-APIT"],
    },
    {
        "pattern": ("login", "authentication", "password", "brute force", "credential",
                    "2fa", "mfa", "otp", "account lockout"),
        "cwe": "CWE-287",
        "owasp": "A07",
        "wstg": ["WSTG-ATHN"],
    },
]

# CWE-693 ليس في جدول A05 الرسمي أعلاه (بروتوكول حماية)؛ نضيفه هنا حتى لا
# يفلت فحص الرؤوس من التصنيف.
_CWE_TO_STANDARDS.setdefault(
    "CWE-693", {"owasp": "A05", "wstg": ["WSTG-CONFIG"]}
)


# ---------------------------------------------------------------------------
# منطق التصنيف
# ---------------------------------------------------------------------------

def normalize_cwe(cwe: Any) -> Optional[str]:
    """تحويل قيمة CWE إلى الصيغة القانونية "CWE-<رقم>" أو None."""
    if cwe is None:
        return None
    if isinstance(cwe, int) and not isinstance(cwe, bool):
        return f"CWE-{cwe}"
    text = str(cwe).strip()
    if not text:
        return None
    digits = "".join(ch for ch in text if ch.isdigit())
    if not digits or len(digits) > 7 or not digits.isdigit():
        return None
    return f"CWE-{digits}"


def _match_family(name: str) -> Optional[Dict[str, Any]]:
    """مطابقة اسم النتيجة مع جدول العائلات (أول تطابق يفوز)."""
    lowered = (name or "").lower()
    for entry in _FAMILY_PATTERNS:
        for token in entry["pattern"]:
            if token in lowered:
                return entry
    return None


def classify_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """تصنيف نتيجة واحدة إلى OWASP Top 10 (2021) وفصول WSTG.

    يفضل CWE المرفق بالنتيجة، ويسقط إلى مطابقة عائلة الاسم إن غاب أو
    كان غير معروف. المخرجات دائماً بنية آمنة للتصدير:

    {
        "cwe": "CWE-79" | None,
        "mapped_by": "cwe" | "family" | "none",
        "owasp_2021": {"id": "A03:2021", "code": "A03", "title_en": ..., "title_ar": ...} | None,
        "wstg": [{"id": "WSTG-INPV", "title_en": ..., "title_ar": ...}, ...],
    }
    """
    result: Dict[str, Any] = {
        "cwe": None,
        "mapped_by": "none",
        "owasp_2021": None,
        "wstg": [],
    }
    if not isinstance(finding, dict):
        return result

    name = str(finding.get("name") or "")
    cwe = normalize_cwe(finding.get("cwe"))
    result["cwe"] = cwe

    mapping = _CWE_TO_STANDARDS.get(cwe) if cwe else None
    if mapping is not None:
        result["mapped_by"] = "cwe"
    else:
        family = _match_family(name)
        if family is not None:
            result["mapped_by"] = "family"
            mapping = family
            # العائلة قد تضيف CWE مفقوداً (بعض الوحدات لا تنتج أرقام CWE).
            if cwe is None and family.get("cwe"):
                result["cwe"] = family["cwe"]

    if mapping is None:
        return result

    code = mapping["owasp"]
    category = OWASP_2021_CATEGORIES.get(code)
    if category is not None:
        result["owasp_2021"] = {
            "code": code,
            "id": category["id"],
            "title_en": category["title_en"],
            "title_ar": category["title_ar"],
        }

    chapters = []
    for chapter_id in mapping.get("wstg", []):
        chapter = WSTG_CHAPTERS.get(chapter_id)
        if chapter is not None:
            chapters.append({
                "id": chapter_id,
                "title_en": chapter["title_en"],
                "title_ar": chapter["title_ar"],
            })
    result["wstg"] = chapters
    return result


def build_compliance_summary(findings: Iterable[Any]) -> Dict[str, Any]:
    """ملخص تغطية المعايير لقائمة نتائج فحص كاملة.

    ينتج:
    - owasp_2021.categories: لكل فئة عدد النتائج وتوزيع الخطورة.
    - owasp_2021.mapped_count / unmapped_count
    - wstg.chapters: عدد النتائج في كل فصل.
    """
    summary: Dict[str, Any] = {
        "owasp_2021": {"categories": {}, "mapped_count": 0, "unmapped_count": 0},
        "wstg": {"chapters": {}},
    }
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        classification = classify_finding(finding)
        severity = str(finding.get("severity") or "Info").strip().title() or "Info"

        category = classification.get("owasp_2021")
        if category is not None:
            code = category["code"]
            bucket = summary["owasp_2021"]["categories"].setdefault(
                code,
                {
                    "id": category["id"],
                    "title_en": category["title_en"],
                    "title_ar": category["title_ar"],
                    "finding_count": 0,
                    "severities": {},
                },
            )
            bucket["finding_count"] += 1
            bucket["severities"][severity] = bucket["severities"].get(severity, 0) + 1
            summary["owasp_2021"]["mapped_count"] += 1
        else:
            summary["owasp_2021"]["unmapped_count"] += 1

        for chapter in classification.get("wstg", []):
            chapter_id = chapter["id"]
            summary["wstg"]["chapters"][chapter_id] = (
                summary["wstg"]["chapters"].get(chapter_id, 0) + 1
            )
    return summary