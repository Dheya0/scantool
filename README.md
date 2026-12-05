<div dir="rtl">

# 🔐 الماسح الأمني الأخلاقي — Ethical Security Scanner

**مُتحقق فحص تطبيقات ويب يعمل بالذكاء البشري الصادق: لا يختلق نتائج، ولا يفوّت الثغرات.**

ماسح ثغرات مبنِيّ على Flask (Python 3.10+)، يعمل بخمس مراحل (استطلاع → اكتشاف → زحف → هجوم → إثراء)،
مع محرك V7 لتنسيق الوحدات بـ ThreadPoolExecutor، وتنفيذ مركزي للطلبات يفرض النطاق المصرح به (Scope Enforcement)،
وكشف خارج النطاق (OAST/interactsh) حقيقي مع اختبار ذاتي، وحفظ تدريجي للنتائج لا يضيع ما أنجز عند الانهيار.

> ⚠️ **تنبيه قانوني وأخلاقي**: هذه أداة للاختبار المصرح به فقط (Penetration Testing) على أهداف تملكها أو تملك إذنًا كتابيًا بفحصها. أي استخدام ضد أهداف دون تصريح هو مسؤوليتك وحدك.

</div>

## ✨ المزايا الأساسية

| الميزة | الوصف |
|---|---|
| 🧭 نطاق صارم | كل طلب HTTP يمر عبر `make_request` — أي طلب خارج النطاق يُحجب ويُحصى (`requests_blocked`) |
| 📡 OOB حقيقي | عميل interactsh مدمج (RSA + AES-GCM) مع اختبار ذاتي — عند الفشل يظل الكشف معطلًا بأمانة (لا ثغرات وهمية) |
| 💾 حفظ تدريجي | Snapshot بعد كل مرحلة + استرداد الفحوص اليتيمة عند إعادة التشغيل |
| 🛡️ 27+ وحدة كشف | من SQLi/XSS/SSRF/XXE/SSTI/LFI إلى GraphQL و JWT وتهريب الطلبات وتسميم الذاكرة المؤقتة و DOM XSS |
| 🧠 ثقة كل ثغرة | كل نتيجة تحمل `confidence` (0..1) ودرجة CVSS تقريبية — لا ضجيج أصفر بلا تمييز |
| 🗄️ إدارة مخاطر RBVM | كل ثغرة تُحفظ في جدول `vulnerability` قابل للتتبع (first_seen/last_seen/status) |
| 🌍 موطن عربي | تعليمات وتقارير عربية، وحمولات مخصصة للسياق العربي (Bidi/RTL) |

<div dir="rtl">

## 🚀 التشغيل السريع

### 1) محليًا (بيئة افتراضية)

```bash
git clone https://github.com/Dheya0/scantool.git
cd scantool
python -m venv venv && source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                # ثم عدّل القيم
python run.py                                       # http://127.0.0.1:5003
```

### 2) بـ Docker

```bash
docker compose up --build       # يرفع التطبيق + Redis معًا
```

### 3) قاعدة البيانات (migrations)

```bash
flask --app run.py db upgrade     # ينشئ جداول user/scan/vulnerability
```

</div>

## 🧩 وحدات الكشف (الفئات)

| الفئة | الوحدات |
|---|---|
| الاستطلاع | PortScanning, Fingerprint, WAFDetection, ThreatIntel, AIRecon* |
| الاكتشاف | APIDiscovery, DirectoryBruteforce, InformationDisclosure |
| الزحف | UniversalCrawler, **DeepDiscovery** (robots/sitemap/تعدين JS) |
| الهجوم | SQLiV5, XSSV5, SSRF, XXE, SSTI, LFI, CommandInjection, CSRF, IDOR/AccessControl, BusinessLogic |
| هجوم — جديد V8 | **GraphQL**, **JWT**, **RequestSmuggling**, **CachePoisoning**, **DOMXSS** |
| المراقبة السلبية | SecurityHeaders, CookieSecurity, Https |

\* وحدة AIRecon اختيارية: تُفعَّل بـ `pip install google-generativeai` + `GEMINI_API_KEY`.

## 📡 REST API (مفتاح X-API-Key)

```bash
curl -X POST https://your-host/api/v1/scans \
  -H "X-API-Key: <مفتاحك من الصفحة الشخصية>" \
  -H "Content-Type: application/json" \
  -d '{"target_url": "https://lab.example.com", "options": {"confirmation": true}}'

curl -H "X-API-Key: <مفتاحك>" https://your-host/api/v1/scans/<scan_id>       # الحالة
curl -H "X-API-Key: <مفتاحك>" https://your-host/api/v1/scans/<scan_id>/report  # التقرير
```

<div dir="rtl">

## 🧪 الاختبارات والتكامل المستمر

```bash
pytest tests/ -q
```

يتحقق GitHub Actions (`.github/workflows/ci.yml`) عند كل دفعة/PR من: صحة ترسانة الحمولات
(schema + تكامل الوحدات مع الفئات)، استيراد كل الوحدات، وعمليات JWT الحسابية — على Python 3.10 و3.11.

## 🗺️ خارطة الطريق

- **V8 (منجز):** ترسانة حمولات موسعة + 6 وحدات كشف جديدة + RBVM + Docker/CI/اختبارات
- **التالي:** تقارير SARIF، مختبر دقة ضد Juice Shop/DVWA (قياس FP/FN)، طوابير Celery، PostgreSQL
- **لاحقًا (الذكاء الاصطناعي آخرًا كما هو مخطط):** توليد حمولات تجاوز WAF بالتعلّم، وفرز أولي للنتائج

## 📄 الترخيص

MIT — انظر [LICENSE](LICENSE).

**المؤلف:** Dheya Alhaq — [GitHub](https://github.com/Dheya0)

</div>

---

## English Summary

Flask-based **authorized-use-only** web vulnerability scanner (pentesting tool). 5-phase pipeline
(Recon → Discovery → Crawl → Attack → Enrich), centralized scope-enforced HTTP core, real
interactsh OOB client with self-test, progressive result snapshots and orphan-scan recovery.
27+ detection modules including new V8 ones: **GraphQL, JWT, HTTP Request Smuggling, Web Cache
Poisoning, DOM XSS, Deep Discovery (robots/sitemap/JS mining)**. Every finding carries a
confidence score and an approximate CVSS value, and is persisted to a trackable
`vulnerability` table (RBVM). Ships with Docker, docker-compose, GitHub Actions CI and pytest.

**Legal:** Use only against systems you own or have written authorization to test.
