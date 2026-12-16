<div dir="rtl">

# 🔐 الماسح الأمني الأخلاقي — Ethical Security Scanner

**منصة لفحص أمن تطبيقات الويب المصرّح به، مع أدلة قابلة للمراجعة وضوابط نطاق وتنفيذ معزول.**

منصة Flask (Python 3.11+) تعمل بمراحل الاستطلاع والاكتشاف والزحف والاختبار والإثراء. تستقبل خدمة الويب مهام الفحص وتضعها في Redis/RQ، بينما ينفذها عامل مستقل. تُشفّر إعدادات الفحص الحساسة قبل تخزينها في Redis، وتُطبق سياسة نطاق على اتصالات الهدف عبر HTTP وaiohttp والمقابس التي جرى ربطها بها.

> ⚠️ **تنبيه قانوني وأخلاقي**: هذه أداة للاختبار المصرح به فقط (Penetration Testing) على أهداف تملكها أو تملك إذنًا كتابيًا بفحصها. أي استخدام ضد أهداف دون تصريح هو مسؤوليتك وحدك.

</div>

## ✨ المزايا الأساسية

| الميزة | الوصف |
|---|---|
| 🧭 سياسة اتصال موحدة | سياسة host/IP/port مع DNS validation وIP pinning في مسارات HTTP وaiohttp والمقابس المدعومة، مع عدّاد للطلبات المحجوبة |
| 📡 OOB حقيقي | عميل interactsh مدمج (RSA + AES-GCM) مع اختبار ذاتي — عند الفشل يظل الكشف معطلًا بأمانة (لا ثغرات وهمية) |
| ⚙️ تنفيذ دائم | خدمة ويب مستقلة عن RQ workers، مع إيقاف تعاوني ومصالحة حالات المهام اليتيمة |
| ⏱️ ميزانية لكل فحص | افتراضيًا 2,000 عملية و60 دقيقة؛ حدّ المشغّل الأعلى 5,000 عملية و90 دقيقة، مع تقليص المهلات تلقائيًا |
| 🚦 تحكم موزع في المعدل | Token Bucket ذري في Redis لكل مستخدم وهدف وفحص؛ افتراضيًا 5 اتصالات/ثانية، وحد أعلى للمشغّل 20/ثانية |
| 📦 حدود التشغيل | قيود CPU/Memory/PIDs مستقلة لخدمات Web وWorker وPostgreSQL وRedis في Docker Compose |
| 🛡️ 27+ وحدة كشف | من SQLi/XSS/SSRF/XXE/SSTI/LFI إلى GraphQL و JWT وتهريب الطلبات وتسميم الذاكرة المؤقتة و DOM XSS |
| 🧩 بصمة تقنية متعددة الإشارات | مؤشرات للغات وبيئات PHP وPython وJava و.NET وNode.js وRuby وGo وRust وElixir وKotlin وScala، مع أطر الواجهة الأمامية وCMS والخوادم والبوابات الطرفية |
| 🗺️ خريطة واجهات التطبيق | جرد AsyncAPI 2/3 وWSDL وWADL، استخراج قنوات الرسائل وعمليات SOAP وREST، وبناء خطة توجيه استشارية لوحدات الفحص |
| 🧠 ذاكرة الموقع والتعلّم بين الفحوص | ملف مستقل لكل مستخدم ونطاق تفويض، رسم علاقات للمضيفين والمنافذ والمسارات وواجهات API والنماذج والتقنيات والبروتوكولات وGraphQL والهوية وسير العمل والنتائج، مع مقارنة بنيوية وإعادة جدولة الاختبارات المنتهية صلاحيتها |
| 🧭 فحص تفاضلي واعٍ بالتغيّر | يعيد الاكتشاف في كل فحص؛ يعيد استخدام نتيجة وحدة مكتملة فقط إذا ظلت بصمة السطح ثابتة والذاكرة ضمن TTL، ولا يخزّن نتائج الوحدات الحساسة للهوية أو منطق الأعمال أو التزامن |
| 🧾 عقود API آمنة | تحليل WSDL 1.1/2.0 وWADL وأجسام JSON/XML، مع رفض المراجع الخارجية وتنقيح أمثلة الحقول الحساسة |
| 🔌 جرد البروتوكولات | REST/JSON وGraphQL وgRPC وgRPC-Web وSSE وWebSocket وSOAP وXML-RPC وJSON-RPC، مع جرد إطارات gRPC وأعلام الضغط وحقول trailers دون فك Protobuf أو حفظ محتوى الرسائل |
| 🎨 تغطية الأصول | استخراج مراجع CSS والأصول من النطاق المصرح به، وفهم أنواع MIME ذات JSON المخصص وملفات النص متعددة الترميزات |
| 🧠 ثقة كل ثغرة | كل نتيجة تحمل `confidence` (0..1) ودرجة CVSS تقريبية — لا ضجيج أصفر بلا تمييز |
| 🗄️ إدارة مخاطر RBVM | كل ثغرة تُحفظ في جدول `vulnerability` قابل للتتبع (first_seen/last_seen/status) |
| 🔐 حماية بيانات المهام | إعدادات الحسابات تُشفّر باستخدام Fernet قبل وضعها في Redis، ولا تمر كلمات المرور ضمن معاملات RQ |
| 🪲 هوية خنفشارية SCARAB OPS | طبقة `scarab-ops.css`: قزحية زمردي←سماوي←ذهبي، شفق دوّار مع حبيبات فيلمية، إطارات HUD على البطاقات، ولوحة أوامر عالمية `Ctrl+K` |

### 🪲 الهوية الخنفشارية ولوحة الأوامر (SCARAB OPS — 2026.12)

الجيل البصري الجديد للمنصة فوق طبقة SENTINEL، مستوحى من لمعان غمد الجُعل:

- **شفق قزحي دوّار**: خلفية `conic-gradient` تدور ببطء فوق قماش أوبسيديان، مع حبيبات فيلمية خفيفة (`feTurbulence`) — تُعطّل تلقائيًا عند تفضيل تقليل الحركة.
- **إطارات HUD**: زوايا فوسفورية (زمردي بادئ · ذهبي خاتم) على البطاقات المحورية — لوحة الفحص، آخر الفحوصات، تقدم الفحص، إحصاءاته، بطاقات التقرير، وصفحة الدخول — تتوسع عند التمرير.
- **أزرار قزحية**: التدرج `#33ffc2 → #5ad9ff → #ffc857` مع لمعان متحرك يمر عبر الزر، وشعار جُعل جديد داخل الدرع.
- **لوحة أوامر عالمية**: `Ctrl+K` (أو `⌘K` أو الزر العائم) — بحث غامض عن أي صفحة أو إجراء، تنقّل بالأسهم، تنفيذ بـ Enter، مع دعم كامل لقارئات الشاشة (combobox/listbox وحصر التركيز واستعادته).

| الاختصار | الإجراء |
|---|---|
| `Ctrl+K` / `⌘K` | فتح/إغلاق لوحة الأوامر |
| `Alt+D` | لوحة الفحص |
| `Alt+M` | خرائط المواقع |
| `Alt+T` | تبديل المظهر داكن/فاتح |

كما صُحّح اسم الملف `verify_2fa.js` (كان `verfiy_2fa.js`) ووحّدت إصدارات التخزين المؤقت للأصول الثابتة على `20261216-scarab1`.

<div dir="rtl">

## 🚀 التشغيل السريع

### 1) محليًا (بيئة افتراضية)

المحرك الآن يعتمد على عامل RQ منفصل؛ تشغيل الويب وحده لا ينفذ الفحوص. تحتاج Redis، ومفتاح Fernet صالحًا، وتشغّل العامل في نافذة طرفية أخرى.

```bash
git clone https://github.com/Dheya0/scantool.git
cd scantool
python -m venv venv && source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# عدّل REDIS_URL وFLASK_SECRET_KEY وSCANNER_JOB_ENCRYPTION_KEY
python run.py
```

في نافذة ثانية:

```bash
# Linux/macOS:
SCANNER_ROLE=worker rq worker --url "$REDIS_URL" scans

# Windows PowerShell:
$env:SCANNER_ROLE = "worker"
rq worker --url $env:REDIS_URL scans
```

توليد المفاتيح المطلوبة:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

### 2) بـ Docker

انسخ `.env.example` إلى `.env`، ثم عيّن قيمًا حقيقية لـ `FLASK_SECRET_KEY` و`POSTGRES_PASSWORD` و`REDIS_PASSWORD` و`SCANNER_JOB_ENCRYPTION_KEY`.

```bash
docker compose up --build
```

يرفع هذا الإعداد خدمة الويب، وعامل RQ منفصلًا، وPostgreSQL، وRedis مع تخزين دائم. يرتبط منفذ الويب بـ `127.0.0.1:5003` فقط، ولا تُعرض خدمة Redis أو قاعدة البيانات على منافذ عامة.

**إعداد HTTPS الإنتاجي:** القيمة الافتراضية هي `SCANNER_FORCE_HTTPS=1` و`SCANNER_TRUST_PROXY=1`. ضع Reverse Proxy موثوقًا على المضيف (مثل Nginx) وأنهِ TLS عنده؛ يمرر Nginx ترويسات `X-Forwarded-Proto` و`X-Forwarded-Host` و`X-Forwarded-For` إلى `127.0.0.1:5003`. التطبيق يثق بقفزة Proxy واحدة فقط. لا تعرض المنفذ 5003 مباشرة للإنترنت.

مثال Nginx مختصر بعد تثبيت شهادة TLS:

```nginx
server {
    listen 443 ssl;
    server_name scanner.example.com;

    ssl_certificate     /etc/letsencrypt/live/scanner.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/scanner.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:5003;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

للتجربة المحلية المعزولة من دون Reverse Proxy، اضبط في `.env` `SCANNER_FORCE_HTTPS=0` و`SCANNER_TRUST_PROXY=0` قبل التشغيل. لا تستخدم هذا الوضع على نشر مكشوف للإنترنت.

### ضوابط الزحف الديناميكي والمتصفح

صورة الإنتاج تثبت Chromium وChromeDriver متطابقين من مستودع Debian، وتستخدم Selenium WebDriver الرسمي دون تنزيل Driver وقت الفحص. عند تفعيل التحليل الديناميكي أو تسجيل الدخول الآلي، ينشئ العامل بروكسي HTTP/CONNECT محليًا خاصًا بالفحص على `127.0.0.1`. يمرر طلبات HTTP عبر ناقل Requests المثبت على عنوان IP الذي تحقق منه `NetworkScopePolicy`، ويتحقق من اسم المضيف والمنفذ قبل فتح كل نفق HTTPS CONNECT ثم يتصل بعنوان IP الرقمي المعتمد. تُزال قائمة تجاوز loopback الافتراضية في Chromium، وتُعطّل QUIC وUDP غير الممرر عبر البروكسي، وتُمنع عمليات DNS المباشرة للوجهات داخل المتصفح.

وجهات المتصفح خارج النطاق أو على منافذ غير مصرح بها تُرفض. لا يدعم البروكسي ترقيات WebSocket حاليًا. نفق HTTPS يفرض النطاق على مستوى المضيف والمنفذ وIP؛ لا يرى مسارات HTTP الفردية داخل TLS. هذا حاجز على مستوى التطبيق للمتصفح، وليس بديلًا عن جدار شبكة مستقل يمنع خروج الحاوية عند تجاوز التطبيق.



### 3) قاعدة البيانات (migrations)

```bash
flask --app run.py db upgrade
```

استخدم PostgreSQL في النشر متعدد العمليات. SQLite مناسبة للتجارب المحلية أحادية العملية فقط.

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

## 🧠 ذاكرة المواقع وخريطة التطبيق

بعد كل فحص مكتمل، ينشئ المحرك ملف Site Profile خاصًا بمالك الفحص وبصمة النطاق المصرّح به. تُبنى الخريطة من بيانات الاستطلاع والزحف وعقود API ومراقبة المتصفح، وتظهر العناصر كعقد مترابطة: الموقع، المضيفون، المنافذ التي جرى فحصها بتفويض صريح، مجموعات المسارات، نقاط REST وWebSocket، النماذج، عقود API، أنواع وحقول GraphQL، قنوات الرسائل، مزودو الهوية، التقنيات، سير العمل، والنتائج الأمنية.

توجد مكتبة الخرائط داخل التطبيق عبر **خرائط المواقع**، وتعرض صفحة الخريطة رسمًا تفاعليًا قابلًا للبحث والتصفية والتكبير والتحريك. كما تتوفر واجهات API التالية بعد المصادقة بمفتاح الحساب:

```http
GET /api/v1/sites
GET /api/v1/sites/<profile_id>/map
```

### كيف تعمل الذاكرة بين الفحوص

1. يُحمّل المحرك ملف الموقع الخاص بالمستخدم ونطاق التفويض الحالي فقط.
2. يعيد اكتشاف السطح الحالي ويحسب بصمة بنيوية من المسارات والنماذج والحقول والتقنيات والبروتوكولات والعلاقات.
3. إذا تغيّر السطح، أو انتهت صلاحية الاختبارات، أو كانت نتيجة الوحدة السابقة جزئية/فاشلة، تُجدول الوحدة للاختبار مرة أخرى.
4. إذا بقي السطح مطابقًا وكانت الوحدة قد اكتملت مؤخرًا في النمط التكيفي، تُسجّل كـ `cached` دون إعادة إرسال الاختبار نفسه.
5. تُستثنى وحدات التحكم بالوصول ومنطق الأعمال والتزامن وCSRF وJWT وغيرها من الاختبارات الحساسة للحالة أو الهوية من التخزين المؤقت.

مدة إعادة التحقق الافتراضية 24 ساعة، ويمكن تغييرها في نموذج الفحص من ساعة إلى 168 ساعة. يمكن أيضًا تفعيل **تجاوز ذاكرة الموقع وتنفيذ فحص كامل** في أي وقت. عند استخدام بيانات اعتماد أو كوكيز يقدّمها المشغّل، يتجاوز المحرك إعادة استخدام الاختبارات تلقائيًا.

### حدود الذاكرة والخصوصية

الذاكرة تحفظ أسماء الأصول والحقول والأنواع والعلاقات وبصمات الأدلة وحالات الوحدات ومواعيد إعادة التحقق. لا تحفظ حمولات الاختبار أو أجسام الطلبات أو قيم query parameters أو كلمات المرور أو الكوكيز أو ترويسات التفويض أو أجسام الاستجابة. يتم تمثيل مزود الهوية خارج النطاق كاعتمادية مكتشفة فقط؛ لا يتم الاتصال به لمجرد ظهوره في الخريطة.

الفحص الفاشل أو الموقوف لا يستبدل آخر خريطة موثوقة. كما أن غياب نتيجة من فحص لاحق لا يعني تلقائيًا أن الثغرة أُصلحت؛ تبقى النتيجة التاريخية ظاهرة بحالة **لم يُعد اختبارها** حتى يوجد تحقق إيجابي مناسب.

البصمة البنيوية لا تستطيع اكتشاف كل تغيير داخل منطق الأعمال أو الشيفرة التي لا تغيّر السطح المرصود. لذلك فالـ TTL وإمكانية فرض الفحص الكامل جزء أساسي من التصميم، وليست ضمانًا بأن كل تغيير داخلي سيُكتشف فورًا.

## 📡 REST API (مفتاح X-API-Key)

```bash
curl -X POST https://your-host/api/v1/scans \
  -H "X-API-Key: <API-Key>" \
  -H "Content-Type: application/json" \
  -d '{"target_url":"https://authorized-lab.example","options":{"authorization":true,"modules":["UniversalCrawlerModule","SQLInjectionModuleV5"]}}'

curl -H "X-API-Key: <API-Key>" https://your-host/api/v1/scans/<scan_id>           # الحالة
curl -X POST -H "X-API-Key: <API-Key>" https://your-host/api/v1/scans/<scan_id>/abort # الإيقاف
curl -H "X-API-Key: <API-Key>" https://your-host/api/v1/scans/<scan_id>/report    # التقرير
```

يجب أن يكون `options.authorization=true` تأكيدًا صريحًا بأن الهدف مملوك لك أو أن لديك إذنًا كتابيًا بفحصه. لا تستنتج الأداة التفويض من وجود API Key.

<div dir="rtl">

## 📄 التقارير والحفظ والتصدير

كل فحص مرتبط بحساب مالكه، وتُحفظ نتيجته في سجل الفحوصات بعد التسوية بين حالة قاعدة البيانات وطابور التنفيذ. صفحة النتائج تعرض الحالة النهائية بوضوح: مكتمل، متوقف، أو انتهى بخطأ؛ ولا يُعامل التقرير الجزئي على أنه فحص مكتمل.

تتوفر المخرجات التالية من صفحة النتائج:

- **HTML:** قراءة النتائج داخل التطبيق، مع ملخص المخاطر، النتائج الفنية، الأدلة المتاحة، التوصيات، خريطة التطبيق، وحالة التغطية.
- **PDF:** نسخة عربية أو إنجليزية من التقرير.
- **JSON:** بيانات منظمة قابلة للمعالجة آليًا وفق مخطط تصدير ذي إصدار.
- **CSV:** جدول للنتائج يمكن فتحه في Excel أو استيراده إلى أدوات إدارة المخاطر.

### حدود التصدير الآمن

- لا يسمح مسار التصدير بتنزيل تقرير مستخدم آخر؛ تُراجع ملكية الفحص قبل إنشاء الملف.
- لا يُتاح التصدير قبل أن تصبح المهمة في حالة نهائية.
- JSON وCSV يستخدمان قائمة حقول مسموح بها، ولا ينسخان أجسام الطلبات أو الاستجابات أو قيم الحمولات أو ملفات الارتباط أو رموز الجلسات.
- عناوين الأدلة في التصدير تُختزل إلى أصل الموقع (scheme/host/port)، وتُحذف بيانات الاعتماد والمسارات وسلاسل الاستعلام.
- تُنقّح مؤشرات الأسرار الشائعة والرموز المميزة من النصوص الحرة، وتُعالج خلايا CSV لمنع تفسيرها كصيغ spreadsheet.
- قد يحذف التصدير بعض التفاصيل الدقيقة عمدًا لحماية البيانات؛ لذلك يبقى التقرير الداخلي هو المرجع الأوسع للأدلة، ويجب مراجعة البيانات قبل مشاركتها خارج فريق التقييم.

## 🧭 سياسة الفروع والإصدار

- `main` هو فرع الإصدار والصيانة الوحيد.
- تستخدم فروع قصيرة العمر عند الحاجة إلى مراجعة تغيير عبر Pull Request، ثم تُدمج إلى `main` بعد نجاح فحوص CI وتُحذف.
- لا تُنشأ فروع دائمة موازية مثل `release/*` أو `integration` أو فروع ميزات دائمة.
- ملف `render.yaml` في جذر المستودع هو مخطط Render المعتمد؛ إعداد العرض المؤقت يتبع `main`. يجب إعداد أسرار النشر ومراجعة إعدادات بيئة العرض قبل مزامنة Blueprint.

## 🧪 الاختبارات والتكامل المستمر

```bash
pytest tests/ -q
```

يتحقق GitHub Actions (`.github/workflows/ci.yml`) من Compile، واختبارات النطاق وDNS pinning والزاحف ودورة حياة الإيقاف وتشفير إعدادات الطابور، واستيراد الوحدات وملف الحمولات ودوال JWT، ثم ينفذ فحص Application Factory.

## 🗺️ خارطة الطريق

- **V8 (منجز):** ترسانة حمولات موسعة + 6 وحدات كشف جديدة + RBVM + Docker/CI/اختبارات
- **Commercial hardening:** استمرار اختبارات التكامل الفعلية للعامل وRedis/PostgreSQL، عزل الشبكة على مستوى الحاوية/الجدار الناري، ومصفوفة التغطية ودقة الكشف
- **لاحقًا (الذكاء الاصطناعي آخرًا كما هو مخطط):** توليد حمولات تجاوز WAF بالتعلّم، وفرز أولي للنتائج

## 📄 الترخيص

MIT — انظر [LICENSE](LICENSE).

**المؤلف:** Dheya Alhaq — [GitHub](https://github.com/Dheya0)

</div>

---

## English Summary

Flask-based **authorized-use-only** web vulnerability scanner (pentesting tool). 5-phase pipeline
(Recon → Discovery → Crawl → Attack → Enrich), centralized scope-enforced HTTP core, DNS/IP pinning,
Redis token-bucket rate limits per tenant/target/scan, per-scan network and wall-clock budgets, real
interactsh OOB client with self-test, progressive result snapshots and orphan-scan recovery.
27+ detection modules including new V8 ones: **GraphQL, JWT, HTTP Request Smuggling, Web Cache
Poisoning, DOM XSS, Deep Discovery (robots/sitemap/JS mining)**. Every finding carries a
confidence score and an approximate CVSS value, and is persisted to a trackable
`vulnerability` table (RBVM). Ships with Docker Compose, an RQ worker process, encrypted scan-job options, PostgreSQL/Redis, per-scan network and wall-clock budgets, container resource ceilings, GitHub Actions CI and pytest.

**SCARAB OPS visual identity (2026.12):** iridescent scarab-carapace palette (emerald→cyan→gold),
rotating aurora canvas with film grain, HUD corner frames on core cards, sheen-swept iridescent
buttons, a new scarab-in-shield emblem, and a global Ctrl+K command palette (fuzzy search, full
ARIA combobox/listbox semantics, focus trap) with Alt+D / Alt+M / Alt+T shortcuts.

**Legal:** Use only against systems you own or have written authorization to test.


## تغطية المنصات والبروتوكولات وحدود الاستدلال

تعمل طبقة الاكتشاف على مستوى HTTP وHTML وJavaScript وCSS وJSON وXML ومواصفات API، لذلك لا تعتمد اختبارات الإدخال على لغة خادم واحدة. تستخدم بصمة التقنية عدة مؤشرات مستقلة (الرؤوس، أسماء الكوكيز، علامات الإطار، ومسارات الأصول) وتعرض درجة ثقة بدلاً من الادعاء بأن إشارة واحدة تثبت لغة الخادم.

- **بيئات التشغيل والأطر:** مؤشرات شائعة لـ PHP/Laravel/Symfony، Python/Django/FastAPI/Werkzeug/Uvicorn، Java/Servlet/Spring/Tomcat/Jetty/Quarkus/Ktor، ASP.NET/.NET/Kestrel، Node.js/Express/Next/Nuxt/Fastify/NestJS، Ruby/Rails/Puma، Go، Rust، Elixir/Phoenix، وKotlin/Scala.
- **الواجهة الأمامية وCMS:** React وVue وAngular وSvelte وAstro وEmber وAlpine وjQuery وVite؛ وWordPress وDrupal وJoomla وMagento.
- **واجهات وبروتوكولات:** اكتشاف API قائم على OpenAPI/Swagger وGraphQL، مع جرد الاستجابات/التدفقات التي تشير إلى gRPC وgRPC-Web وServer-Sent Events وWebSocket وSOAP وXML-RPC وJSON-RPC. يُرصد WebSocket handshake وعداد رسائل SSE دون تخزين الإطارات أو بيانات الأحداث.
- **الأصول والترميز:** تتبع مراجع CSS والأصول داخل النطاق فقط، والاعتماد على charset المستجيب بدلاً من افتراض UTF-8 عند استخدام aiohttp.

**حدود مهمة:** لا يمكن ضمان معرفة لغة الخادم عندما تُخفى البصمات خلف reverse proxy أو CDN أو عندما تكون التطبيقات مخصصة/مجمعة/مموهة. كما أن جرد بروتوكول مثل gRPC أو WebSocket لا يعني أن كل دلالات التطبيق قد اختُبرت. تتطلب اختبارات الصلاحيات بين الأدوار، والتدفقات المسجلة الدخول، ورسائل البروتوكولات الثنائية، والتطبيقات الأصلية أو بروتوكولات مثل MQTT/Kafka/WebRTC موصلات أو سيناريوهات مصرحاً بها مستقلة. يبقى الوضع الافتراضي رصدياً، ولا تُنفّذ عمليات تغيّر حالة التطبيق لمجرد اكتشافها.
