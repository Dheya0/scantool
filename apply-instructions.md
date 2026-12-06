# إصلاح خطأي قاعدة البيانات — حزمة جاهزة للتطبيق والدفع

## ما الذي أُصلح؟

### الخطأ 1: `no such table: user`
التطبيق لم يكن ينشئ جداول قاعدة البيانات إطلاقاً (لا `create_all` ولا أي إرشاد لتنفيذ
الترحيلات)، فأي نسخة جديدة من المستودع تنهار عند أول محاولة تسجيل حساب — وهذا بالضبط
ما حدث عندك في `main_routes.py` عند التحقق من اسم المستخدم `4706`.

### الخطأ 2: `Could not parse SQLAlchemy URL`
`DATABASE_URL=` بقيمة فارغة في `.env` تُمرَّر كسلسلة فارغة إلى
`os.getenv('DATABASE_URL', default)` — لأن المتغير "مضبوط" ولو بقيمة فارغة، فيُعاد
السطر الفارغ بدل القيمة الافتراضية — فتنهار `db.init_app` فور الإقلاع.

## ما الذي تغير؟
- `scanner/__init__.py`:
  - `_resolve_database_uri()`: القيمة الفارغة/البيضاء تُعامل كغير مضبوطة، والرابط
    التالف أو بمحرك غير معروف يسقط إلى SQLite الافتراضية `instance/scanner_app.db`
    مع تحذير واضح بدل انهيار الإقلاع.
  - `_ensure_database_tables()`: إنشاء كل الجداول تلقائياً عند أول تشغيل + ختم
    Alembic برأس سلسلة الترحيلات (يبقى `flask db upgrade` صالحاً بعدها). القاعدة
    المُدارة بـ Alembic لا تُلمس، والسلوك يُعطَّل بـ `AUTO_CREATE_TABLES=0`.
  - أمر جديد: `flask --app run init-db` للتهيئة اليدوية.
- `.env.example` و `README.md`: توثيق السلوك الجديد.

## الطريقة 1 — تطبيق الرقعة (موصى بها)
من مجلد المشروع على جهازك (`C:\Users\dheya\scantool`):

```
git checkout main
git pull origin main
git am 0001-db-fix.patch
git push origin main
```

إن رفض `git am` التطبيق (بسبب اختلاف نهايات الأسطر CRLF مثلاً) فاستخدم الطريقة 2.

## الطريقة 2 — نسخ الملفات يدوياً (الأضمن)
1. انسخ `scanner\__init__.py` فوق الموجود في `C:\Users\dheya\scantool\scanner\`
2. انسخ `.env.example` و `README.md` فوق الموجودَين في `C:\Users\dheya\scantool\`
3. ثم:

```
git add scanner/__init__.py .env.example README.md
git commit -m "[إصلاح قاعدة البيانات] حل خطأي الإقلاع: no such table: user + Could not parse SQLAlchemy URL"
git push origin main
```

## بعد التطبيق — على جهازك
```
python run.py
```
- عند أول تشغيل تُنشأ الجداول تلقائياً في `instance\scanner_app.db`
- ثم افتح http://127.0.0.1:5003/register وسجّل حسابك — سيعمل
- لا حاجة لأي أوامر ترحيل. (اختياري: `flask --app run init-db`)
- قيمة `DATABASE_URL=` الفارغة في `.env` أصبحت غير مضرة بعد الإصلاح، لكن يفضَّل
  حذف السطر أو تعليقه بـ `#`
- إن واجهت مشكلة غريبة، احذف ملف `instance\scanner_app.db` القديم وأعد التشغيل

## نتيجة الاختبارات (قبل التغليف)
- 7/7 سيناريوهات: `DATABASE_URL` فارغ / غير مضبوط / تالف / بمحرك غير موجود /
  رابط صريح / تعطيل الإنشاء التلقائي / استعلام التسجيل نفسه الوارد في التقرير
- 18/18 اختبار pytest (في بيئة الرقعة النهائية: origin/main + الملفات الثلاثة)
- إقلاع فعلي للخادم من قاعدة نظيفة + `GET /register` → HTTP 200 + إنشاء مستخدم
- بصمات git للمحتوى المُغلَّف مطابقة تماماً للمحتوى المُختبَر:
  `scanner/__init__.py` = `af7d0551` — `.env.example` = `04f33d4b` — `README.md` = `a3466a5b`
