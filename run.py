# /run.py
import pkgutil

# خدعة لإصلاح توافق Python 3.12 مع المكتبات القديمة
if not hasattr(pkgutil, 'ImpImporter'):
    pkgutil.ImpImporter = None

import os
import logging
import signal
import sys
from scanner import create_app

# --- تهيئة التطبيق ---
# Preserve the deployment-provided Redis endpoint (Docker/managed Redis).
# Only use localhost for an explicitly local development environment.
if not os.getenv("REDIS_URL"):
    os.environ["REDIS_URL"] = "redis://localhost:6379/0"
app = create_app()

# --- قسم التشغيل الرئيسي ---
if __name__ == '__main__':
    # تهيئة المسجل (Logger) بشكل موحد لجميع أجزاء النظام
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] in %(module)s: %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler("scanner_app.log")  # حفظ السجلات في ملف للمراجعة
        ]
    )


    # دالة للتعامل مع إغلاق السيرفر (CTRL+C) بشكل نظيف
    def graceful_exit(sig, frame):
        logging.info("\n--- Shutting down Ethical Security Scanner... ---")
        # هنا يمكننا إضافة كود إضافي لإغلاق أي عمليات Selenium معلقة إذا لزم الأمر
        sys.exit(0)


    signal.signal(signal.SIGINT, graceful_exit)

    # محاولة استخدام خادم Waitress للإنتاج
    try:
        from waitress import serve

        is_production = os.getenv('FLASK_ENV') == 'production'
    except ImportError:
        serve = None
        is_production = False

    host = os.getenv('FLASK_RUN_HOST', '127.0.0.1')
    port = int(os.getenv('FLASK_RUN_PORT', 5003))

    if serve and is_production:
        logging.info(f"--- Starting Production Server (Waitress) on http://{host}:{port} ---")
        # ضبط عدد الـ threads في waitress للتعامل مع طلبات الـ API والتحكم
        serve(app, host=host, port=port, threads=6)
    else:
        if not serve:
            logging.warning("Waitress not found. Using Flask development server.")

        logging.info(f"--- Starting Development Server on http://{host}:{port} ---")
        # تفعيل debug=True مهم جداً أثناء التطوير لمشاهدة الأخطاء
        # تم تعطيل use_reloader=False أحياناً لمنع تشغيل خيطين من المحرك عند البدء
        app.run(host=host, port=port, debug=True, use_reloader=False)
