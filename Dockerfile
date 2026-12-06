# ============================================================
# Ethical Security Scanner — صورة الإنتاج
# python:3.11-slim خفيفة + waitress كخادم إنتاج (بدون امتيازات جذر)
# ============================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_ENV=production \
    FLASK_RUN_HOST=0.0.0.0 \
    FLASK_RUN_PORT=5003 \
    REDIS_URL=redis://redis:6379/0

WORKDIR /app

# التبعيات أولاً لاستفادة طبقة الكاش في Docker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# بقية الكود
COPY . .

# مستخدم غير جذر (الأداة لا تحتاج امتيازات)
RUN useradd --create-home --uid 1001 scanner && \
    mkdir -p /app/instance && chown -R scanner:scanner /app
USER scanner

# wkhtmltopdf اختياري لتصدير PDF — إن لم يتوفر، تعمل بقية الميزات طبيعيًا.
# apt-get update && apt-get install -y --no-install-recommends wkhtmltopdf

EXPOSE 5003

# A TCP healthcheck remains valid when Talisman redirects HTTP to the
# external TLS terminator. End-to-end HTTPS is verified at the reverse proxy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=5 \
    CMD python -c "import socket,sys; s=socket.create_connection(('127.0.0.1',5003), timeout=3); s.close(); sys.exit(0)" || exit 1

CMD ["sh", "-c", "flask --app run.py db upgrade && python run.py"]
