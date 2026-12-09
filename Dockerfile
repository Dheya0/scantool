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
    REDIS_URL=redis://redis:6379/0 \
    CHROME_BIN=/usr/bin/chromium \
    CHROMEDRIVER_PATH=/usr/bin/chromedriver

WORKDIR /app

# Install a matched Chromium/ChromeDriver pair; Selenium does not download
# browser binaries at scan time in the production image.
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium chromium-driver fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# التبعيات أولاً لاستفادة طبقة الكاش في Docker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# بقية الكود
COPY . .

# Fail the image build if any dynamically loaded module is not valid on
# the actual production interpreter (Python 3.11).
RUN python -m compileall -q scanner run.py && \
    chromium --version && chromedriver --version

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
    CMD python -c "import os,socket,sys; p=int(os.getenv('PORT') or os.getenv('FLASK_RUN_PORT','5003')); s=socket.create_connection(('127.0.0.1',p), timeout=3); s.close(); sys.exit(0)" || exit 1

CMD ["sh", "-c", "flask --app run.py db upgrade && python run.py"]
