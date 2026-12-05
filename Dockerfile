# Ethical Security Scanner — production image
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FLASK_ENV=production

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5003

# فحوص تعمل بخيوط داخل العملية — عامل واحد بعدة خيوط
CMD ["waitress-serve", "--host=0.0.0.0", "--port=5003", "--threads=8", "run:app"]
