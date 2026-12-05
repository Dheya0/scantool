# Security Policy | سياسة الأمن

## Supported Versions | الإصدارات المدعومة

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_flag: |

## Reporting a Vulnerability | الإبلاغ عن ثغرة

- الرجاء الإبلاغ عبر GitHub Security Advisories (تبويب Security في المستودع) أو
  عبر البريد المدرج في ملف pyproject.
- زمن الاستجابة المستهدف: 72 ساعة، وتصنيف الخطورة خلال 7 أيام.
- لا تفتح Issue عاماً لثغرة أمنية قبل تنسيقها.

## Deployment hygiene

- لا ترفع `.env` أو `instance/` أبداً (مغطاة في `.gitignore`).
- غيّر `FLASK_SECRET_KEY` وفعّل HTTPS في الإنتاج (`FLASK_ENV=production`).
- اجعل `SCANNER_ALLOW_INTERNAL_TARGETS` فارغاً/صفراً دائماً خارج المختبرات المعزولة.
