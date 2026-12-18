// static/js/register.js

const t = (key, fallback) => {
    const translator = window.AEGIS_I18N && window.AEGIS_I18N.t;
    if (typeof translator !== 'function') return fallback;
    const value = translator(key);
    return value === key || value == null ? fallback : value;
};

class PasswordStrengthValidator {
    constructor(passwordInputId, progressContainerId, reqsConfig) {
        // --- 1. تخزين عناصر DOM ---
        this.passwordInput = document.getElementById(passwordInputId);
        this.progressBar = document.querySelector(`#${progressContainerId} .progress-bar`);
        this.reqs = reqsConfig;
        this.strengthLabel = document.getElementById('password-strength-label');

        // التحقق من وجود جميع العناصر الضرورية
        if (!this.passwordInput || !this.progressBar || !this.areReqsValid()) {
            console.error("Password validator: لم يتم العثور على واحد أو أكثر من العناصر المطلوبة.");
            return;
        }

        // ربط 'this' بمعالجات الأحداث
        this.validate = this.validate.bind(this);

        this.init();
    }

    // التحقق من أن عناصر متطلبات كلمة المرور موجودة
    areReqsValid() {
        for (const key in this.reqs) {
            this.reqs[key].el = document.getElementById(this.reqs[key].id);
            if (!this.reqs[key].el) return false;
        }
        return true;
    }

    // --- 2. تهيئة معالجات الأحداث ---
    init() {
        this.passwordInput.addEventListener('input', this.validate);
    }

    // --- 3. الوظائف المساعدة ---
    // تحديث حالة متطلب واحد (أيقونة، لون، نص)
    _updateRequirement(req, isValid) {
        req.el.classList.toggle('text-success', isValid);
        req.el.classList.toggle('text-muted', !isValid);
        // استخدام innerText لمنع أي مشاكل XSS محتملة
        req.el.innerText = req.label; 
        if(isValid) {
            // إضافة أيقونة التحقق
            const icon = document.createElement('i');
            icon.className = 'bi bi-check-circle-fill me-1';
            req.el.prepend(icon);
        }
    }

    // --- 4. منطق التحقق الأساسي ---
    validate() {
        const value = this.passwordInput.value;
        let score = 0;

        // التحقق من كل متطلب
        for (const key in this.reqs) {
            const req = this.reqs[key];
            const isValid = req.re.test(value);
            this._updateRequirement(req, isValid);
            if (isValid) {
                score++;
            }
        }

        // تحديث شريط التقدم بناءً على النتيجة
        const strength = (score / Object.keys(this.reqs).length) * 100;
        this.progressBar.style.width = `${strength}%`;
        this.progressBar.setAttribute('aria-valuenow', String(Math.round(strength)));
        if (this.strengthLabel) {
            this.strengthLabel.textContent = strength === 100 ? t('pw.strength.strong', 'Strong') : strength >= 60 ? t('pw.strength.medium', 'Medium') : t('pw.strength.weak', 'Weak');
        }
        
        // تغيير لون شريط التقدم
        this.progressBar.className = 'progress-bar'; // إعادة تعيين الفئات
        if (strength < 50) {
            this.progressBar.classList.add('bg-danger');
        } else if (strength < 100) {
            this.progressBar.classList.add('bg-warning');
        } else {
            this.progressBar.classList.add('bg-success');
        }
    }
}

// --- 5. التنفيذ ---
document.addEventListener('DOMContentLoaded', () => {
    // إعداد المتطلبات هنا
    const requirementsConfig = {
        length: { id: 'req-length', re: /.{8,}/, label: t('pw.rule.length', 'At least 8 characters') },
        upper:  { id: 'req-upper', re: /[A-Z]/, label: t('pw.rule.upper', 'One uppercase letter') },
        lower:  { id: 'req-lower', re: /[a-z]/, label: t('pw.rule.lower', 'One lowercase letter') },
        number: { id: 'req-number', re: /[0-9]/, label: t('pw.rule.digit', 'At least one digit') },
        special:{ id: 'req-special', re: /[\W_]/, label: t('pw.rule.symbol', 'One special character') }
    };
    
    // إنشاء نسخة جديدة من الكلاس
    new PasswordStrengthValidator('password-input', 'password-strength-progress', requirementsConfig);
});