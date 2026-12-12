// static/js/setup_2fa.js

class TwoFactorSetup {
    constructor(formId, otpInputId, copyButtonId, secretInputId) {
        // --- 1. DOM Element Caching ---
        this.form = document.getElementById(formId);
        this.otpInput = document.getElementById(otpInputId);
        this.copyButton = document.getElementById(copyButtonId);
        this.secretInput = document.getElementById(secretInputId);

        if (!this.form || !this.otpInput || !this.copyButton || !this.secretInput) {
            console.warn("2FA setup script: One or more required elements were not found.");
            return;
        }

        // Bind 'this' to event handlers
        this.handleOtpInput = this.handleOtpInput.bind(this);
        this.handleOtpPaste = this.handleOtpPaste.bind(this);
        this.copySecretKey = this.copySecretKey.bind(this);

        this.init();
    }

    // --- 2. Initialize Event Listeners ---
    init() {
        this.otpInput.addEventListener('input', this.handleOtpInput);
        this.otpInput.addEventListener('paste', this.handleOtpPaste);
        this.copyButton.addEventListener('click', this.copySecretKey);
    }

    // --- 3. Event Handlers ---
    handleOtpInput() {
        // Sanitize input: allow only digits and limit to 6 characters
        this.otpInput.value = this.otpInput.value.replace(/\D/g, '').substring(0, 6);

        if (this.otpInput.value.length === 6) {
            this.submitForm();
        }
    }

    handleOtpPaste(event) {
        // Allow paste event to execute, then immediately process the input
        setTimeout(this.handleOtpInput, 0);
    }

    async copySecretKey() {
        if (!navigator.clipboard) {
            alert("Clipboard API not available. Please copy the key manually.");
            this.secretInput.select();
            return;
        }

        try {
            await navigator.clipboard.writeText(this.secretInput.value);
            this.showCopyFeedback();
        } catch (err) {
            console.error('Failed to copy secret key:', err);
            alert('فشل نسخ المفتاح. حاول مرة أخرى أو قم بالنسخ يدويًا.');
        }
    }

    // --- 4. Helper Methods ---
    submitForm() {
        // [IMPROVEMENT] Disable the form briefly to prevent double submission
        if (this.form.dataset.submitting) return;

        this.form.dataset.submitting = 'true';
        HTMLFormElement.prototype.requestSubmit.call(this.form);
    }
    
    showCopyFeedback() {
        const originalContent = this.copyButton.innerHTML;
        const originalTitle = this.copyButton.title;
        
        this.copyButton.innerHTML = '<i class="bi bi-clipboard-check-fill text-success"></i>';
        this.copyButton.title = "تم النسخ!";
        this.copyButton.classList.add('btn-success');
        this.copyButton.classList.remove('btn-outline-secondary');
        
        setTimeout(() => {
            this.copyButton.innerHTML = originalContent;
            this.copyButton.title = originalTitle;
            this.copyButton.classList.remove('btn-success');
            this.copyButton.classList.add('btn-outline-secondary');
        }, 2000);
    }
}

// --- Main Execution ---
document.addEventListener('DOMContentLoaded', () => {
    new TwoFactorSetup('setup-2fa-form', 'otp-input', 'copy-secret-btn', 'secret-key-input');
});