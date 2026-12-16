// static/js/verify_2fa.js
// [SCARAB OPS 2026.12] renamed from verfiy_2fa.js (typo fix); behavior unchanged.

class VerifyTwoFactor {
    constructor(formId, otpInputId, submitButtonId) {
        // --- 1. DOM Element Caching ---
        this.form = document.getElementById(formId);
        if (!this.form) {
            console.warn("2FA verification script: The verification form was not found.");
            return;
        }

        this.hiddenOtpInput = document.getElementById(otpInputId);
        this.submitButton = document.getElementById(submitButtonId);
        this.digitInputs = this.form.querySelectorAll('.otp-digit');

        if (!this.hiddenOtpInput || !this.submitButton || this.digitInputs.length !== 6) {
            console.warn("2FA verification script: One or more required elements were not found.");
            return;
        }

        // Bind 'this' to event handlers
        this.handleKeyDown = this.handleKeyDown.bind(this);
        this.handleInput = this.handleInput.bind(this);
        this.handlePaste = this.handlePaste.bind(this);
        this.handleFocus = this.handleFocus.bind(this);

        this.init();
    }

    // --- 2. Initialize Event Listeners ---
    init() {
        this.digitInputs.forEach(input => {
            input.addEventListener('keydown', this.handleKeyDown);
            input.addEventListener('input', this.handleInput);
            input.addEventListener('paste', this.handlePaste);
            input.addEventListener('focus', this.handleFocus);
        });
        
        // Auto-focus the first input on page load
        if (this.digitInputs.length > 0) {
            this.digitInputs[0].focus();
        }
    }

    // --- 3. Event Handlers ---
    handleKeyDown(e) {
        const index = parseInt(e.target.dataset.index, 10);
        
        // Handle Backspace
        if (e.key === 'Backspace' && !e.target.value && index > 0) {
            this.digitInputs[index - 1].focus();
        }
    }

    handleInput(e) {
        const input = e.target;
        const index = parseInt(input.dataset.index, 10);
        
        // Sanitize input to be a single digit
        input.value = input.value.replace(/\D/g, '').substring(0, 1);
        
        // Move to the next input
        if (input.value && index < this.digitInputs.length - 1) {
            this.digitInputs[index + 1].focus();
        }

        this.updateHiddenInputAndSubmit();
    }
    
    handlePaste(e) {
        e.preventDefault();
        const pasteData = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
        
        if (pasteData.length === this.digitInputs.length) {
            this.digitInputs.forEach((input, index) => {
                input.value = pasteData[index] || '';
            });
            this.updateHiddenInputAndSubmit();
        }
    }
    
    handleFocus(e) {
        e.target.select();
    }
    
    // --- 4. Core Logic ---
    updateHiddenInputAndSubmit() {
        let otpValue = '';
        this.digitInputs.forEach(input => {
            otpValue += input.value;
        });

        this.hiddenOtpInput.value = otpValue;
        
        if (otpValue.length === this.digitInputs.length) {
            this.submitForm();
        }
    }
    
    submitForm() {
        if (this.form.dataset.submitting) return;

        this.form.dataset.submitting = 'true';
        // Add a slight delay for better UX, allowing the last digit to render
        setTimeout(() => HTMLFormElement.prototype.requestSubmit.call(this.form), 100); 
    }
}

// --- Main Execution ---
document.addEventListener('DOMContentLoaded', () => {
    new VerifyTwoFactor('2fa-form', 'otp-input', 'submit-btn');
});
