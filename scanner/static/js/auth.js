/* Shared authentication interactions (bilingual AR/EN via window.t). */
(function () {
    'use strict';

    const t = (key, fb) => (window.AEGIS_I18N && window.AEGIS_I18N.t(key)) || fb || key;

    function initializePasswordToggles() {
        document.querySelectorAll('[data-password-toggle]').forEach(function (button) {
            button.addEventListener('click', function () {
                const targetId = button.getAttribute('data-target');
                const input = targetId ? document.getElementById(targetId) : null;
                if (!input) return;

                const revealed = input.type === 'password';
                input.type = revealed ? 'text' : 'password';
                button.setAttribute('aria-pressed', String(revealed));
                const label = revealed ? t('hide_password') : t('show_password');
                button.setAttribute('aria-label', label);
                button.setAttribute('title', label);
                const icon = button.querySelector('i');
                if (icon) icon.className = revealed ? 'bi bi-eye-slash' : 'bi bi-eye';
            });
        });
    }

    function initializeFormFeedback() {
        document.querySelectorAll('[data-auth-form]').forEach(function (form) {
            const password = form.querySelector('#password-input');
            const confirmation = form.querySelector('#confirm-password-input');
            const matchStatus = form.querySelector('#password-match-status');

            function validatePasswordMatch() {
                if (!password || !confirmation) return;
                const hasConfirmation = confirmation.value.length > 0;
                const matches = password.value === confirmation.value;
                confirmation.setCustomValidity(hasConfirmation && !matches ? t('auth.pw_match_no') : '');
                if (matchStatus && hasConfirmation) {
                    matchStatus.textContent = matches ? t('auth.pw_match_yes') : t('auth.pw_match_no');
                    matchStatus.classList.toggle('text-success', matches);
                    matchStatus.classList.toggle('text-danger', !matches);
                } else if (matchStatus) {
                    matchStatus.textContent = t('auth.pw_match_rule');
                    matchStatus.classList.remove('text-success', 'text-danger');
                }
            }

            if (password && confirmation) {
                password.addEventListener('input', validatePasswordMatch);
                confirmation.addEventListener('input', validatePasswordMatch);
                validatePasswordMatch();
            }

            form.addEventListener('submit', function (event) {
                if (form.dataset.submitting === 'true') {
                    event.preventDefault();
                    return;
                }
                form.dataset.submitting = 'true';
                const button = form.querySelector('[data-auth-submit]');
                if (!button) return;

                button.disabled = true;
                button.setAttribute('aria-busy', 'true');
                const spinner = document.createElement('span');
                spinner.className = 'spinner-border spinner-border-sm';
                spinner.setAttribute('aria-hidden', 'true');
                button.prepend(spinner);
                const label = button.querySelector('[data-submit-label]');
                if (label) label.textContent = document.body.dataset.authPage === 'register' ? t('auth.creating_account') : t('auth.verifying');
                else button.setAttribute('aria-label', t('auth.sending'));
            });
        });
    }

    function initialize() {
        initializePasswordToggles();
        initializeFormFeedback();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initialize, { once: true });
    } else {
        initialize();
    }
})();
