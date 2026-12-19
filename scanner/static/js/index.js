// Scanner form controller: tabs, safe option persistence, and non-blocking queue submission.

const t = (key, fallback) => {
    const translator = window.AEGIS_I18N && window.AEGIS_I18N.t;
    if (typeof translator !== 'function') return fallback;
    const value = translator(key);
    return value === key || value == null ? fallback : value;
};
const uiLanguage = () => (
    window.AEGIS_I18N && typeof window.AEGIS_I18N.currentLang === 'function'
        ? window.AEGIS_I18N.currentLang()
        : ((document.documentElement.lang || 'ar').slice(0, 2).toLowerCase())
);
document.addEventListener('DOMContentLoaded', () => {
    console.log("[System] Scanner UI initialized.");

    const scanForm = document.getElementById('scan-form');
    if (!scanForm) {
        console.error("[Error] Scan form not found on the page.");
        return;
    }

    const tabButtons = Array.from(document.querySelectorAll('#scanTabs [data-bs-toggle="tab"]'));
    const tabPanels = Array.from(document.querySelectorAll('#scanTabsContent .tab-pane'));
    const persistenceKey = scanForm.dataset.persistenceKey || 'ethical-scanner-options-v1:anonymous';
    const activeTabKey = persistenceKey + ':active-tab';

    function activateTab(button) {
        const targetSelector = button.getAttribute('data-bs-target');
        const targetPanel = targetSelector ? document.querySelector(targetSelector) : null;
        if (!targetPanel) return;

        tabButtons.forEach((candidate) => {
            const active = candidate === button;
            candidate.classList.toggle('active', active);
            candidate.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        tabPanels.forEach((panel) => {
            const active = panel === targetPanel;
            panel.classList.toggle('active', active);
            panel.classList.toggle('show', active);
        });
        try {
            sessionStorage.setItem(activeTabKey, targetSelector);
        } catch (error) {
            console.warn('[UI] Could not persist the active tab in this browser session.', error);
        }
    }

    tabButtons.forEach((button) => {
        button.addEventListener('click', (event) => {
            event.preventDefault();
            event.stopPropagation();
            activateTab(button);
        });
    });

    // Session-only, per-account preferences. Secrets and per-scan consent are never stored.
    const neverPersist = new Set([
        'csrf_token',
        'scan_verification_token',
        'password_value',
        'password_value_2',
        'username_value',
        'username_value_2',
        'oob_url',
        'authorization_confirmed',
        'critical_route_batch_authorized',
        'authorize_port_scan',
        'api_authorization_test_identities',
        'api_authorization_matrix_fixtures',
        'api_authorization_matrix_authorized',
        'api_authorization_matrix_synthetic_records_confirmed',
        'grpc_descriptor_set_base64',
        'grpc_descriptor_set_trusted',
        'grpc_message_decode_authorized',
        'grpc_synthetic_messages_confirmed'
    ]);

    function isPersistable(field) {
        if (!field || !field.name || neverPersist.has(field.name)) return false;
        if (field.type === 'password' || field.type === 'hidden' || field.type === 'submit' || field.type === 'button') return false;
        if (/password|secret|token|credential/i.test(field.name)) return false;
        return true;
    }

    function restoreOptions() {
        try {
            const raw = sessionStorage.getItem(persistenceKey);
            if (raw) {
                const saved = JSON.parse(raw);
                if (Array.isArray(saved)) {
                    saved.forEach((item) => {
                        if (!item || typeof item.name !== 'string') return;
                        const fields = Array.from(scanForm.elements).filter((field) =>
                            field.name === item.name && isPersistable(field)
                        );
                        if (item.type === 'checkbox' || item.type === 'radio') {
                            fields.forEach((field) => {
                                if (field.value === item.value) field.checked = Boolean(item.checked);
                            });
                        } else {
                            const field = fields.find((candidate) => candidate.type !== 'checkbox' && candidate.type !== 'radio');
                            if (field && typeof item.value === 'string') field.value = item.value;
                        }
                    });
                }
            }
            const savedTab = sessionStorage.getItem(activeTabKey);
            if (savedTab) {
                const savedButton = tabButtons.find((button) => button.getAttribute('data-bs-target') === savedTab);
                if (savedButton) activateTab(savedButton);
            }
        } catch (error) {
            console.warn('[UI] Could not restore saved scan preferences.', error);
        }
    }

    function saveOptions() {
        try {
            const snapshot = Array.from(scanForm.elements)
                .filter(isPersistable)
                .map((field) => ({
                    name: field.name,
                    type: field.type,
                    value: String(field.value ?? ''),
                    checked: Boolean(field.checked)
                }));
            sessionStorage.setItem(persistenceKey, JSON.stringify(snapshot));
        } catch (error) {
            console.warn('[UI] Could not save scan preferences in this browser session.', error);
        }
    }

    // Keep the numeric output synchronized without inline event attributes,
    // which are intentionally blocked by the production CSP.
    const threadCountRange = scanForm.querySelector('[data-thread-count-range]');
    if (threadCountRange) {
        const threadCountOutput = threadCountRange.nextElementSibling;
        const updateThreadCountOutput = () => {
            if (!threadCountOutput) return;
            threadCountOutput.value = threadCountRange.value;
            threadCountOutput.textContent = threadCountRange.value;
        };
        threadCountRange.addEventListener('input', updateThreadCountOutput);
        updateThreadCountOutput();
    }

    restoreOptions();
    scanForm.addEventListener('input', saveOptions);
    scanForm.addEventListener('change', saveOptions);

    scanForm.addEventListener('submit', async function(event) {
        event.preventDefault();
        if (!this.reportValidity()) return;

        const submitButton = this.querySelector('button[type="submit"]');
        const originalButtonHtml = submitButton ? submitButton.innerHTML : t('dash.launch', 'Launch scan');
        let navigationStarted = false;

        if (submitButton) {
            submitButton.disabled = true;
            submitButton.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span> ' + t('dash.queueing', 'Queuing the scan...');
        }

        try {
            const formData = new FormData(this);
            const targetUrl = String(formData.get('target_url') || '').trim();
            if (!/^https?:\/\//i.test(targetUrl)) {
                throw new Error(t('dash.invalid_url', 'Enter a valid URL starting with http:// or https://'));
            }

            const response = await fetch(this.action, {
                method: 'POST',
                body: formData,
                credentials: 'same-origin',
                cache: 'no-store',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json'
                }
            });

            const payload = await response.json().catch(() => ({}));
            if (response.status !== 202 || payload.status !== 'queued' || !payload.progress_url) {
                throw new Error(t('dash.server_rejected', 'The server rejected the scan request (HTTP ') + response.status + ').');
            }

            navigationStarted = true;
            window.location.assign(payload.progress_url);
        } catch (error) {
            console.error('[Scan] Queue submission failed:', error);
            window.alert(error.message || t('dash.send_failed', 'Could not submit the scan. Check the connection and try again.'));
        } finally {
            if (!navigationStarted && submitButton) {
                submitButton.disabled = false;
                submitButton.innerHTML = originalButtonHtml;
            }
        }
    });

    // --- معالج زر التحليل بالذكاء الاصطناعي (مفعّل — كان alert "لاحقاً") ---
    const aiBtn = document.getElementById('ai-recon-btn');
    const targetInput = document.getElementById('target_url');
    if (aiBtn && targetInput) {
        aiBtn.addEventListener('click', async () => {
            const url = targetInput.value.trim();
            if (!url || !url.startsWith('http')) {
                alert(t('dash.enter_target', 'Enter the target URL first (starting with http/https).'));
                return;
            }
            const authorization = document.getElementById('authorization_confirmed');
            if (!authorization || !authorization.checked) {
                alert(t(
                    'dash.consent_required',
                    'Confirm that you own this target or have valid written permission before starting reconnaissance.'
                ));
                authorization?.focus();
                return;
            }

            const panel = document.getElementById('ai-recon-result');
            const spinner = document.getElementById('ai-spinner');
            const content = document.getElementById('ai-content');
            const summaryEl = document.getElementById('ai-summary');
            const tagsEl = document.getElementById('ai-tech-tags');
            const recEl = document.getElementById('ai-recommendations');
            if (!panel || !spinner || !content) return;

            panel.style.display = 'block';
            spinner.style.display = 'block';
            content.style.display = 'none';

            try {
                const csrf = document.querySelector('meta[name="csrf-token"]').content;
                const res = await fetch('/ai-recon', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
                    body: JSON.stringify({
                        target_url: url,
                        authorization_confirmed: authorization.checked
                    })
                });
                const data = await res.json();
                spinner.style.display = 'none';
                content.style.display = 'block';

                if (!res.ok || data.error) {
                    throw new Error(t('dash.ai_failed', 'Smart analysis service failed (HTTP ') + res.status + ').');
                }

                // The backend wraps successful model output in {module_status, analysis}.
                // Handle skipped/partial states explicitly instead of rendering an empty card.
                const moduleStatus = String(data.module_status || '').toLowerCase();
                if (moduleStatus && moduleStatus !== 'completed') {
                    const reasonMessages = {
                        gemini_sdk_missing: t('dash.ai_no_lib', 'The modern Gemini library is not installed on the server.'),
                        gemini_api_key_missing: t('dash.ai_no_key', 'The Gemini engine is not enabled. Set GEMINI_API_KEY in the Render settings.'),
                        gemini_client_unavailable: t('dash.ai_bad_key', 'Could not initialize the Gemini connection. Check the key and provider permissions.'),
                        target_content_unavailable: t('dash.ai_no_content', 'No analyzable content was obtained from the target.'),
                        invalid_ai_analysis: t('dash.ai_invalid', 'The AI provider returned an invalid analysis response.'),
                        ai_provider_error: t('dash.ai_connect', 'Could not reach the AI provider; check its settings and logs.')
                    };
                    summaryEl.textContent = reasonMessages[data.reason_code]
                        || data.reason
                        || (uiLanguage() === 'ar' && data.reason ? data.reason : t('dash.ai_incomplete', 'AI analysis did not complete.'));
                    tagsEl.replaceChildren();
                    recEl.textContent = t('dash.ai_status', 'Status: ') + moduleStatus;
                    return;
                }

                const analysis = data.analysis && typeof data.analysis === 'object'
                    ? data.analysis
                    : data;
                summaryEl.textContent = (uiLanguage() === 'en' ? analysis.summary_en : analysis.summary_ar)
                    || (uiLanguage() === 'ar' ? analysis.summary_ar : null)
                    || t('dash.ai_no_summary', 'Analysis completed, but no summary was returned.');
                tagsEl.replaceChildren();
                (Array.isArray(analysis.potential_tech) ? analysis.potential_tech : []).forEach(t => {
                    const badge = document.createElement('span');
                    badge.className = 'badge bg-secondary me-1';
                    badge.textContent = String(t);
                    tagsEl.appendChild(badge);
                });
                recEl.textContent = t('dash.ai_modules', 'Suggested modules: ') +
                    (Array.isArray(analysis.recommended_modules) ? analysis.recommended_modules : []).join(', ');
            } catch (e) {
                spinner.style.display = 'none';
                content.style.display = 'block';
                summaryEl.textContent = e && e.message
                    ? e.message
                   : t('dash.ai_error', 'Smart analysis could not complete. Check the Gemini settings on Render.');
                tagsEl.replaceChildren();
                recEl.textContent = '';
            }
        });
    }
});