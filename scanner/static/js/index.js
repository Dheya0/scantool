// Scanner form controller: tabs, safe option persistence, and non-blocking queue submission.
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
        const originalButtonHtml = submitButton ? submitButton.innerHTML : 'إطلاق الفحص';
        let navigationStarted = false;

        if (submitButton) {
            submitButton.disabled = true;
            submitButton.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span> جارٍ إدراج الفحص في الطابور...';
        }

        try {
            const formData = new FormData(this);
            const targetUrl = String(formData.get('target_url') || '').trim();
            if (!/^https?:\/\//i.test(targetUrl)) {
                throw new Error('أدخل رابطًا صحيحًا يبدأ بـ http:// أو https://');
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
                throw new Error(payload.message || 'رفض الخادم طلب الفحص (HTTP ' + response.status + ').');
            }

            navigationStarted = true;
            window.location.assign(payload.progress_url);
        } catch (error) {
            console.error('[Scan] Queue submission failed:', error);
            window.alert(error.message || 'تعذر إرسال الفحص. حاول مجددًا بعد التحقق من الاتصال.');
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
                alert("أدخل رابط الهدف أولاً (يبدأ بـ http/https).");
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
                    body: JSON.stringify({ target_url: url })
                });
                const data = await res.json();
                spinner.style.display = 'none';
                content.style.display = 'block';

                if (!res.ok || data.error) {
                    throw new Error(data.error || 'تعذر تنفيذ خدمة التحليل الذكي (HTTP ' + res.status + ').');
                }

                // The backend wraps successful model output in {module_status, analysis}.
                // Handle skipped/partial states explicitly instead of rendering an empty card.
                const moduleStatus = String(data.module_status || '').toLowerCase();
                if (moduleStatus && moduleStatus !== 'completed') {
                    const reasonMessages = {
                        gemini_sdk_missing: 'مكتبة Gemini الحديثة غير مثبتة على الخادم.',
                        gemini_api_key_missing: 'محرك Gemini غير مفعّل. يلزم ضبط GEMINI_API_KEY في إعدادات Render.',
                        gemini_client_unavailable: 'تعذر تهيئة اتصال Gemini. تحقق من المفتاح وصلاحيات المزود.',
                        target_content_unavailable: 'تعذر الحصول على محتوى قابل للتحليل من الهدف.',
                        invalid_ai_analysis: 'أعاد مزود الذكاء الاصطناعي استجابة غير صالحة للتحليل.',
                        ai_provider_error: 'تعذر الاتصال بمزود الذكاء الاصطناعي؛ راجع إعداداته وسجلاته.'
                    };
                    summaryEl.textContent = reasonMessages[data.reason_code]
                        || data.reason
                        || 'لم يكتمل تحليل الذكاء الاصطناعي.';
                    tagsEl.replaceChildren();
                    recEl.textContent = 'الحالة: ' + moduleStatus;
                    return;
                }

                const analysis = data.analysis && typeof data.analysis === 'object'
                    ? data.analysis
                    : data;
                summaryEl.textContent = analysis.summary_ar
                    || 'اكتمل التحليل، لكن لم يرد ملخص عربي.';
                tagsEl.replaceChildren();
                (Array.isArray(analysis.potential_tech) ? analysis.potential_tech : []).forEach(t => {
                    const badge = document.createElement('span');
                    badge.className = 'badge bg-secondary me-1';
                    badge.textContent = String(t);
                    tagsEl.appendChild(badge);
                });
                recEl.textContent = 'وحدات مقترحة: ' +
                    (Array.isArray(analysis.recommended_modules) ? analysis.recommended_modules : []).join(', ');
            } catch (e) {
                spinner.style.display = 'none';
                content.style.display = 'block';
                summaryEl.textContent = e && e.message
                    ? e.message
                    : 'تعذر إتمام التحليل الذكي. تحقق من إعدادات Gemini في Render.';
                tagsEl.replaceChildren();
                recEl.textContent = '';
            }
        });
    }
});