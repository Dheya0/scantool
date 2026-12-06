/**
 * Ethical Scanner - Scan Progress Manager v2.0
 * تصميم OOP متطور للتعامل مع البيانات اللحظية وإيقاف الفحص.
 */

class ScanProgressManager {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
        if (!this.container) return;

        // تهيئة الروابط
        this.scanId = this.container.dataset.scanId;
        this.statusUrl = this.container.dataset.statusUrl;
        this.abortUrl = this.statusUrl.replace('scan_status', 'abort_scan');

        // الربط بالعناصر
        this.elements = {
            progressBar: document.getElementById('progress-bar'),
            progressText: document.getElementById('progress-text'),
            logTerminal: document.getElementById('log-terminal'),
            statusText: document.getElementById('scan-status'),
            phaseTop: document.getElementById('scan-phase-top'),
            elapsedTime: document.getElementById('elapsed-time'),
            statRequests: document.getElementById('stat-requests'),
            statVulns: document.getElementById('stat-vulns'),
            statErrors: document.getElementById('stat-errors'),
            abortBtn: document.getElementById('btn-abort-scan')
        };

        this.startTime = Date.now();
        this.lastLogLength = 0;
        this.pollInterval = null;
        this.isFinished = false;

        this.start();
    }

    start() {
        console.log("[System] Monitor Started.");
        this._fetchStatus(); // أول جلب للبيانات
        this.pollInterval = setInterval(() => this._fetchStatus(), 1500);
        this._setupAbortAction();
    }

    async _fetchStatus() {
        if (this.isFinished) return;

        try {
            const response = await fetch(`${this.statusUrl}?t=${Date.now()}`);
            if (!response.ok) throw new Error("Network issues");

            const data = await response.json();
            this._updateUI(data);
            this._handleCompletion(data);

        } catch (err) {
            console.error("[System] Polling error:", err);
        }
    }

    _updateUI(data) {
        // 1. تحديث الشريط والنسبة
        const progress = data.progress || 0;
        this.elements.progressBar.style.width = `${progress}%`;
        this.elements.progressText.textContent = `${progress}%`;
        this.elements.phaseTop.textContent = (data.phase || 'SCANNING').toUpperCase();

        // 2. تحديث العدادات
        this.elements.statRequests.textContent = data.live_stats?.requests_made || 0;
        this.elements.statVulns.textContent = data.live_stats?.vulnerabilities_found || 0;
        this.elements.statErrors.textContent = data.live_stats?.errors_encountered || 0;

        // 3. تحديث الوقت المنقضي
        const seconds = Math.floor((Date.now() - this.startTime) / 1000);
        this.elements.elapsedTime.textContent = `${seconds}s`;

        // 4. معالجة وتلوين اللوجات بشكل ذكي
        if (data.log && data.log.length > this.lastLogLength) {
            const fragment = document.createDocumentFragment();
            for (let i = this.lastLogLength; i < data.log.length; i++) {
                fragment.appendChild(this._createLogElement(data.log[i]));
            }
            this.elements.logTerminal.appendChild(fragment);
            this.lastLogLength = data.log.length;
            this.elements.logTerminal.scrollTop = this.elements.logTerminal.scrollHeight;
        }
    }

    _createLogElement(rawText) {
        const div = document.createElement('div');
        div.className = 'log-line animate-fade';

        // Log lines can contain target-controlled URLs, headers or response snippets.
        // Never inject them with innerHTML; render every byte as text.
        const safeText = String(rawText ?? '');
        const timeMatch = safeText.match(/^\[(.*?)\]/);
        let cleanText = safeText;

        if (timeMatch) {
            const timeSpan = document.createElement('span');
            timeSpan.className = 'timestamp';
            timeSpan.textContent = timeMatch[0];
            div.appendChild(timeSpan);
            cleanText = safeText.substring(timeMatch[0].length).trim();
        }

        let colorClass = 'text-light';
        const lowerText = safeText.toLowerCase();
        if (lowerText.includes('vulnerability found')) colorClass = 'text-danger fw-bold';
        else if (lowerText.includes('starting phase')) colorClass = 'text-primary';
        else if (lowerText.includes('finished')) colorClass = 'text-success';
        else if (lowerText.includes('abort')) colorClass = 'text-warning';

        const messageSpan = document.createElement('span');
        messageSpan.className = colorClass;
        messageSpan.textContent = cleanText;
        div.appendChild(messageSpan);
        return div;
    }

   _handleCompletion(data) {
        const finalStates = ['completed', 'error', 'aborted'];
        if (finalStates.includes(data.status)) {
            this.isFinished = true;
            clearInterval(this.pollInterval);

            // تحديث الواجهة
            const statusLabel = data.status === 'aborted' ? 'STOPPED' : data.status.toUpperCase();
            this.elements.statusText.textContent = statusLabel;
            this.elements.statusText.className = 'h5 fw-bold text-warning';

            // [تعديل] تأخير بسيط لضمان انتهاء حفظ البيانات في السيرفر
            setTimeout(() => {
                if (data.results_url) {
                    window.location.href = data.results_url;
                }
            }, 1000); // ثانية واحدة كافية
        }
    }

    _setupAbortAction() {
        this.elements.abortBtn.addEventListener('click', async () => {
            if (!confirm("هل أنت متأكد من رغبتك في إنهاء الفحص وعرض النتائج المتاحة حالياً؟")) return;

            this.elements.abortBtn.disabled = true;
            this.elements.abortBtn.innerHTML = `<span class="spinner-border spinner-border-sm me-2"></span>Stopping...`;

            try {
                const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
                const response = await fetch(this.abortUrl, {
                    method: 'POST',
                    headers: { 'X-CSRFToken': csrfToken }
                });

                const resData = await response.json();
                if (resData.status !== 'success') throw new Error();

            } catch (err) {
                alert("فشل إرسال أمر الإيقاف. قد يكون الفحص انتهى بالفعل.");
                this.elements.abortBtn.disabled = false;
            }
        });
    }
}

// البدء
document.addEventListener('DOMContentLoaded', () => new ScanProgressManager('scan-progress-page'));