/**
 * Ethical Scanner - Live scan progress manager.
 * The worker owns scan execution; this client only polls server-side state.
 */
class ScanProgressManager {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
        if (!this.container) return;

        this.scanId = this.container.dataset.scanId;
        this.statusUrl = this.container.dataset.statusUrl;
        this.abortUrl = this.statusUrl.replace('scan_status', 'abort_scan');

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
            statBlocked: document.getElementById('stat-blocked'),
            statModuleSummary: document.getElementById('stat-module-summary'),
            networkRateText: document.getElementById('network-rate-text'),
            networkBudgetBar: document.getElementById('network-budget-bar'),
            networkBudgetText: document.getElementById('network-budget-text'),
            resourceBudgetAlert: document.getElementById('resource-budget-alert'),
            abortBtn: document.getElementById('btn-abort-scan')
        };

        this.pollInterval = null;
        this.elapsedInterval = null;
        this.isFinished = false;
        this.isFetching = false;
        this.scanStatus = String(this.container.dataset.initialStatus || 'queued').toLowerCase();
        this.lastServerElapsed = 0;
        this.lastServerTime = Date.now();
        this.lastQueueWait = 0;
        this.lastLogSnapshot = null;
        this.consecutiveFetchFailures = 0;
        this.start();
    }

    start() {
        this._updateStatusLabel(this.scanStatus);
        this._renderElapsed();
        this._fetchStatus();
        this.pollInterval = setInterval(() => this._fetchStatus(), 1500);
        this.elapsedInterval = setInterval(() => this._renderElapsed(), 1000);
        this._setupAbortAction();
    }

    _statusLabel(status) {
        const labels = {
            queued: 'بانتظار التنفيذ',
            started: 'قيد التنفيذ',
            running: 'قيد التنفيذ',
            deferred: 'بانتظار الموارد',
            scheduled: 'مجدول',
            completed: 'اكتمل',
            error: 'تعذر الإكمال',
            aborted: 'تم الإيقاف'
        };
        return labels[status] || status.toUpperCase();
    }

    _updateStatusLabel(status) {
        const colors = {
            queued: 'text-info',
            deferred: 'text-info',
            scheduled: 'text-info',
            started: 'text-success',
            running: 'text-success',
            completed: 'text-success',
            error: 'text-danger',
            aborted: 'text-warning'
        };
        this.elements.statusText.textContent = this._statusLabel(status);
        this.elements.statusText.className = 'h5 fw-bold ' + (colors[status] || 'text-info');
    }

    _renderElapsed() {
        if (!this.elements.elapsedTime) return;
        const runningDelta = this.scanStatus === 'running' || this.scanStatus === 'started'
            ? Math.max(0, (Date.now() - this.lastServerTime) / 1000)
            : 0;
        const elapsed = Math.floor(this.lastServerElapsed + runningDelta);
        if (this.scanStatus === 'queued' || this.scanStatus === 'deferred' || this.scanStatus === 'scheduled') {
            this.elements.elapsedTime.textContent = 'Queue: ' + this.lastQueueWait + 's';
        } else {
            this.elements.elapsedTime.textContent = elapsed + 's';
        }
    }

    async _fetchStatus() {
        if (this.isFinished || this.isFetching) return;
        this.isFetching = true;
        try {
            const response = await fetch(this.statusUrl + '?t=' + Date.now(), {
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { 'Accept': 'application/json' }
            });
            if (!response.ok) throw new Error('Status endpoint returned HTTP ' + response.status);
            const data = await response.json();
            this.consecutiveFetchFailures = 0;
            this._updateUI(data);
            this._handleCompletion(data);
        } catch (error) {
            this.consecutiveFetchFailures += 1;
            console.error('[Progress] Status polling error:', error);
            if (this.consecutiveFetchFailures >= 3) {
                this.elements.phaseTop.textContent = 'RECONNECTING TO STATUS SERVICE';
                this.elements.statusText.textContent = 'STATUS CONNECTION INTERRUPTED';
                this.elements.statusText.className = 'h5 fw-bold text-warning';
                const warning = document.createElement('div');
                warning.className = 'log-line text-warning';
                warning.textContent = 'تعذر تحديث حالة الفحص. تتم إعادة المحاولة تلقائيًا؛ لا ترسل فحصًا جديدًا.';
                if (!this.elements.logTerminal.textContent.includes(warning.textContent)) {
                    this.elements.logTerminal.appendChild(warning);
                }
            }
        } finally {
            this.isFetching = false;
        }
    }

    _updateUI(data) {
        this.scanStatus = String(data.status || 'queued').toLowerCase();
        this._updateStatusLabel(this.scanStatus);

        const progress = Number(data.progress);
        const safeProgress = Number.isFinite(progress) ? Math.min(100, Math.max(0, progress)) : 0;
        this.elements.progressBar.style.width = safeProgress + '%';
        this.elements.progressBar.setAttribute('aria-valuenow', String(Math.round(safeProgress)));
        this.elements.progressBar.setAttribute('aria-valuetext', safeProgress + '%');
        this.elements.progressText.textContent = safeProgress + '%';
        this.elements.phaseTop.textContent = String(data.phase || this._statusLabel(this.scanStatus)).toUpperCase();

        this.lastServerElapsed = Math.max(0, Number(data.elapsed_seconds) || 0);
        this.lastQueueWait = Math.max(0, Number(data.queue_wait_seconds) || 0);
        this.lastServerTime = Date.now();
        this._renderElapsed();

        const live = data.live_stats || {};
        const numeric = (value) => {
            const parsed = Number(value);
            return Number.isFinite(parsed) ? parsed : 0;
        };
        const operations = numeric(live.network_operations);
        const operationLimit = numeric(live.max_network_operations);
        const blocked = numeric(live.requests_blocked);
        const completed = numeric(live.modules_completed);
        const cached = numeric(live.modules_cached);
        const active = numeric(live.modules_active);
        const failed = numeric(live.modules_failed);
        const ratePerSecond = numeric(live.network_rate_per_second) || 5;
        const rateWaits = numeric(live.rate_limit_waits);

        this.elements.statRequests.textContent = numeric(live.requests_made).toLocaleString();
        this.elements.statVulns.textContent = numeric(live.vulnerabilities_found).toLocaleString();
        this.elements.statErrors.textContent = numeric(live.errors_encountered).toLocaleString();
        this.elements.statBlocked.textContent = blocked.toLocaleString();
        this.elements.statModuleSummary.textContent = completed + ' / ' + cached + ' / ' + active + ' / ' + failed;
        this.elements.networkRateText.textContent = ratePerSecond + ' req/s · ' + rateWaits.toLocaleString() + ' waits';
        this.elements.networkBudgetText.textContent = operations.toLocaleString() + ' / ' + operationLimit.toLocaleString();

        const budgetPercent = operationLimit > 0
            ? Math.min(100, Math.round((operations / operationLimit) * 100))
            : 0;
        this.elements.networkBudgetBar.style.width = budgetPercent + '%';
        this.elements.networkBudgetBar.setAttribute('aria-valuenow', String(budgetPercent));

        const budgetReason = String(live.resource_budget_exhausted || '');
        if (budgetReason) {
            const reasonLabels = {
                network_operations: 'Network operation limit reached. No additional target requests are allowed.',
                wall_clock: 'Maximum scan duration reached. The engine is preserving collected results.'
            };
            this.elements.resourceBudgetAlert.textContent =
                reasonLabels[budgetReason] || 'A scan resource limit was reached.';
            this.elements.resourceBudgetAlert.hidden = false;
            this.elements.networkBudgetBar.classList.add('bg-warning');
        } else {
            this.elements.resourceBudgetAlert.textContent = '';
            this.elements.resourceBudgetAlert.hidden = true;
            this.elements.networkBudgetBar.classList.remove('bg-warning');
        }

        const incomingLogs = Array.isArray(data.log) ? data.log.map((line) => String(line ?? '')) : [];
        const logSnapshot = JSON.stringify(incomingLogs);
        if (logSnapshot !== this.lastLogSnapshot) {
            const fragment = document.createDocumentFragment();
            incomingLogs.forEach((line) => fragment.appendChild(this._createLogElement(line)));
            this.elements.logTerminal.replaceChildren(fragment);
            if (incomingLogs.length === 0) {
                const waiting = document.createElement('div');
                waiting.className = 'log-line text-info';
                waiting.textContent = this.scanStatus === 'queued'
                    ? 'تم استلام طلبك. ننتظر بدء عامل الفحص.'
                    : 'اتصل عامل الفحص بنجاح. ستظهر تحديثات التنفيذ هنا.';
                this.elements.logTerminal.appendChild(waiting);
            }
            this.lastLogSnapshot = logSnapshot;
            this.elements.logTerminal.scrollTop = this.elements.logTerminal.scrollHeight;
        }
    }

    _createLogElement(rawText) {
        const div = document.createElement('div');
        div.className = 'log-line animate-fade';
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
        else if (lowerText.includes('finished') || lowerText.includes('finalized')) colorClass = 'text-success';
        else if (lowerText.includes('abort') || lowerText.includes('error')) colorClass = 'text-warning';

        const messageSpan = document.createElement('span');
        messageSpan.className = colorClass;
        messageSpan.textContent = cleanText;
        div.appendChild(messageSpan);
        return div;
    }

    _handleCompletion(data) {
        const status = String(data.status || '').toLowerCase();
        if (!['completed', 'error', 'aborted'].includes(status)) return;

        this.isFinished = true;
        clearInterval(this.pollInterval);
        clearInterval(this.elapsedInterval);
        this._updateStatusLabel(status);
        this.elements.progressBar.classList.remove('progress-bar-animated');
        if (data.results_url) {
            window.setTimeout(() => window.location.assign(data.results_url), 700);
        }
    }

    _setupAbortAction() {
        if (!this.elements.abortBtn) return;
        this.elements.abortBtn.addEventListener('click', async () => {
            if (!confirm('هل أنت متأكد من رغبتك في إنهاء الفحص وعرض النتائج المتاحة حاليًا؟')) return;

            this.elements.abortBtn.disabled = true;
            this.elements.abortBtn.textContent = 'جارٍ إرسال أمر الإيقاف...';
            try {
                const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
                const response = await fetch(this.abortUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'X-CSRFToken': csrfToken, 'Accept': 'application/json' }
                });
                const result = await response.json();
                if (!response.ok || !['success', 'already_finished'].includes(result.status)) {
                    throw new Error(result.message || 'Abort request was rejected.');
                }
            } catch (error) {
                console.error('[Progress] Abort request failed:', error);
                alert('فشل إرسال أمر الإيقاف. قد يكون الفحص انتهى بالفعل.');
                this.elements.abortBtn.disabled = false;
                this.elements.abortBtn.textContent = 'إيقاف الفحص';
            }
        });
    }
}

window.__ethicalScanProgressLoaded = true;
if (window.__ethicalScanProgressWatchdog) {
    window.clearTimeout(window.__ethicalScanProgressWatchdog);
}
document.addEventListener('DOMContentLoaded', () => new ScanProgressManager('scan-progress-page'));
