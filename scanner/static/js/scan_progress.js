/**
 * Ethical Scanner - resilient live scan monitor.
 * Scan execution is owned by RQ; this client observes durable server state only.
 */

const tr = (key, fallback) => {
    const translator = window.AEGIS_I18N && window.AEGIS_I18N.t;
    if (typeof translator !== 'function') return fallback;
    const value = translator(key);
    return value === key || value == null ? fallback : value;
};

const uiLocale = () => (
    window.AEGIS_I18N && typeof window.AEGIS_I18N.currentLang === 'function'
        ? window.AEGIS_I18N.currentLang()
        : ((document.documentElement.lang || 'ar').slice(0, 2).toLowerCase() === 'en' ? 'en' : 'ar')
);

class ScanProgressManager {
    constructor(containerId) {
        this.container = document.getElementById(containerId);
        if (!this.container) return;

        this.scanId = this.container.dataset.scanId || '';
        this.statusUrl = this.container.dataset.statusUrl || '';
        this.resultsUrl = this.container.dataset.resultsUrl || '';
        this.loginUrl = this.container.dataset.loginUrl || '';
        this.abortUrl = this.container.dataset.abortUrl || '';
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
            statModulesProgress: document.getElementById('stat-modules-progress'),
            moduleList: document.getElementById('scan-engine-list'),
            moduleMeta: document.getElementById('scan-engine-meta'),
            modulesProgressBar: document.getElementById('modules-progress-bar'),
            networkRateText: document.getElementById('network-rate-text'),
            networkBudgetBar: document.getElementById('network-budget-bar'),
            networkBudgetText: document.getElementById('network-budget-text'),
            resourceBudgetAlert: document.getElementById('resource-budget-alert'),
            abortBtn: document.getElementById('btn-abort-scan'),
            connection: document.getElementById('status-connection'),
            connectionText: document.getElementById('status-connection-text'),
            lastUpdate: document.getElementById('scan-last-update')
        };

        this.pollTimer = null;
        this.navigationProbeTimer = null;
        this.navigationProbeInFlight = false;
        this.elapsedTimer = null;
        this.requestTimeout = null;
        this.abortController = null;
        this.isFinished = false;
        this.isFetching = false;
        this.isDisposed = false;
        this.scanStatus = String(this.container.dataset.initialStatus || 'queued').toLowerCase();
        this.lastServerElapsed = 0;
        this.lastServerTime = Date.now();
        this.lastQueueWait = 0;
        this.lastLogSnapshot = null;
        this.consecutiveFetchFailures = 0;
        this.nextPollDelay = 1500;
        this.abortRequested = false;
        this._onVisibilityChange = this._onVisibilityChange.bind(this);
        this._onPageHide = this._onPageHide.bind(this);
        this.start();
    }

    start() {
        this._updateStatusLabel(this.scanStatus);
        this._renderElapsed();
        this._setConnectionState('connecting');
        this._setupAbortAction();
        document.addEventListener('visibilitychange', this._onVisibilityChange);
        window.addEventListener('pagehide', this._onPageHide, { once: true });
        this._fetchStatus();
        this._scheduleNavigationProbe(8000);
        this.elapsedTimer = window.setInterval(() => this._renderElapsed(), 1000);
        // A stale script cache must never leave an abandoned watchdog active.
        window.__ethicalScanProgressLoaded = true;
        if (window.__ethicalScanProgressWatchdog) {
            window.clearTimeout(window.__ethicalScanProgressWatchdog);
            window.__ethicalScanProgressWatchdog = null;
        }
    }

    _statusLabel(status) {
        const labels = {
            queued: tr('sp.waiting_worker', 'Waiting for the execution worker'),
            started: tr('sp.started', 'Execution started'),
            running: tr('sp.running', 'Running'),
            deferred: tr('sp.awaiting_resources', 'Awaiting resources'),
            scheduled: tr('sp.scheduled', 'Scheduled'),
            aborting: tr('sp.aborting', 'Stopping the scan and saving results'),
            completed: tr('sp.assessed', 'Assessment completed'),
            partial: tr('sp.assessed_partial', 'Assessment partially completed — review coverage gaps'),
            error: tr('sp.assessment_failed', 'Assessment could not complete'),
            aborted: tr('sp.assessed_aborted', 'Assessment aborted')
        };
        return labels[status] || tr('sp.scan_status', 'Scan status: ') + status;
    }

    _updateStatusLabel(status) {
        const colors = {
            queued: 'text-info',
            deferred: 'text-info',
            scheduled: 'text-info',
            started: 'text-success',
            running: 'text-success',
            aborting: 'text-warning',
            completed: 'text-success',
            partial: 'text-warning',
            error: 'text-danger',
            aborted: 'text-warning'
        };
        if (!this.elements.statusText) return;
        this.elements.statusText.textContent = this._statusLabel(status);
        this.elements.statusText.className = 'h5 fw-bold ' + (colors[status] || 'text-info');
    }

    _formatDuration(value) {
        const seconds = Math.max(0, Math.floor(Number(value) || 0));
        const hours = Math.floor(seconds / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        const remainder = seconds % 60;
        if (hours) return [hours, minutes, remainder].map(part => String(part).padStart(2, '0')).join(':');
        return [minutes, remainder].map(part => String(part).padStart(2, '0')).join(':');
    }

    _renderElapsed() {
        if (!this.elements.elapsedTime) return;
        const isRunning = ['running', 'started', 'aborting'].includes(this.scanStatus);
        const runningDelta = isRunning ? Math.max(0, (Date.now() - this.lastServerTime) / 1000) : 0;
        const elapsed = Math.floor(this.lastServerElapsed + runningDelta);
        if (['queued', 'deferred', 'scheduled'].includes(this.scanStatus)) {
            this.elements.elapsedTime.textContent = tr('sp.wait_time', 'Wait time: ') + this._formatDuration(this.lastQueueWait);
        } else {
            this.elements.elapsedTime.textContent = tr('sp.exec_time', 'Execution time: ') + this._formatDuration(elapsed);
        }
    }

    _setConnectionState(state) {
        if (!this.elements.connection || !this.elements.connectionText) return;
        const labels = {
            connecting: tr('sp.reading_status', 'Reading scan status'),
            connected: tr('sp.connected_live', 'Connected · live updates'),
            retrying: tr('sp.reconnect_attempt', 'Reconnecting · attempt ') + Math.max(1, this.consecutiveFetchFailures),
            offline: tr('sp.update_failed', 'Status update temporarily failed')
        };
        this.elements.connection.dataset.state = state;
        this.elements.connectionText.textContent = labels[state] || labels.connecting;
    }

    _scheduleNextPoll(delay) {
        if (this.isDisposed || this.isFinished) return;
        if (this.pollTimer) window.clearTimeout(this.pollTimer);
        const effectiveDelay = document.hidden ? Math.max(delay, 8000) : delay;
        this.pollTimer = window.setTimeout(() => {
            this.pollTimer = null;
            this._fetchStatus();
        }, effectiveDelay);
    }

    _scheduleNavigationProbe(delay = 8000) {
        if (this.isDisposed || this.isFinished || this.navigationProbeTimer) return;
        const effectiveDelay = document.hidden ? Math.max(delay, 15000) : delay;
        this.navigationProbeTimer = window.setTimeout(() => {
            this.navigationProbeTimer = null;
            this._probeForReportRedirect();
        }, effectiveDelay);
    }

    async _probeForReportRedirect() {
        if (this.isDisposed || this.isFinished || this.navigationProbeInFlight) return;
        this.navigationProbeInFlight = true;
        const controller = new AbortController();
        const timeout = window.setTimeout(() => controller.abort(), 10000);
        try {
            // The progress route performs the same DB/RQ reconciliation as a
            // manual refresh and redirects to the report when the job is terminal.
            const probeUrl = new URL(window.location.href);
            probeUrl.searchParams.set('_scan_redirect_probe', String(Date.now()));
            const response = await fetch(probeUrl.href, {
                method: 'GET',
                credentials: 'same-origin',
                cache: 'no-store',
                redirect: 'follow',
                signal: controller.signal,
                headers: { 'Accept': 'text/html' }
            });
            if (response.body && typeof response.body.cancel === 'function') {
                try { await response.body.cancel(); } catch (_) {}
            }
            if (response.redirected) {
                const finalUrl = new URL(response.url);
                const expected = this.resultsUrl
                    ? new URL(this.resultsUrl, window.location.origin)
                    : null;
                if (finalUrl.origin === window.location.origin &&
                    finalUrl.pathname.startsWith('/results/') &&
                    (!expected || finalUrl.pathname === expected.pathname)) {
                    this.isFinished = true;
                    window.location.replace(finalUrl.href);
                    return;
                }
                if (finalUrl.origin === window.location.origin && this.loginUrl &&
                    finalUrl.pathname === new URL(this.loginUrl, window.location.origin).pathname) {
                    if (this.elements.connection) this.elements.connection.dataset.state = 'offline';
                    this._setText(this.elements.connectionText, tr('sp.session_expired', 'Session expired; sign in to follow the report'));
                    this._setText(this.elements.lastUpdate, tr('sp.login_hint', 'After signing in, open the saved report from scan history.'));
                }
            }
        } catch (error) {
            if (!this.isDisposed && error.name !== 'AbortError') {
                console.debug('[Progress] Report redirect probe will retry.', error);
            }
        } finally {
            window.clearTimeout(timeout);
            this.navigationProbeInFlight = false;
            if (!this.isFinished && !this.isDisposed) {
                this._scheduleNavigationProbe(document.hidden ? 15000 : 8000);
            }
        }
    }

    async _fetchStatus() {
        if (this.isDisposed || this.isFinished || this.isFetching || !this.statusUrl) return;
        if (this.pollTimer) {
            window.clearTimeout(this.pollTimer);
            this.pollTimer = null;
        }

        this.isFetching = true;
        this.abortController = new AbortController();
        this.requestTimeout = window.setTimeout(() => {
            if (this.abortController) this.abortController.abort();
        }, 12000);

        try {
            const response = await fetch(this.statusUrl + (this.statusUrl.includes('?') ? '&' : '?') + 't=' + Date.now(), {
                method: 'GET',
                credentials: 'same-origin',
                cache: 'no-store',
                signal: this.abortController.signal,
                headers: { 'Accept': 'application/json' }
            });
            if (response.redirected) {
                const destination = new URL(response.url);
                if (destination.origin === window.location.origin && this.loginUrl &&
                    destination.pathname === new URL(this.loginUrl, window.location.origin).pathname) {
                    this._setConnectionState('offline');
                    this._setText(this.elements.connectionText, tr('sp.session_expired', 'Session expired; sign in to follow the report'));
                    throw new Error('Authentication session expired.');
                }
            }
            if (!response.ok) throw new Error('Status endpoint returned HTTP ' + response.status);
            const data = await response.json();
            if (!data || typeof data !== 'object' || Array.isArray(data)) {
                throw new Error('Status endpoint returned an invalid response.');
            }

            this.consecutiveFetchFailures = 0;
            this.nextPollDelay = 1500;
            this._setConnectionState('connected');
            this._updateUI(data);
            this._handleCompletion(data);
        } catch (error) {
            if (this.isDisposed) return;
            this.consecutiveFetchFailures += 1;
            this.nextPollDelay = Math.min(15000, 1500 * Math.pow(2, Math.min(this.consecutiveFetchFailures, 4)));
            this._setConnectionState(this.consecutiveFetchFailures >= 5 ? 'offline' : 'retrying');
            if (this.elements.lastUpdate) {
                const detail = error && error.message ? String(error.message).slice(0, 120) : tr('sp.task_unreachable', 'Task status unreachable');
                this.elements.lastUpdate.textContent = tr('sp.update_error', 'Could not update status (') + detail + tr('sp.will_retry', '); retrying automatically.');
            }
            if (this.consecutiveFetchFailures === 3 && this.elements.logTerminal) {
                const warning = document.createElement('div');
                warning.className = 'log-line text-warning';
                warning.textContent = tr('sp.connection_lost', 'Connection to the status service was lost. Retrying automatically; do not start a new scan.');
                this.elements.logTerminal.appendChild(warning);
            }
            // Keep the actual scan status and phase visible; connection health is a separate state.
            // Never replace the real status with the legacy label "STATUS CONNECTION INTERRUPTED".
            console.warn('[Progress] Status polling failed; retrying with backoff.', error);
        } finally {
            if (this.requestTimeout) window.clearTimeout(this.requestTimeout);
            this.requestTimeout = null;
            this.abortController = null;
            this.isFetching = false;
            if (!this.isFinished && !this.isDisposed) this._scheduleNextPoll(this.nextPollDelay);
        }
    }

    _number(value) {
        const result = Number(value);
        return Number.isFinite(result) ? Math.max(0, result) : 0;
    }

    _setText(element, value) {
        if (element) element.textContent = value;
    }

    _renderModuleStates(data) {
        const container = this.elements.moduleList;
        if (!container) return;
        const namesFrom = values => {
            if (!Array.isArray(values)) return [];
            const names = values.map(item => typeof item === 'string' ? item :
                (item && typeof item.name === 'string' ? item.name : ''))
                .map(name => name.trim().slice(0, 128)).filter(Boolean);
            return [...new Set(names)].slice(0, 400);
        };
        const states = data.module_states && typeof data.module_states === 'object' && !Array.isArray(data.module_states) ? data.module_states : {};
        const details = data.module_state_details && typeof data.module_state_details === 'object' && !Array.isArray(data.module_state_details) ? data.module_state_details : {};
        const available = namesFrom(data.available_modules);
        const scheduled = namesFrom(data.scheduled_modules);
        const selected = new Set(namesFrom(data.selected_modules));
        const autoEnabled = new Set(namesFrom(data.auto_enabled_modules));
        const passive = new Set(namesFrom(data.passive_observers));
        const rejected = Array.isArray(data.rejected_modules) ? data.rejected_modules : [];
        const importFailures = Array.isArray(data.registry_import_failures) ? data.registry_import_failures : [];
        const rejectedByName = new Map();
        rejected.slice(0, 100).forEach(item => {
            if (item && typeof item.name === 'string' && item.name) rejectedByName.set(item.name, String(item.reason || 'not_scheduled').slice(0, 96));
        });
        importFailures.slice(0, 100).forEach(item => {
            if (item && typeof item.module === 'string' && item.module) rejectedByName.set(item.module, 'import_failed:' + String(item.error_type || 'ImportError').slice(0, 80));
        });
        const terminal = ['completed', 'partial', 'error', 'aborted'].includes(this.scanStatus);
        const meta = {
            queued: [tr('sp.st.waiting', 'Waiting'), 'queued'], unstarted: [tr('sp.st.not_started', 'Not started'), 'unstarted'],
            running: [tr('sp.st.running', 'Running'), 'running'], completed: [tr('sp.st.completed', 'Completed'), 'completed'],
            partial: [tr('sp.st.partial', 'Partial'), 'partial'], cached: [tr('sp.st.deferred', 'Stored'), 'cached'],
            failed: [tr('sp.st.failed', 'Failed'), 'failed'], timed_out: [tr('sp.st.timeout', 'Timed out'), 'failed'],
            skipped: [tr('sp.st.skipped', 'Skipped'), 'skipped'], rejected: [tr('sp.st.rejected', 'Rejected / not scheduled'), 'rejected'],
            passive: [tr('sp.st.passive', 'Passive monitor'), 'passive'], not_scheduled: [tr('sp.st.selected', 'Selected but not scheduled'), 'not-scheduled'],
            unselected: [tr('sp.st.available', 'Available · not selected'), 'unselected']
        };
        const scheduledSet = new Set(scheduled);
        const moduleNames = [...new Set([...available, ...scheduled, ...selected, ...passive, ...rejectedByName.keys(), ...Object.keys(states)])].slice(0, 500);
        const entries = moduleNames.map(name => {
            const raw = typeof states[name] === 'string' ? states[name] : '';
            let state;
            if (raw && meta[raw]) state = raw;
            else if (rejectedByName.has(name)) state = 'rejected';
            else if (scheduledSet.has(name)) state = terminal ? 'unstarted' : 'queued';
            else if (passive.has(name)) state = 'passive';
            else if (selected.has(name)) state = 'not_scheduled';
            else state = 'unselected';
            let detail = typeof details[name] === 'string' ? details[name].slice(0, 180) : '';
            if (state === 'rejected') detail = rejectedByName.get(name) || tr('sp.plan_fail', 'Could not fit the engine into the execution plan.');
            return { name, state, detail };
        });
        const signature = JSON.stringify({ status: this.scanStatus, available, scheduled, entries });
        if (signature === this.lastModuleStateSignature) return;
        this.lastModuleStateSignature = signature;
        const fragment = document.createDocumentFragment();
        if (!entries.length) {
            const empty = document.createElement('p');
            empty.className = 'scan-engine-empty';
            empty.textContent = tr('sp.awaiting_index', 'Waiting for the engine index from the worker…');
            fragment.appendChild(empty);
        } else {
            entries.forEach(entry => {
                const itemMeta = meta[entry.state] || meta.unstarted;
                const row = document.createElement('div');
                row.className = 'scan-engine-item state-' + itemMeta[1];
                const heading = document.createElement('div');
                heading.className = 'scan-engine-item-heading';
                const name = document.createElement('code');
                name.dir = 'ltr';
                name.textContent = entry.name;
                heading.appendChild(name);
                const badge = document.createElement('span');
                badge.className = 'scan-engine-state status-' + itemMeta[1];
                badge.textContent = itemMeta[0];
                heading.appendChild(badge);
                row.appendChild(heading);
                let source = '';
                if (passive.has(entry.name)) source = tr('sp.passive_note', 'Passive monitor analyzing observed responses');
                else if (autoEnabled.has(entry.name)) source = tr('sp.auto_added', 'Auto-added within the scan plan');
                else if (selected.has(entry.name)) source = tr('sp.selected_settings', 'Selected in scan settings');
                else if (entry.state === 'unselected') source = tr('sp.registered_note', 'Registered and available but not selected for this session');
                else if (entry.state === 'not_scheduled') source = tr('sp.scheduled_note', 'Engine selected but not entered into the schedule');
                if (source) {
                    const note = document.createElement('small');
                    note.className = 'scan-engine-source';
                    note.textContent = source;
                    row.appendChild(note);
                }
                if (entry.detail) {
                    const detail = document.createElement('small');
                    detail.className = 'scan-engine-detail';
                    detail.textContent = entry.detail;
                    row.appendChild(detail);
                }
                fragment.appendChild(row);
            });
        }
        container.replaceChildren(fragment);
        const active = entries.filter(item => item.state === 'running').length;
        const summary = [
            available.length.toLocaleString(uiLocale()) + ' ' + tr('sp.avail', 'Available'),
            scheduled.length.toLocaleString(uiLocale()) + ' ' + tr('sp.sched', 'Scheduled'),
            active.toLocaleString(uiLocale()) + ' ' + tr('sp.active', 'Active')
        ];
        if (importFailures.length) summary.push(importFailures.length.toLocaleString(uiLocale()) + ' ' + tr('sp.load_failed', 'failed to load'));
        this._setText(this.elements.moduleMeta, summary.join(' · '));
    }

    _updateUI(data) {
        this.scanStatus = String(data.status || 'queued').toLowerCase();
        this._updateStatusLabel(this.scanStatus);

        const progress = this._number(data.progress);
        const safeProgress = Math.min(100, progress);
        if (this.elements.progressBar) {
            this.elements.progressBar.style.width = safeProgress + '%';
            this.elements.progressBar.setAttribute('aria-valuenow', String(Math.round(safeProgress)));
            this.elements.progressBar.setAttribute('aria-valuetext', Math.round(safeProgress) + '%');
            if (['completed', 'partial', 'error', 'aborted'].includes(this.scanStatus)) this.elements.progressBar.classList.remove('progress-bar-animated');
        }
        this._setText(this.elements.progressText, Math.round(safeProgress) + '%');
        this._setText(this.elements.phaseTop, String(data.phase || this._statusLabel(this.scanStatus)).toUpperCase());

        this.lastServerElapsed = this._number(data.elapsed_seconds);
        this.lastQueueWait = this._number(data.queue_wait_seconds);
        this.lastServerTime = Date.now();
        this._renderElapsed();
        if (this.elements.lastUpdate) {
            this.elements.lastUpdate.textContent = tr('sp.last_update', 'Last update: ') + new Intl.DateTimeFormat(uiLocale(), {
                hour: '2-digit', minute: '2-digit', second: '2-digit'
            }).format(new Date());
        }
        document.title = Math.round(safeProgress) + '% · ' + this._statusLabel(this.scanStatus) + ' · Ethical Scanner';

        const live = data.live_stats && typeof data.live_stats === 'object' ? data.live_stats : {};
        const requests = this._number(live.requests_made);
        const vulnerabilities = this._number(live.vulnerabilities_found);
        const errors = this._number(live.errors_encountered);
        const blocked = this._number(live.requests_blocked);
        const operations = this._number(live.network_operations);
        const operationLimit = this._number(live.max_network_operations);
        const completed = this._number(live.modules_completed);
        const cached = this._number(live.modules_cached);
        const active = this._number(live.modules_active);
        const failed = this._number(live.modules_failed);
        const totalModules = this._number(live.modules_total);
        this._renderModuleStates(data);

        this._setText(this.elements.statRequests, requests.toLocaleString(uiLocale()));
        this._setText(this.elements.statVulns, vulnerabilities.toLocaleString(uiLocale()));
        this._setText(this.elements.statErrors, errors.toLocaleString(uiLocale()));
        this._setText(this.elements.statBlocked, blocked.toLocaleString(uiLocale()));

        const moduleDone = completed + cached;
        const modulePercent = totalModules > 0 ? Math.min(100, Math.round((moduleDone / totalModules) * 100)) : 0;
        this._setText(this.elements.statModulesProgress, totalModules > 0
            ? moduleDone.toLocaleString(uiLocale()) + ' / ' + totalModules.toLocaleString(uiLocale())
            : tr('sp.not_available', 'Not available'));
        this._setText(this.elements.statModuleSummary,
            completed.toLocaleString(uiLocale()) + ' / ' + cached.toLocaleString(uiLocale()) + ' / ' +
            active.toLocaleString(uiLocale()) + ' / ' + failed.toLocaleString(uiLocale()));
        if (this.elements.modulesProgressBar) {
            this.elements.modulesProgressBar.style.width = modulePercent + '%';
            this.elements.modulesProgressBar.setAttribute('aria-valuenow', String(modulePercent));
        }

        if (operationLimit > 0) {
            const budgetPercent = Math.min(100, Math.round((operations / operationLimit) * 100));
            this._setText(this.elements.networkBudgetText,
                operations.toLocaleString(uiLocale()) + ' / ' + operationLimit.toLocaleString(uiLocale()));
            if (this.elements.networkBudgetBar) {
                this.elements.networkBudgetBar.style.width = budgetPercent + '%';
                this.elements.networkBudgetBar.setAttribute('aria-valuenow', String(budgetPercent));
                this.elements.networkBudgetBar.classList.toggle('bg-warning', budgetPercent >= 90);
            }
        } else {
            this._setText(this.elements.networkBudgetText, tr('sp.not_available', 'Not available'));
        }

        const hasRate = live.network_rate_per_second !== undefined && live.network_rate_per_second !== null && live.network_rate_per_second !== '';
        const rate = hasRate ? this._number(live.network_rate_per_second) : null;
        const waits = this._number(live.rate_limit_waits);
        this._setText(this.elements.networkRateText, hasRate
            ? rate.toLocaleString(uiLocale()) + ' ' + tr('sp.req_rate', 'req/s · ') + waits.toLocaleString(uiLocale()) + ' ' + tr('sp.idle', 'idle')
            : tr('sp.not_available', 'Not available'));

        const budgetReason = String(live.resource_budget_exhausted || '');
        if (budgetReason && this.elements.resourceBudgetAlert) {
            const reasonLabels = {
                network_operations: tr('sp.budget.network', 'The network operation cap was reached. No further requests will be sent to the target.'),
                wall_clock: tr('sp.budget.time', 'The scan time budget expired. The engine keeps the collected results.'),
                cpu_time: tr('sp.budget.cpu', 'The CPU time budget for this session was reached.'),
                memory: tr('sp.budget.memory', 'The allowed memory limit for this session was reached.')
            };
            this.elements.resourceBudgetAlert.textContent =
                reasonLabels[budgetReason] || tr('sp.budget.limit', 'A scan resource limit was reached.');
            this.elements.resourceBudgetAlert.hidden = false;
        } else if (this.elements.resourceBudgetAlert) {
            this.elements.resourceBudgetAlert.textContent = '';
            this.elements.resourceBudgetAlert.hidden = true;
        }

        const incomingLogs = Array.isArray(data.log) ? data.log.slice(-200).map(line => String(line ?? '')) : [];
        const logSnapshot = JSON.stringify(incomingLogs);
        if (logSnapshot !== this.lastLogSnapshot && this.elements.logTerminal) {
            const wasAtBottom = this.elements.logTerminal.scrollHeight -
                this.elements.logTerminal.scrollTop - this.elements.logTerminal.clientHeight < 56;
            const fragment = document.createDocumentFragment();
            incomingLogs.forEach(line => fragment.appendChild(this._createLogElement(line)));
            this.elements.logTerminal.replaceChildren(fragment);
            if (incomingLogs.length === 0) {
                const waiting = document.createElement('div');
                waiting.className = 'log-line text-info';
                waiting.textContent = this.scanStatus === 'queued'
                    ? tr('sp.accepted', 'Scan accepted. Waiting for the worker to start.')
                    : tr('sp.worker_connected', 'The scan worker is connected. Execution events will appear here.');
                this.elements.logTerminal.appendChild(waiting);
            }
            this.lastLogSnapshot = logSnapshot;
            if (wasAtBottom) this.elements.logTerminal.scrollTop = this.elements.logTerminal.scrollHeight;
        }
    }

    _createLogElement(rawText) {
        const div = document.createElement('div');
        div.className = 'log-line';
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

        const lowerText = safeText.toLowerCase();
        let colorClass = 'text-light';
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
        if (!['completed', 'partial', 'error', 'aborted'].includes(status)) return;
        this.isFinished = true;
        if (this.pollTimer) window.clearTimeout(this.pollTimer);
        if (this.navigationProbeTimer) window.clearTimeout(this.navigationProbeTimer);
        if (this.elapsedTimer) window.clearInterval(this.elapsedTimer);
        this._updateStatusLabel(status);
        if (this.elements.abortBtn) {
            this.elements.abortBtn.disabled = true;
            this.elements.abortBtn.textContent = status === 'completed'
                ? tr('sp.scan_complete', 'Scan completed')
                : status === 'partial' ? tr('sp.scan_partial', 'Partially completed') : tr('sp.session_ended', 'Session ended');
        }
        if (this.elements.progressBar) this.elements.progressBar.classList.remove('progress-bar-animated');
        const destination = data.results_url || this.resultsUrl;
        if (destination) {
            try {
                const resultUrl = new URL(destination, window.location.origin);
                if (resultUrl.origin === window.location.origin && resultUrl.pathname.startsWith('/results/')) {
                    window.setTimeout(() => window.location.replace(resultUrl.href), 350);
                }
            } catch (error) {
                console.warn('[Progress] Ignoring invalid results URL.', error);
            }
        } else {
            this._setText(this.elements.lastUpdate, tr('sp.opening_report', 'Scan completed; opening the saved report automatically.'));
        }
    }

    _setupAbortAction() {
        if (!this.elements.abortBtn) return;
        this.elements.abortBtn.addEventListener('click', async () => {
            if (this.abortRequested || this.isFinished) return;
            if (!window.confirm(tr('sp.confirm_abort', 'Abort the assessment now? The engine will save the results completed so far.'))) return;

            const button = this.elements.abortBtn;
            const originalMarkup = button.innerHTML;
            button.disabled = true;
            button.setAttribute('aria-busy', 'true');
            button.textContent = tr('sp.abort_sending', 'Sending the abort request...');

            const controller = new AbortController();
            const timeout = window.setTimeout(() => controller.abort(), 15000);
            try {
                const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
                const response = await fetch(this.abortUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    cache: 'no-store',
                    signal: controller.signal,
                    headers: { 'X-CSRFToken': csrfToken, 'Accept': 'application/json' }
                });
                const result = await response.json().catch(() => ({}));
                const accepted = ['success', 'already_finished'].includes(result.status);
                if ((!response.ok && result.status !== 'already_finished') || !accepted) {
                    throw new Error(result.message || 'Abort request was rejected.');
                }

                this.abortRequested = true;
                button.textContent = result.scan_status === 'aborting'
                    ? tr('sp.abort_received', 'Abort request received; saving results...')
                    : tr('sp.abort_verifying', 'Abort request accepted; verifying status...');
                this._fetchStatus();
            } catch (error) {
                console.error('[Progress] Abort request failed:', error);
                button.disabled = false;
                button.removeAttribute('aria-busy');
                button.innerHTML = originalMarkup;
                this.abortRequested = false;
                window.alert(tr('sp.abort_failed', 'Could not send the abort request. Status updates continue; you can retry.'));
            } finally {
                window.clearTimeout(timeout);
            }
        });
    }

    _onVisibilityChange() {
        if (!document.hidden && !this.isFinished && !this.isDisposed) {
            this._fetchStatus();
            if (this.navigationProbeTimer) window.clearTimeout(this.navigationProbeTimer);
            this.navigationProbeTimer = null;
            this._scheduleNavigationProbe(1000);
        }
    }

    _onPageHide() {
        this.dispose();
    }

    dispose() {
        this.isDisposed = true;
        if (this.pollTimer) window.clearTimeout(this.pollTimer);
        if (this.navigationProbeTimer) window.clearTimeout(this.navigationProbeTimer);
        if (this.elapsedTimer) window.clearInterval(this.elapsedTimer);
        if (this.requestTimeout) window.clearTimeout(this.requestTimeout);
        if (this.abortController) this.abortController.abort();
        document.removeEventListener('visibilitychange', this._onVisibilityChange);
    }
}

function bootstrapScanProgress() {
    if (window.__ethicalScanProgressManager) return;
    const container = document.getElementById('scan-progress-page');
    if (!container) return;

    try {
        window.__ethicalScanProgressManager = new ScanProgressManager('scan-progress-page');
        window.__ethicalScanProgressLoaded = true;
        if (window.__ethicalScanProgressWatchdog) {
            window.clearTimeout(window.__ethicalScanProgressWatchdog);
            window.__ethicalScanProgressWatchdog = null;
        }
    } catch (error) {
        console.error('[Progress] Monitor initialization failed.', error);
        const connection = document.getElementById('status-connection');
        const connectionText = document.getElementById('status-connection-text');
        const lastUpdate = document.getElementById('scan-last-update');
        if (connection) connection.dataset.state = 'offline';
        if (connectionText) connectionText.textContent = tr('sp.monitor_failed', 'Could not start scan monitoring');
        if (lastUpdate) lastUpdate.textContent = tr('sp.monitor_boot_failed', 'Status monitor failed to start; reload the page in a moment.');
    }
}

// The script is normally loaded near </body>, but cached/navigation and
// partial-render paths can execute it after DOMContentLoaded. Handle both.
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapScanProgress, { once: true });
} else {
    bootstrapScanProgress();
}
