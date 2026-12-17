/* AEGIS — Ethical Web Scanner · command palette & shortcuts (bilingual AR/EN).
   Global Ctrl+K palette: fuzzy actions, full keyboard nav, focus trap.
   Alt+D dashboard · Alt+M site maps · Alt+T theme · Alt+L language. */
(() => {
  'use strict';

  const body = document.body;
  const routes = {
    dashboard: body.dataset.routeDashboard || '',
    sitemaps: body.dataset.routeSitemaps || '',
    profile: body.dataset.routeProfile || '',
    login: body.dataset.routeLogin || '',
    register: body.dataset.routeRegister || '',
    privacy: body.dataset.routePrivacy || '',
    contact: body.dataset.routeContact || ''
  };
  const authenticated = body.dataset.authenticated === 'true';

  const t = (key, fallback) => (window.AEGIS_I18N && window.AEGIS_I18N.t(key)) || fallback;
  const lang = () => (window.AEGIS_I18N && window.AEGIS_I18N.currentLang()) || 'ar';

  function switchLanguage() {
    const target = lang() === 'ar' ? 'en' : 'ar';
    const url = new URL(window.location.href);
    url.searchParams.set('lang', target);
    window.location.assign(url.toString());
  }

  /* ----- Action registry ---------------------------------------------- */
  const actions = [];
  const register = (config) => actions.push(config);

  if (routes.dashboard) {
    register({
      id: 'dashboard', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-grid-1x2-fill', label: () => t('cmdk.a.dashboard', 'لوحة الفحص'),
      hint: 'Alt+D', keywords: ['dashboard', 'home', 'scan', 'console', 'لوحة', 'فحص', 'رئيسية'],
      run: () => { window.location.assign(routes.dashboard); }
    });
  }
  if (authenticated && routes.sitemaps) {
    register({
      id: 'sitemaps', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-diagram-3-fill', label: () => t('cmdk.a.sitemaps', 'خرائط المواقع وذاكرتها'),
      hint: 'Alt+M', keywords: ['map', 'sites', 'memory', 'profile', 'خرائط', 'ذاكرة', 'مواقع'],
      run: () => { window.location.assign(routes.sitemaps); }
    });
  }
  if (authenticated && routes.profile) {
    register({
      id: 'profile', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-person-gear-fill', label: () => t('cmdk.a.profile', 'إدارة الحساب'),
      hint: '', keywords: ['account', 'settings', 'profile', 'حساب', 'إعدادات', 'ملف'],
      run: () => { window.location.assign(routes.profile); }
    });
  }
  register({
    id: 'focus-target', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-crosshair2', label: () => t('cmdk.a.focus_target', 'فحص جديد — تحديد الهدف'),
    hint: '', keywords: ['new', 'target', 'url', 'start', 'فحص', 'هدف', 'رابط', 'ابدأ'],
    visible: () => Boolean(document.getElementById('target_url')),
    run: () => {
      const field = document.getElementById('target_url');
      field.focus();
      field.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  });
  if (!authenticated && routes.login) {
    register({
      id: 'login', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-box-arrow-in-left', label: () => t('cmdk.a.login', 'تسجيل الدخول'),
      hint: '', keywords: ['login', 'signin', 'دخول', 'تسجيل'],
      run: () => { window.location.assign(routes.login); }
    });
  }
  if (!authenticated && routes.register) {
    register({
      id: 'register', group: () => t('cmdk.group.navigate', 'التنقل'), icon: 'bi bi-person-plus-fill', label: () => t('cmdk.a.register', 'إنشاء حساب جديد'),
      hint: '', keywords: ['register', 'signup', 'account', 'حساب', 'تسجيل', 'جديد'],
      run: () => { window.location.assign(routes.register); }
    });
  }
  register({
    id: 'theme', group: () => t('cmdk.group.prefs', 'التفضيلات'), icon: 'bi bi-circle-half', label: () => t('cmdk.a.theme', 'تبديل المظهر (داكن / فاتح)'),
    hint: 'Alt+T', keywords: ['theme', 'dark', 'light', 'appearance', 'مظهر', 'ليلي', 'نهاري', 'فاتح', 'داكن'],
    run: () => {
      const toggle = document.querySelector('[data-theme-toggle]');
      if (toggle) toggle.click();
    }
  });
  register({
    id: 'language', group: () => t('cmdk.group.prefs', 'التفضيلات'), icon: 'bi bi-translate', label: () => t('cmdk.a.language', 'التبديل إلى العربية'),
    hint: 'Alt+L', keywords: ['language', 'english', 'arabic', 'لغة', 'انجليزي', 'عربي', 'ترجمة'],
    run: () => switchLanguage()
  });
  if (routes.privacy) {
    register({
      id: 'privacy', group: () => t('cmdk.group.prefs', 'التفضيلات'), icon: 'bi bi-shield-check', label: () => t('cmdk.a.privacy', 'سياسة الخصوصية'),
      hint: '', keywords: ['privacy', 'policy', 'خصوصية', 'سياسة'],
      run: () => { window.location.assign(routes.privacy); }
    });
  }
  if (routes.contact) {
    register({
      id: 'contact', group: () => t('cmdk.group.prefs', 'التفضيلات'), icon: 'bi bi-life-preserver', label: () => t('cmdk.a.contact', 'الدعم الفني'),
      hint: '', keywords: ['support', 'help', 'contact', 'دعم', 'مساعدة', 'اتصال'],
      run: () => { window.location.assign(routes.contact); }
    });
  }

  /* ----- Fuzzy matcher ------------------------------------------------- */
  function score(action, query) {
    if (!query) return 1;
    const needle = query.trim().toLowerCase();
    if (!needle) return 1;
    const label = typeof action.label === 'function' ? action.label() : action.label;
    const haystack = (label + ' ' + action.keywords.join(' ')).toLowerCase();
    if (haystack.startsWith(needle)) return 100;
    const idx = haystack.indexOf(needle);
    if (idx !== -1) return 60 - Math.min(idx, 30);
    let cursor = 0;
    let matched = 0;
    for (const ch of needle) {
      if (ch === ' ') continue;
      cursor = haystack.indexOf(ch, cursor);
      if (cursor === -1) return 0;
      cursor += 1;
      matched += 1;
    }
    return 15 + matched;
  }

  function availableActions() {
    return actions.filter((action) => !action.visible || action.visible());
  }

  /* ----- DOM ------------------------------------------------------------ */
  const ui = {};
  const state = { query: '', active: 0, items: [] };
  let lastFocused = null;

  function buildPalette() {
    const backdrop = document.createElement('div');
    backdrop.className = 'aegis-cmdk-backdrop';
    backdrop.setAttribute('hidden', '');

    const dialog = document.createElement('div');
    dialog.className = 'aegis-cmdk-dialog';
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-label', t('cmdk.search_label', 'لوحة الأوامر السريعة'));

    const search = document.createElement('div');
    search.className = 'aegis-cmdk-search';

    const searchIcon = document.createElement('i');
    searchIcon.className = 'bi bi-search';
    searchIcon.setAttribute('aria-hidden', 'true');

    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'aegis-cmdk-input';
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'aegis-cmdk-list');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-label', t('cmdk.input_label', 'ابحث عن إجراء أو صفحة'));
    input.placeholder = t('cmdk.search_placeholder', 'ابحث عن إجراء أو صفحة…');
    input.autocomplete = 'off';
    input.spellcheck = false;

    const escHint = document.createElement('span');
    escHint.className = 'aegis-cmdk-kbd';
    escHint.textContent = 'Esc';

    search.append(searchIcon, input, escHint);

    const list = document.createElement('div');
    list.className = 'aegis-cmdk-list';
    list.setAttribute('role', 'listbox');
    list.setAttribute('id', 'aegis-cmdk-list');
    list.setAttribute('aria-label', t('cmdk.list_label', 'الإجراءات المتاحة'));

    const foot = document.createElement('div');
    foot.className = 'aegis-cmdk-foot';
    const hints = [
      ['↑ ↓', t('cmdk.navigate', 'تنقل')],
      ['Enter', t('cmdk.run', 'تنفيذ')],
      ['Esc', t('cmdk.close', 'إغلاق')],
      ['Ctrl K', t('cmdk.palette', 'لوحة الأوامر')]
    ];
    for (const [keys, labelText] of hints) {
      const span = document.createElement('span');
      const kbd = document.createElement('kbd');
      kbd.textContent = keys;
      span.append(kbd, document.createTextNode(labelText));
      foot.append(span);
    }

    dialog.append(search, list, foot);
    backdrop.append(dialog);

    backdrop.addEventListener('mousedown', (event) => {
      if (event.target === backdrop) close();
    });
    document.body.append(backdrop);

    ui.backdrop = backdrop;
    ui.dialog = dialog;
    ui.input = input;
    ui.list = list;

    input.addEventListener('input', () => {
      state.query = input.value;
      state.active = 0;
      render();
    });
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const delta = event.key === 'ArrowDown' ? 1 : -1;
        move(delta);
      } else if (event.key === 'Home') {
        event.preventDefault();
        state.active = 0;
        paint();
      } else if (event.key === 'End') {
        event.preventDefault();
        state.active = state.items.length - 1;
        paint();
      } else if (event.key === 'Enter') {
        event.preventDefault();
        runActive();
      } else if (event.key === 'Tab') {
        event.preventDefault();
      }
    });
  }

  function buildFab() {
    const fab = document.createElement('button');
    fab.type = 'button';
    fab.className = 'aegis-cmdk-fab';
    fab.setAttribute('aria-keyshortcuts', 'Control+K');
    fab.setAttribute('aria-label', t('cmdk.fab', 'أوامر سريعة'));
    fab.title = t('cmdk.palette', 'لوحة الأوامر') + ' (Ctrl+K)';

    const icon = document.createElement('i');
    icon.className = 'bi bi-command';
    icon.setAttribute('aria-hidden', 'true');

    const labelSpan = document.createElement('span');
    labelSpan.textContent = t('cmdk.fab', 'أوامر سريعة');

    const kbd = document.createElement('kbd');
    kbd.textContent = 'Ctrl K';

    fab.append(icon, labelSpan, kbd);
    fab.addEventListener('click', open);
    document.body.append(fab);
  }

  /* ----- Rendering ------------------------------------------------------ */
  function render() {
    const matches = availableActions()
      .map((action) => ({ action, value: score(action, state.query) }))
      .filter((entry) => entry.value > 0)
      .sort((a, b) => b.value - a.value);

    state.items = matches.map((entry) => entry.action);
    if (state.active >= state.items.length) state.active = Math.max(0, state.items.length - 1);

    ui.list.replaceChildren();
    if (!state.items.length) {
      const empty = document.createElement('div');
      empty.className = 'aegis-cmdk-empty';
      empty.textContent = state.query ? t('cmdk.empty', 'لا توجد نتائج مطابقة') : t('cmdk.empty', 'لا توجد نتائج مطابقة');
      ui.list.append(empty);
      ui.input.removeAttribute('aria-activedescendant');
      return;
    }

    /* Group headers only in browse mode; search results render flat (VS Code style). */
    let lastGroup = null;
    state.items.forEach((action, index) => {
      const group = typeof action.group === 'function' ? action.group() : action.group;
      const showHeader = !state.query && group && group !== lastGroup;
      if (showHeader) {
        lastGroup = group;
        const groupEl = document.createElement('div');
        groupEl.className = 'aegis-cmdk-group';
        groupEl.textContent = group;
        ui.list.append(groupEl);
      }

      const item = document.createElement('div');
      item.className = 'aegis-cmdk-item';
      item.setAttribute('role', 'option');
      item.id = 'aegis-opt-' + action.id;
      item.dataset.index = String(index);

      const icon = document.createElement('i');
      icon.className = action.icon;
      icon.setAttribute('aria-hidden', 'true');

      const labelEl = document.createElement('span');
      labelEl.textContent = typeof action.label === 'function' ? action.label() : action.label;

      item.append(icon, labelEl);

      if (action.hint) {
        const hint = document.createElement('span');
        hint.className = 'aegis-cmdk-item-hint';
        hint.textContent = action.hint;
        item.append(hint);
      }

      item.addEventListener('click', () => {
        state.active = index;
        runActive();
      });
      item.addEventListener('mousemove', () => {
        if (state.active !== index) {
          state.active = index;
          paint();
        }
      });
      ui.list.append(item);
    });

    paint();
  }

  function paint() {
    ui.list.querySelectorAll('.aegis-cmdk-item').forEach((item) => {
      const isActive = Number(item.dataset.index) === state.active;
      item.setAttribute('aria-selected', isActive ? 'true' : 'false');
    });
    const activeAction = state.items[state.active];
    if (activeAction) {
      ui.input.setAttribute('aria-activedescendant', 'aegis-opt-' + activeAction.id);
      const node = ui.list.querySelector('#aegis-opt-' + activeAction.id);
      if (node) node.scrollIntoView({ block: 'nearest' });
    }
  }

  function move(delta) {
    if (!state.items.length) return;
    state.active = (state.active + delta + state.items.length) % state.items.length;
    paint();
  }

  function runActive() {
    const action = state.items[state.active];
    if (!action) return;
    close();
    action.run();
  }

  /* ----- Open / close --------------------------------------------------- */
  function isOpen() {
    return ui.backdrop && !ui.backdrop.hasAttribute('hidden');
  }

  function open() {
    if (isOpen()) return;
    lastFocused = document.activeElement;
    ui.backdrop.removeAttribute('hidden');
    document.documentElement.classList.add('aegis-cmdk-open');
    state.query = '';
    state.active = 0;
    ui.input.value = '';
    render();
    ui.input.focus();
  }

  function close() {
    if (!isOpen()) return;
    ui.backdrop.setAttribute('hidden', '');
    document.documentElement.classList.remove('aegis-cmdk-open');
    if (lastFocused && typeof lastFocused.focus === 'function') lastFocused.focus();
  }

  /* ----- Global shortcuts ------------------------------------------------ */
  document.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && (event.key === 'k' || event.key === 'K')) {
      event.preventDefault();
      if (isOpen()) close();
      else open();
      return;
    }

    if (event.key === 'Escape' && isOpen()) {
      event.preventDefault();
      close();
      return;
    }

    if (event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
      if (event.code === 'KeyT') {
        event.preventDefault();
        const toggle = document.querySelector('[data-theme-toggle]');
        if (toggle) toggle.click();
      } else if (event.code === 'KeyL') {
        event.preventDefault();
        switchLanguage();
      } else if (event.code === 'KeyD' && authenticated && routes.dashboard) {
        event.preventDefault();
        window.location.assign(routes.dashboard);
      } else if (event.code === 'KeyM' && authenticated && routes.sitemaps) {
        event.preventDefault();
        window.location.assign(routes.sitemaps);
      }
    }
  });

  /* ----- Boot ------------------------------------------------------------ */
  buildPalette();
  buildFab();
})();
