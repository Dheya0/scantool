/* AEGIS — Ethical Web Scanner · shared interaction & appearance controller. */
(() => {
  'use strict';

  const root = document.documentElement;
  const themeButtonSelector = '[data-theme-toggle]';
  const storageKeys = ['aegis_theme', 'scanner_theme', 'theme'];

  function label(key, fallback) {
    return (window.AEGIS_I18N && window.AEGIS_I18N.t(key)) || fallback;
  }

  function readTheme() {
    try {
      for (const key of storageKeys) {
        const value = window.localStorage.getItem(key);
        if (value === 'light' || value === 'dark') return value;
      }
    } catch (_) { /* Storage can be unavailable in hardened browser contexts. */ }
    return root.getAttribute('data-bs-theme') === 'light' ? 'light' : 'dark';
  }

  function applyTheme(value, persist = false) {
    const theme = value === 'light' ? 'light' : 'dark';
    root.setAttribute('data-bs-theme', theme);
    const nextLabel = theme === 'dark' ? label('theme.light', 'تفعيل المظهر الفاتح')
                                       : label('theme.dark', 'تفعيل المظهر الداكن');
    document.querySelectorAll(themeButtonSelector).forEach((button) => {
      const icon = button.querySelector('[data-theme-icon]') || button.querySelector('i');
      if (icon) {
        icon.className = theme === 'dark' ? 'bi bi-sun-fill' : 'bi bi-moon-stars-fill';
      }
      button.setAttribute('aria-label', nextLabel);
      button.setAttribute('title', nextLabel);
      button.setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
      button.dataset.theme = theme;
    });
    if (persist) {
      try {
        window.localStorage.setItem('aegis_theme', theme);
        window.localStorage.setItem('scanner_theme', theme);
        window.localStorage.setItem('theme', theme);
      } catch (_) { /* The current page theme remains usable without persistence. */ }
    }
    document.dispatchEvent(new CustomEvent('aegis:themechange', {
      detail: { theme }
    }));
  }

  function initializeTheme() {
    applyTheme(readTheme(), false);
    document.querySelectorAll(themeButtonSelector).forEach((button) => {
      if (button.dataset.themeBound === 'true') return;
      button.dataset.themeBound = 'true';
      button.addEventListener('click', () => {
        const current = root.getAttribute('data-bs-theme');
        applyTheme(current === 'dark' ? 'light' : 'dark', true);
      });
    });
  }

  function initializeToasts(scope = document) {
    scope.querySelectorAll('.toast').forEach((element) => {
      if (element.dataset.sharedToastBound) return;
      element.dataset.sharedToastBound = 'true';
      try {
        if (window.bootstrap && window.bootstrap.Toast) {
          window.bootstrap.Toast.getOrCreateInstance(element, {
            autohide: true,
            delay: 6500
          }).show();
        } else {
          window.setTimeout(() => element.classList.remove('show'), 6500);
        }
      } catch (error) {
        console.warn('[AEGIS] Toast initialization failed.', error);
      }
    });
  }

  function initializeTooltips(scope = document) {
    if (!window.bootstrap || !window.bootstrap.Tooltip) return;
    scope.querySelectorAll('[data-bs-toggle="tooltip"]').forEach((element) => {
      try {
        window.bootstrap.Tooltip.getOrCreateInstance(element);
      } catch (error) {
        console.warn('[AEGIS] Tooltip initialization failed.', error);
      }
    });
  }

  function initialize(scope = document) {
    initializeTheme();
    initializeToasts(scope);
    initializeTooltips(scope);
  }

  window.App = window.App || {};
  window.App.reinitialize = initialize;
  window.AegisUI = window.AegisUI || {};
  window.AegisUI.applyTheme = applyTheme;
  window.AegisUI.getTheme = () => root.getAttribute('data-bs-theme') || 'dark';
  /* Backwards-compatible alias for legacy page scripts. */
  window.EthicalScannerUI = window.AegisUI;

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => initialize(document), { once: true });
  } else {
    initialize(document);
  }
})();
