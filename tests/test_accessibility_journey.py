"""Accessibility contracts for the main scan journey."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_main_navigation_has_skip_link_and_accessible_controls():
    base = (ROOT / "scanner" / "templates" / "base.html").read_text(encoding="utf-8")

    assert 'href="#main-content"' in base
    assert '<main id="main-content"' in base
    assert "aria-label=\"{{ t('common.primary_nav') }}\"" in base
    assert 'aria-controls="navbarMain"' in base
    assert 'aria-expanded="false"' in base
    assert "aria-label=\"{{ t('common.close') }}\"" in base
    assert 'aria-live="polite"' in base


def test_scan_progress_bar_announces_live_percentage():
    template = (ROOT / "scanner" / "templates" / "scan_progress.html").read_text(encoding="utf-8")
    script = (ROOT / "scanner" / "static" / "js" / "scan_progress.js").read_text(encoding="utf-8")

    assert 'aria-valuemin="0"' in template
    assert 'aria-valuemax="100"' in template
    assert 'aria-valuenow="0"' in template
    assert "setAttribute('aria-valuenow'" in script
    assert "setAttribute('aria-valuetext'" in script
