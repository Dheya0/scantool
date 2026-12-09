"""Deployment configuration must follow the single maintained release branch."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_render_blueprint_tracks_main_and_uses_the_preview_supervisor():
    blueprint = (ROOT / "render.yaml").read_text(encoding="utf-8")

    assert "branch: main" in blueprint
    assert "branch: release/" not in blueprint
    assert "dockerCommand: python preview_supervisor.py" in blueprint
    assert "ethical-security-scanner-preview" in blueprint


def test_obsolete_nested_render_blueprint_is_removed():
    assert not (ROOT / "scanner" / "render.yaml").exists()
