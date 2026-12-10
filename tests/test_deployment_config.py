"""Deployment configuration must follow the single maintained release branch."""

from pathlib import Path

import preview_supervisor


ROOT = Path(__file__).resolve().parents[1]


def test_render_blueprint_tracks_main_and_uses_the_preview_supervisor():
    blueprint = (ROOT / "render.yaml").read_text(encoding="utf-8")

    assert "branch: main" in blueprint
    assert "branch: release/" not in blueprint
    assert "dockerCommand: python preview_supervisor.py" in blueprint
    assert "ethical-security-scanner-preview" in blueprint


def test_obsolete_nested_render_blueprint_is_removed():
    assert not (ROOT / "scanner" / "render.yaml").exists()


def test_supervisor_supports_isolated_web_worker_and_preview_roles():
    assert preview_supervisor.resolve_role({"SCANNER_ROLE": "web"}) == "web"
    assert preview_supervisor.resolve_role({"SCANNER_ROLE": "worker"}) == "worker"
    assert preview_supervisor.resolve_role({}) == "combined-preview"


def test_worker_command_uses_the_configured_queue():
    assert preview_supervisor.worker_command({
        "REDIS_URL": "redis://localhost:6379/0",
        "SCAN_QUEUE_NAME": "scans-ci",
    }) == ["rq", "worker", "--with-scheduler", "--url", "redis://localhost:6379/0", "scans-ci"]


def test_worker_shutdown_grace_is_bounded_and_web_shutdown_is_short():
    assert preview_supervisor.shutdown_timeout("worker", {"SCANNER_WORKER_SHUTDOWN_GRACE_SECONDS": "999"}) == 300
    assert preview_supervisor.shutdown_timeout("worker", {"SCANNER_WORKER_SHUTDOWN_GRACE_SECONDS": "12"}) == 12
    assert preview_supervisor.shutdown_timeout("web", {"SCANNER_WORKER_SHUTDOWN_GRACE_SECONDS": "999"}) == 8
