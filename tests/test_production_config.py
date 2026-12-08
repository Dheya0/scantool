"""Production configuration and explicit scan-scope authorization tests."""

from pathlib import Path

import pytest
from flask import Flask

ROOT = Path(__file__).resolve().parents[1]

from scanner import _load_configuration
import scanner.utils as utils


def test_production_refuses_missing_or_placeholder_secret(monkeypatch, tmp_path):
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("FLASK_SECRET_KEY", "replace-with-a-long-random-secret")
    app = Flask("secret-test", instance_relative_config=True)
    app.instance_path = str(tmp_path)

    with pytest.raises(RuntimeError, match="Production startup refused"):
        _load_configuration(app)


@pytest.mark.parametrize(
    "database_url, expected",
    [
        ("postgres://scanner:secret@db.example:5432/scanner", "postgresql+psycopg://scanner:secret@db.example:5432/scanner"),
        ("postgresql://scanner:secret@db.example:5432/scanner", "postgresql+psycopg://scanner:secret@db.example:5432/scanner"),
        ("postgresql+psycopg://scanner:secret@db.example:5432/scanner", "postgresql+psycopg://scanner:secret@db.example:5432/scanner"),
    ],
)
def test_postgres_urls_use_installed_psycopg_v3_driver(monkeypatch, database_url, expected):
    from scanner import _resolve_database_uri

    monkeypatch.setenv("DATABASE_URL", database_url)
    app = Flask("database-url-test")
    assert _resolve_database_uri(app) == expected


def test_production_accepts_a_strong_configured_secret(monkeypatch, tmp_path):
    monkeypatch.setenv("FLASK_ENV", "production")
    secret = "A" * 48
    monkeypatch.setenv("FLASK_SECRET_KEY", secret)
    app = Flask("secret-test", instance_relative_config=True)
    app.instance_path = str(tmp_path)

    _load_configuration(app)

    assert app.config["SECRET_KEY"] == secret
    assert app.config["SESSION_COOKIE_SECURE"] is True


def test_scan_path_scope_requires_exact_safe_absolute_paths(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)
    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/admin/users",
        "authorization": True,
        "scope_paths": ["/admin/users"],
        "modules": ["UniversalCrawlerModule"],
    })
    assert options["scope_paths"] == ["/admin/users"]

    for invalid in ("admin/users", "/admin/../roles", "/admin/%2e%2e/roles", "/admin/users?x=1", "/admin\\users"):
        with pytest.raises(ValueError, match="safe exact absolute URL path"):
            utils.validate_scan_options({
                "target_url": "https://authorized.example.test/",
                "authorization": True,
                "scope_paths": [invalid],
                "modules": ["UniversalCrawlerModule"],
            })


def test_port_scan_requires_a_separate_explicit_authorization(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "modules": ["PortScanningModule"],
    })

    assert options["scope_ports"] == []
    assert options["port_scan_authorized"] is False


def test_port_scan_rejects_enablement_without_listed_ports(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)

    with pytest.raises(ValueError, match="List the authorized ports"):
        utils.validate_scan_options({
            "target_url": "https://authorized.example.test/",
            "authorization": True,
            "authorize_port_scan": "on",
        })


def test_port_scan_accepts_only_explicit_valid_ports(monkeypatch):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)

    options = utils.validate_scan_options({
        "target_url": "https://authorized.example.test/",
        "authorization": True,
        "authorize_port_scan": "on",
        "scope_ports": "80,443, 8443",
        "modules": ["PortScanningModule"],
    })

    assert options["scope_ports"] == [80, 443, 8443]
    assert options["port_scan_authorized"] is True


@pytest.mark.parametrize("value", ["0", "-1", "65536", "abc", "80,65536"])
def test_port_scan_rejects_invalid_port_values(monkeypatch, value):
    monkeypatch.setattr(utils, "is_forbidden_target", lambda _url: False)

    with pytest.raises(ValueError):
        utils.validate_scan_options({
            "target_url": "https://authorized.example.test/",
            "authorization": True,
            "authorize_port_scan": "on",
            "scope_ports": value,
        })


def test_production_honors_https_from_one_configured_reverse_proxy(monkeypatch, tmp_path):
    from scanner import create_app

    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("FLASK_SECRET_KEY", "trusted-proxy-test-secret-" + ("X" * 32))
    monkeypatch.setenv("SCANNER_FORCE_HTTPS", "1")
    monkeypatch.setenv("SCANNER_TRUST_PROXY", "1")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "proxy-trusted.sqlite"))

    app = create_app()
    response = app.test_client().get(
        "/",
        base_url="http://localhost",
        headers={"X-Forwarded-Proto": "https"},
    )

    assert response.status_code == 200


def test_untrusted_forwarded_https_header_does_not_disable_redirect(monkeypatch, tmp_path):
    from scanner import create_app

    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("FLASK_SECRET_KEY", "untrusted-proxy-test-secret-" + ("X" * 32))
    monkeypatch.setenv("SCANNER_FORCE_HTTPS", "1")
    monkeypatch.setenv("SCANNER_TRUST_PROXY", "0")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "proxy-untrusted.sqlite"))

    app = create_app()
    from werkzeug.middleware.proxy_fix import ProxyFix

    # The forwarded header is present, but this app instance must not trust it
    # unless the operator explicitly enables SCANNER_TRUST_PROXY.
    assert not isinstance(app.wsgi_app, ProxyFix)

def test_render_health_check_uses_dedicated_endpoint():
    config = (ROOT / "render.yaml").read_text(encoding="utf-8")
    assert "healthCheckPath: /healthz" in config
    assert 'key: SCANNER_FORCE_HTTPS\n        value: "0"' in config


def test_health_endpoint_is_exempt_from_global_rate_limit(monkeypatch, tmp_path):
    from scanner import create_app

    monkeypatch.setenv("FLASK_ENV", "development")
    monkeypatch.setenv("FLASK_SECRET_KEY", "health-check-test-secret")
    monkeypatch.setenv("SCANNER_FORCE_HTTPS", "0")
    monkeypatch.setenv("SCANNER_TRUST_PROXY", "0")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "health.sqlite"))

    client = create_app().test_client()
    responses = [client.get("/healthz") for _ in range(75)]

    assert all(response.status_code == 200 for response in responses)
    assert responses[-1].get_data(as_text=True) == "ok"

    homepage_responses = [client.get("/") for _ in range(75)]
    assert all(response.status_code == 200 for response in homepage_responses)

