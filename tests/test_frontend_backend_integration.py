"""Cross-layer contracts for every first-party UI surface.

These checks deliberately compare Jinja endpoint references, local assets, DOM
anchors, and browser fetch URLs with the server route declarations. They do not
replace a real browser E2E run, but catch common front-end/back-end drift early.
"""
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "scanner" / "templates"
STATIC = ROOT / "scanner" / "static"


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def registered_routes():
    """Return Flask blueprint endpoints and their effective URL rules."""
    endpoints = {"static"}
    rules = set()
    for relative, blueprint, prefix in (
        ("scanner/main_routes.py", "main", ""),
        ("scanner/api_routes.py", "api_v1", "/api/v1"),
    ):
        source = read(relative)
        for route in re.finditer(
            r"@(?:main_bp|api_bp)\.route\(\s*(['\"])(.*?)\1",
            source,
            flags=re.DOTALL,
        ):
            function = re.search(
                r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                source[route.end():],
                flags=re.MULTILINE,
            )
            assert function, f"Route in {relative} has no function"
            endpoints.add(f"{blueprint}.{function.group(1)}")
            rules.add(prefix + route.group(2))
    return endpoints, rules


def test_every_template_url_for_endpoint_is_registered():
    endpoints, _ = registered_routes()
    unknown = {}
    for template in TEMPLATES.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        for endpoint in re.findall(
            r"url_for\(\s*['\"]([^'\"]+)['\"]",
            source,
        ):
            if endpoint not in endpoints:
                unknown.setdefault(template.name, set()).add(endpoint)
    assert not unknown, f"Template references unknown Flask endpoints: {unknown}"


def test_every_local_template_asset_exists():
    missing = []
    for template in TEMPLATES.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        for asset in re.findall(
            r"url_for\(\s*['\"]static['\"]\s*,\s*filename\s*=\s*['\"]([^'\"]+)['\"]",
            source,
        ):
            if not (STATIC / asset).is_file():
                missing.append(f"{template.name}: {asset}")
    assert not missing, "Template references missing static assets: " + ", ".join(missing)


def test_first_party_fetch_urls_have_matching_flask_routes():
    _, rules = registered_routes()
    missing = []
    for script in (STATIC / "js").glob("*.js"):
        if script.name == "bootstrap.bundle.min.js":
            continue
        source = script.read_text(encoding="utf-8")
        for match in re.finditer(
            r"fetch\s*\(\s*(['\"])(/[^'\"?#]*)",
            source,
        ):
            path = match.group(2)
            matches_rule = any(
                path == rule
                or (("<" in rule) and path.startswith(rule.split("<", 1)[0]))
                for rule in rules
            )
            if not matches_rule:
                missing.append(f"{script.name}: {path}")
    assert not missing, "Browser fetch URL has no matching Flask route: " + ", ".join(missing)


def test_interactive_pages_keep_their_required_dom_contracts():
    contracts = {
        "index.html": {
            "ids": {"scan-form", "ai-recon-btn", "target_url"},
            "scripts": {"js/index.js"},
        },
        "login.html": {
            "ids": {"identifier", "login-password"},
            "scripts": {"js/auth.js"},
        },
        "register.html": {
            "ids": {
                "password-input", "confirm-password-input",
                "password-strength-progress", "req-length", "req-upper",
                "req-lower", "req-number", "req-special",
            },
            "scripts": {"js/auth.js", "js/register.js"},
        },
        "contact.html": {
            "ids": {"message-textarea", "char-counter"},
            "scripts": {"js/contact.js"},
        },
        "profile.html": {
            "ids": {
                "settings-nav", "profile-settings", "security-settings",
                "danger-zone", "deleteAccountModal",
            },
            "scripts": {"js/profile.js"},
        },
        "setup_2fa.html": {
            "ids": {"setup-2fa-form", "otp-input", "secret-key-input", "copy-secret-btn"},
            "scripts": {"js/setup_2fa.js"},
        },
        "verify_2fa.html": {
            "ids": {"2fa-form", "otp-input", "submit-btn"},
            "scripts": {"js/verfiy_2fa.js"},
        },
        "scan_progress.html": {
            "ids": {"btn-abort-scan", "scan-status", "status-connection", "log-terminal"},
            "scripts": {"js/scan_progress.js"},
        },
        "site_map.html": {
            "ids": {
                "site-map-data", "site-map-svg", "site-map-viewport",
                "map-reset", "map-zoom-in", "map-zoom-out",
                "critical-route-authorization-form",
            },
            "scripts": {"js/site_map.js"},
        },
    }
    for page, contract in contracts.items():
        source = read(f"scanner/templates/{page}")
        ids = set(re.findall(r"\bid=['\"]([^'\"]+)['\"]", source))
        assert contract["ids"] <= ids, (
            f"{page} is missing DOM IDs consumed by its page controller: "
            f"{sorted(contract['ids'] - ids)}"
        )
        scripts = set(re.findall(
            r"filename\s*=\s*['\"](js/[^'\"]+)['\"]",
            source,
        ))
        assert contract["scripts"] <= scripts, (
            f"{page} does not load its expected controller(s): "
            f"{sorted(contract['scripts'] - scripts)}"
        )
