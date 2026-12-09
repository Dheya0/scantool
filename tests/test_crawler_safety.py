"""Regression tests for safe crawler behavior and redirect scope enforcement."""

import logging
from types import SimpleNamespace
from urllib.parse import urlparse

from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule


def build_crawler(allowed_domains=None):
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.allowed_domains = set(allowed_domains or {"example.test"})
    crawler.logger = logging.getLogger("crawler-safety-tests")
    crawler.context = SimpleNamespace(
        is_in_scope=lambda url: any(
            (urlparse(url).hostname or "") == host
            or (urlparse(url).hostname or "").endswith("." + host)
            for host in crawler.allowed_domains
        )
    )
    # Keep tests offline and deterministic; robots policy is covered separately.
    crawler._respect_robots = lambda _url: True
    return crawler


def test_crawler_accepts_target_host_and_explicit_subdomains():
    crawler = build_crawler({"example.test"})

    assert crawler._is_valid_target("https://example.test/")
    assert crawler._is_valid_target("https://app.example.test/account")


def test_crawler_rejects_unlisted_external_hosts():
    crawler = build_crawler({"example.test"})

    assert not crawler._is_valid_target("https://example.org/")
    assert not crawler._is_valid_target("https://example.test.attacker.org/")


def test_crawler_rejects_non_web_schemes_and_binary_assets():
    crawler = build_crawler({"example.test"})

    assert not crawler._is_valid_target("file:///etc/passwd")
    assert not crawler._is_valid_target("https://example.test/image.png")


def test_scoped_redirect_allows_in_scope_destination():
    crawler = build_crawler({"example.test"})

    result = crawler._resolve_scoped_redirect(
        "https://example.test/start",
        "/account/profile"
    )

    assert result == "https://example.test/account/profile"


def test_scoped_redirect_blocks_external_destination():
    crawler = build_crawler({"example.test"})

    result = crawler._resolve_scoped_redirect(
        "https://example.test/start",
        "https://outside.example.org/landing"
    )

    assert result is None


def test_crawler_source_does_not_auto_click_page_controls():
    # Regression guard: Selenium discovery must not execute buttons/forms.
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / "scanner" / "modules" / "UniversalCrawlerModule.py"
    content = source.read_text(encoding="utf-8")

    assert "arguments[0].click()" not in content
    assert "_click_and_explore_recursively" not in content
    assert "allow_redirects=False" in content
    assert "ssl=True" in content
    assert "AiohttpScopeResolver" in content
    assert "allow_redirects=False" in content


def test_async_crawler_skips_sensitive_route_without_resolving_or_connecting():
    import asyncio

    crawler = build_crawler({"example.test"})
    crawler.polite_delay = 0
    crawler.context.options = {}
    crawler.context.resolve_outbound_endpoint = lambda *_args: (_ for _ in ()).throw(
        AssertionError("sensitive route must be rejected before DNS or connect")
    )
    crawler.context.consume_network_operation = lambda *_args: (_ for _ in ()).throw(
        AssertionError("sensitive route must not consume a network operation")
    )

    body, content_type = asyncio.run(
        crawler._fetch_async(object(), "https://example.test/admin/users")
    )

    assert body is None
    assert content_type == ""


def test_async_crawler_rechecks_sensitive_redirect_before_following_it(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    import importlib

    crawler_module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    monkeypatch.setattr(
        crawler_module,
        "aiohttp",
        SimpleNamespace(ClientTimeout=lambda **_kwargs: object()),
    )
    crawler = build_crawler({"example.test"})
    crawler.polite_delay = 0
    crawler.context.options = {}
    resolved = []
    operations = []
    crawler.context.resolve_outbound_endpoint = (
        lambda host, port, scheme, purpose: resolved.append((host, port, scheme, purpose))
        or SimpleNamespace(addresses=("93.184.216.34",), port=443)
    )
    crawler.context.consume_network_operation = lambda kind: operations.append(kind) or True
    crawler.context.remaining_scan_seconds = lambda: 10

    class RedirectResponse:
        status = 302
        headers = {"Location": "/admin/users"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    class FakeSession:
        calls = 0

        def get(self, *_args, **_kwargs):
            self.calls += 1
            return RedirectResponse()

    session = FakeSession()
    body, content_type = asyncio.run(
        crawler._fetch_async(session, "https://example.test/catalog")
    )

    assert body is None
    assert content_type == ""
    assert session.calls == 1
    assert len(resolved) == 1
    assert operations == ["crawler_http"]


def test_dynamic_browser_crawling_is_disabled_until_https_path_interception_exists():
    from pathlib import Path

    source = Path(__file__).resolve().parents[1] / "scanner" / "modules" / "UniversalCrawlerModule.py"
    content = source.read_text(encoding="utf-8")

    assert "Dynamic browser crawling is disabled" in content
    assert "is_critical_route_active_test_allowed" in content


def test_async_crawler_blocks_query_action_before_connecting():
    import asyncio

    crawler = build_crawler({"example.test"})
    crawler.polite_delay = 0
    crawler.context.options = {}
    crawler.context.resolve_outbound_endpoint = lambda *_args: (_ for _ in ()).throw(
        AssertionError("state-changing action URL must be blocked before DNS")
    )
    crawler.context.consume_network_operation = lambda *_args: (_ for _ in ()).throw(
        AssertionError("state-changing action URL must not consume a network operation")
    )

    body, content_type = asyncio.run(
        crawler._fetch_async(object(), "https://example.test/api/search?action=deleteUser")
    )
    assert body is None
    assert content_type == ""
