"""Deep regressions for the crawler and evidence-led discovery pipeline."""
import asyncio
import logging
from types import SimpleNamespace
from urllib.parse import urlparse

from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule
from scanner.modules.DeepDiscoveryModule import DeepDiscoveryModule


class FakeRequestsResponse:
    def __init__(self, body, content_type="text/html", status=200):
        self.status_code = status
        self.headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body.encode("utf-8"))),
        }
        self.encoding = "utf-8"
        self.body = body
        self.closed = False

    @property
    def text(self):
        return self.body

    def iter_content(self, chunk_size=8192):
        data = self.body.encode("utf-8")
        for index in range(0, len(data), chunk_size):
            yield data[index:index + chunk_size]

    def close(self):
        self.closed = True


class FakeDiscoveryContext:
    def __init__(self, target_url="https://app.example/"):
        self.target_url = target_url
        self.options = {}
        self.remaining_scan_seconds = 30.0
        self.shared = {
            "urls_found": set(),
            "asset_references": set(),
            "js_endpoints": set(),
            "apis_found": set(),
            "forms_found": [],
        }
        self.responses = {}
        self.calls = []
        self.findings = []

    def is_in_scope(self, url):
        try:
            parsed = urlparse(url)
            return (
                parsed.scheme in {"http", "https"}
                and parsed.hostname in {"app.example", "api.app.example"}
            )
        except (TypeError, ValueError):
            return False

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def make_request(self, method, url, **kwargs):
        self.calls.append((method.upper(), url, kwargs))
        return self.responses.get(url)

    def resolve_outbound_endpoint(self, *_args):
        return SimpleNamespace(addresses=("93.184.216.34",), port=443)

    def consume_network_operation(self, _kind):
        return True

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _crawler(context):
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.context = context
    crawler.logger = logging.getLogger("deep-crawler-tests")
    crawler.polite_delay = 0
    crawler.max_depth = 2
    crawler.dynamic_analysis = False
    crawler.urls_found = context.shared["urls_found"]
    crawler.forms_found = context.shared["forms_found"]
    crawler.js_endpoints = context.shared["js_endpoints"]
    crawler.apis_found = context.shared["apis_found"]
    crawler.assets_found = context.shared["asset_references"]
    crawler.scripts_parsed = set()
    crawler.robot_parsers = {}
    crawler._save_state_to_context = lambda: None
    crawler._is_valid_target = lambda url: context.is_in_scope(url)
    return crawler


def test_async_crawler_reads_scan_time_budget_as_context_property(monkeypatch):
    import importlib

    module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    monkeypatch.setattr(module, "aiohttp", SimpleNamespace(
        ClientTimeout=lambda **kwargs: kwargs
    ))
    monkeypatch.setattr(module, "is_stateful_request_target", lambda _url: False)
    monkeypatch.setattr(module, "is_critical_route_active_test_allowed", lambda *_args: True)

    context = FakeDiscoveryContext()
    crawler = _crawler(context)

    class AsyncContent:
        async def iter_chunked(self, _size):
            yield b"<html><a href='/account'>Account</a></html>"

    class AsyncResponse:
        status = 200
        headers = {"Content-Type": "text/html; charset=utf-8", "Content-Length": "47"}
        charset = "utf-8"
        content = AsyncContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    class AsyncSession:
        def get(self, *_args, **_kwargs):
            return AsyncResponse()

    body, content_type = asyncio.run(
        crawler._fetch_async(AsyncSession(), "https://app.example/")
    )

    assert body == "<html><a href='/account'>Account</a></html>"
    assert content_type.startswith("text/html")


def test_async_crawler_rejects_oversized_decompressed_body(monkeypatch):
    import importlib

    module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    monkeypatch.setattr(module, "MAX_DOCUMENT_BYTES", 4)
    monkeypatch.setattr(module, "aiohttp", SimpleNamespace(
        ClientTimeout=lambda **kwargs: kwargs
    ))
    monkeypatch.setattr(module, "is_stateful_request_target", lambda _url: False)
    monkeypatch.setattr(module, "is_critical_route_active_test_allowed", lambda *_args: True)

    crawler = _crawler(FakeDiscoveryContext())

    class AsyncContent:
        async def iter_chunked(self, _size):
            yield b"1234"
            yield b"56789"

    class AsyncResponse:
        status = 200
        headers = {"Content-Type": "text/html", "Content-Length": "4"}
        charset = "utf-8"
        content = AsyncContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    class AsyncSession:
        def get(self, *_args, **_kwargs):
            return AsyncResponse()

    body, content_type = asyncio.run(
        crawler._fetch_async(AsyncSession(), "https://app.example/")
    )
    assert body is None
    assert content_type == ""


def test_javascript_endpoint_extraction_never_publishes_external_hosts():
    context = FakeDiscoveryContext()
    crawler = _crawler(context)
    endpoints = crawler._extract_js_endpoints(
        """
        fetch('/api/orders');
        axios.get('https://outside.example/api/private');
        fetch('//outside.example/graphql');
        fetch('/account/profile');
        """,
        "https://app.example/static/app.js",
    )
    assert "https://app.example/api/orders" in endpoints
    assert "https://app.example/account/profile" in endpoints
    assert all(urlparse(url).hostname == "app.example" for url in endpoints)


def test_sync_fallback_crawls_external_javascript_assets_and_extracts_routes(monkeypatch):
    import importlib

    module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    monkeypatch.setattr(module, "is_stateful_request_target", lambda _url: False)
    monkeypatch.setattr(module, "is_critical_route_active_test_allowed", lambda *_args: True)

    context = FakeDiscoveryContext()
    context.responses = {
        "https://app.example/": FakeRequestsResponse(
            '<html><script src="/assets/app.js"></script></html>'
        ),
        "https://app.example/assets/app.js": FakeRequestsResponse(
            "fetch('/api/orders'); fetch('https://outside.example/private');",
            content_type="application/javascript",
        ),
    }
    crawler = _crawler(context)

    crawler._crawl_static_sync("https://app.example/")

    assert "https://app.example/assets/app.js" in context.shared["asset_references"]
    assert "https://app.example/api/orders" in crawler.js_endpoints
    assert not any("outside.example" in url for url in crawler.js_endpoints)
    assert {call[1] for call in context.calls} >= {
        "https://app.example/",
        "https://app.example/assets/app.js",
    }


def test_form_discovery_redacts_credentials_and_keeps_distinct_same_action_forms():
    from bs4 import BeautifulSoup

    context = FakeDiscoveryContext()
    crawler = _crawler(context)
    html = """
    <form id="login" action="/session" method="post">
      <input name="username" value="operator">
      <input name="password" type="password" value="do-not-store">
      <input name="csrf_token" type="hidden" value="csrf-secret">
    </form>
    <form id="recovery" action="/session" method="post">
      <input name="email" type="email" value="private@example.test">
      <input name="recovery_reason" value="account">
    </form>
    """
    crawler._extract_from_content(html, "https://app.example/", "text/html")

    assert len(crawler.forms_found) == 2
    login_fields = {item["name"]: item for item in crawler.forms_found[0]["inputs"]}
    recovery_fields = {item["name"]: item for item in crawler.forms_found[1]["inputs"]}
    assert login_fields["username"]["value"] == "operator"
    assert login_fields["password"]["value"] == ""
    assert login_fields["csrf_token"]["value"] == ""
    assert recovery_fields["email"]["value"] == ""
    assert recovery_fields["recovery_reason"]["value"] == "account"
    assert "do-not-store" not in repr(crawler.forms_found)
    assert "csrf-secret" not in repr(crawler.forms_found)
    assert "private@example.test" not in repr(crawler.forms_found)


class FakeDeepDiscoveryContext(FakeDiscoveryContext):
    def __init__(self):
        super().__init__()
        self.shared["asset_references"] = {"https://app.example/assets/app.js"}
        self.responses = {
            "https://app.example/robots.txt": FakeRequestsResponse(
                "\\n".join([
                    "User-agent: *",
                    "Disallow: /admin",
                    "Sitemap: https://app.example/maps/index.xml",
                    "",
                ]),
                content_type="text/plain",
            ),
            "https://app.example/maps/index.xml": FakeRequestsResponse(
                "<sitemapindex><sitemap><loc>https://app.example/maps/part.xml</loc></sitemap></sitemapindex>",
                content_type="application/xml",
            ),
            "https://app.example/maps/part.xml": FakeRequestsResponse(
                "<urlset><url><loc>https://app.example/account</loc></url>"
                "<url><loc>https://outside.example/steal</loc></url></urlset>",
                content_type="application/xml",
            ),
            "https://app.example/assets/app.js": FakeRequestsResponse(
                "fetch('/api/orders'); const route='/account/profile'; "
                "const graph='/graphql'; const remote='https://outside.example/graphql';",
                content_type="application/javascript",
            ),
            "https://app.example/openapi.json": FakeRequestsResponse(
                '{"openapi":"3.1.0","paths":{"/health":{"get":{}}}}',
                content_type="application/json",
            ),
        }


def test_deep_discovery_uses_robots_sitemap_directives_and_never_finds_vulns_from_inventory():
    context = FakeDeepDiscoveryContext()
    module = DeepDiscoveryModule(context)

    module.run()

    assert "https://app.example/maps/index.xml" in {
        url for _method, url, _kwargs in context.calls
    }
    assert "https://app.example/maps/part.xml" in {
        url for _method, url, _kwargs in context.calls
    }
    assert "https://app.example/account" in context.shared["urls_found"]
    assert "https://outside.example/steal" not in context.shared["urls_found"]
    assert "/admin" in context.shared["robots_route_candidates"][0]["path"]
    assert "https://app.example/api/orders" in context.shared["js_endpoints"]
    assert "https://app.example/account/profile" in context.shared["js_endpoints"]
    assert "https://app.example/graphql" in context.shared["js_endpoints"]
    assert not any("outside.example" in url for url in context.shared["js_endpoints"])
    assert context.shared["deep_discovery_summary"]["vulnerabilities_reported_by_discovery"] == 0
    assert context.findings == []
