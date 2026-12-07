"""Tests for application-derived route discovery without static path dictionaries."""

import logging
import threading
from urllib.parse import urlparse

from scanner.modules.DirectoryBruteforceModule import DirectoryBruteforceModule


class FakeResponse:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text
        self.raw = object()
        self.closed = False

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self):
        self.target_url = "https://app.example.test/"
        self.shared = {
            "urls_found": {
                "https://app.example.test/catalog/items",
                "https://app.example.test/api/v1/users/123",
                "https://app.example.test/.env",
                "https://app.example.test/.git/HEAD",
                "https://app.example.test/api/logout",
            },
            "forms_found": [{
                "url": "https://app.example.test/forms/report",
                "method": "get",
                "inputs": [{"name": "report_id"}],
            }],
            "js_endpoints": {"https://app.example.test/api/v2/search"},
            "api_schemas": [{"paths": {"/api/v3/reports": {"get": {}}}}],
        }
        self.requests = []
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, url):
        parsed = urlparse(url)
        return parsed.scheme == "https" and parsed.hostname == "app.example.test"

    def make_request(self, method, url, **kwargs):
        self.requests.append((method, url, kwargs))
        if url.endswith("/robots.txt"):
            return FakeResponse(
                200,
                "User-agent: *\nDisallow: /private-area\nDisallow: /backup.sql\nSitemap: https://app.example.test/sitemap.xml\n",
            )
        if url.endswith("/sitemap.xml"):
            return FakeResponse(
                200,
                "<urlset><url><loc>https://app.example.test/site-pages</loc></url></urlset>",
            )
        return FakeResponse(200)


def _module(context):
    module = DirectoryBruteforceModule.__new__(DirectoryBruteforceModule)
    module.context = context
    module.logger = logging.getLogger("route-discovery-test")
    module.max_workers = 4
    module.max_paths = 100
    module._data_lock = threading.Lock()
    module._path_sources = {}
    module._sensitive_references = []
    module._stateful_route_candidates = []
    return module


def test_routes_are_inferred_from_application_evidence_not_wordlists():
    context = FakeContext()
    module = _module(context)

    paths = module._load_dynamic_wordlists()

    assert any(path.endswith("/catalog/items") for path in paths)
    assert any(path.endswith("/api/v2/search") for path in paths)
    assert any(path.endswith("/api/v3/reports") for path in paths)
    assert any(path.endswith("/site-pages") for path in paths)
    assert not any(path.endswith("/admin") for path in paths)
    assert not any(path.endswith("/.env") for path in paths)
    assert not any(path.endswith("/.git/HEAD") for path in paths)
    assert not any(path.endswith("/backup.sql") for path in paths)
    assert not any(path.endswith("/private-area") for path in paths)
    assert any(path.endswith("/api/logout") for path in paths)

    sensitive = context.shared["sensitive_route_references"]
    assert any(item["path"] == "/.env" for item in sensitive)
    assert any(item["path"] == "/.git/HEAD" for item in sensitive)
    assert any(item["path"] == "/backup.sql" for item in sensitive)
    assert any(item["path"] == "/private-area" for item in sensitive)
    assert all(item["content_requested"] is False for item in sensitive)


def test_route_probe_uses_head_and_records_source_evidence():
    context = FakeContext()
    module = _module(context)
    module._path_sources = {
        "https://app.example.test/api/v2/search": {"js_endpoints"}
    }

    module._check_path("https://app.example.test/api/v2/search")

    assert context.requests[0][0] == "head"
    assert context.shared["interesting_paths"] == {
        "https://app.example.test/api/v2/search"
    }
    assert context.shared["route_discovery_sources"][
        "https://app.example.test/api/v2/search"
    ] == ["js_endpoints"]



def test_action_like_route_is_mapped_but_never_probed():
    context = FakeContext()
    module = _module(context)
    module._path_sources = {
        "https://app.example.test/api/logout": {"crawler_link"}
    }

    module._check_path("https://app.example.test/api/logout")

    assert context.requests == []
    assert module._stateful_route_candidates[0]["probe_sent"] is False
