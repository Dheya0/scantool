"""Regression coverage for P0 HTTP resource and discovery-scope hardening."""

import asyncio
import logging
import threading
from types import SimpleNamespace
from urllib.parse import urljoin, urlsplit

import pytest

from scanner.network_policy import NetworkScopePolicy
from scanner.scan_context import ScanContext
import scanner.scanner_core as core


def _resolver(_host, port, **_kwargs):
    import socket
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("1.1.1.1", port))]


def _policy():
    return NetworkScopePolicy(
        target_url="https://app.example.test/",
        allowed_hosts=("example.test",),
        resolver=_resolver,
        allow_internal=False,
    )


class _ChunkResponse:
    def __init__(self, chunks=(), headers=None, status=200, url="https://app.example.test/"):
        self.chunks = list(chunks)
        self.headers = headers or {"Content-Type": "text/plain"}
        self.status_code = status
        self.url = url
        self.closed = False
        self.iterated = False
        self._content = b""
        self._content_consumed = False
        self.history = []

    def iter_content(self, chunk_size=65536):
        self.iterated = True
        yield from self.chunks

    @property
    def text(self):
        if self._content_consumed:
            return self._content.decode("utf-8", "replace")
        return b"".join(self.chunks).decode("utf-8", "replace")

    def close(self):
        self.closed = True


def _engine(response_limit=16 * 1024):
    engine = object.__new__(core.EthicalSecurityScannerV7)
    engine.options = {"max_http_response_bytes": response_limit}
    engine.vulnerability_lock = threading.RLock()
    engine.results = {"scan_stats": {}}
    engine.logger = logging.getLogger("p0-resource-hardening-tests")
    engine._record_runtime_error = lambda *_args, **_kwargs: None
    return engine





def test_central_request_gate_applies_to_passive_discovery_transports(monkeypatch):
    monkeypatch.setattr(core, "redis_client", None)
    engine = _engine()
    engine.options = {"assessment_mode": "adaptive"}

    assert engine._safe_request_permitted(
        "GET",
        "https://app.example.test/catalog?page=2",
        {"headers": {"User-Agent": "crawler"}},
        passive_discovery=True,
    )
    assert not engine._safe_request_permitted(
        "GET",
        "https://app.example.test/logout",
        {"headers": {"User-Agent": "crawler"}},
        passive_discovery=True,
    )
    assert not engine._safe_request_permitted(
        "POST",
        "https://app.example.test/catalog",
        {"headers": {"User-Agent": "crawler"}},
        passive_discovery=True,
    )
    assert engine.results["scan_stats"]["requests_blocked"] == 2


def test_discovery_url_sanitizer_rejects_scope_escape_credentials_and_redacts_sensitive_values():
    policy = _policy()

    safe = policy.sanitize_discovery_url(
        "https://app.example.test/api/search?page=2&access_token=secret-value&email=user%40example.test",
    )
    assert safe == "https://app.example.test/api/search?page=2"
    nested = policy.sanitize_discovery_url(
        "https://app.example.test/continue?next=https%3A%2F%2Fapp.example.test%2Fcallback%3Fsession%3Dprivate-session%26page%3D2"
    )
    assert nested is not None
    assert "private-session" not in nested
    assert "page%3D2" in nested
    outside_nested = policy.sanitize_discovery_url(
        "https://app.example.test/continue?next=https%3A%2F%2Foutside.invalid%2Fcallback"
    )
    assert outside_nested == "https://app.example.test/continue"
    assert policy.sanitize_discovery_url("https://outside.invalid/api") is None
    assert policy.sanitize_discovery_url("https://user:pass@app.example.test/api") is None
    assert policy.sanitize_discovery_url("javascript:alert(1)") is None


def test_network_policy_rejects_target_urls_with_embedded_credentials():
    with pytest.raises(ValueError):
        NetworkScopePolicy(
            target_url="https://user:password@app.example.test/",
            allowed_hosts=("example.test",),
            resolver=_resolver,
        )


def test_shared_discovery_sets_gate_each_insert_and_strip_secrets_before_other_modules_see_them():
    scanner = SimpleNamespace(
        results={"context": {}, "vulnerabilities": []},
        vulnerability_lock=threading.RLock(),
        options={},
        target_url="https://app.example.test/",
        network_policy=_policy(),
    )
    context = ScanContext(scanner)
    context.set_shared_data("urls_found", {
        "https://app.example.test/catalog?page=3&session=private-session",
        "https://outside.invalid/secret",
        "https://user:password@app.example.test/admin",
    })

    urls = context.get_shared_data("urls_found")
    assert urls == {"https://app.example.test/catalog?page=3"}
    urls.add("https://api.example.test/api/items?token=do-not-share")
    urls.add("https://attacker.invalid/collect")

    assert "https://api.example.test/api/items" in urls
    assert all("do-not-share" not in item for item in urls)
    assert not any("attacker.invalid" in item for item in urls)


def test_shared_forms_remove_values_and_sensitive_body_template_fields():
    scanner = SimpleNamespace(
        results={"context": {}, "vulnerabilities": []},
        vulnerability_lock=threading.RLock(),
        options={},
        target_url="https://app.example.test/",
        network_policy=_policy(),
    )
    context = ScanContext(scanner)
    context.set_shared_data("forms_found", [{
        "url": "https://app.example.test/search?csrf_token=private&sort=recent",
        "method": "post",
        "source": "API spec contained access_token=private",
        "inputs": [
            {"name": "password", "type": "password", "value": "secret-password"},
            {"name": "query", "type": "text", "value": "personal query"},
        ],
        "body_template": {
            "query": "safe-example",
            "password": "must-not-persist",
            "profile": {
                "email": "private@example.test",
                "displayName": "Example",
                "website_url": "https://outside.invalid/track?access_token=private",
                "redirectTarget": "https://outside.invalid/return?token=private",
                "callback": "https://app.example.test/callback?session=private-session",
            },
        },
    }])

    form = context.get_shared_data("forms_found")[0]
    assert form["url"] == "https://app.example.test/search?sort=recent"
    assert "source" not in form
    assert all("value" not in field for field in form["inputs"])
    assert "password" not in form["body_template"]
    assert "email" not in form["body_template"]["profile"]
    assert form["body_template"]["profile"]["displayName"] == "Example"
    assert "website_url" not in form["body_template"]["profile"]
    assert "redirectTarget" not in form["body_template"]["profile"]
    assert form["body_template"]["profile"]["callback"] == "https://app.example.test/callback"


def test_http_response_reader_rejects_oversized_declared_content_length_without_reading():
    engine = _engine()
    response = _ChunkResponse(
        chunks=[b"x" * (16 * 1024 + 1)],
        headers={"Content-Type": "text/html", "Content-Length": str(16 * 1024 + 1)},
    )

    assert engine._buffer_http_response(response) is None
    assert response.closed is True
    assert response.iterated is False
    assert engine.results["scan_stats"]["responses_size_limited"] == 1


def test_http_response_reader_caps_chunked_body_even_without_content_length():
    engine = _engine()
    response = _ChunkResponse(
        chunks=[b"a" * 8192, b"b" * 8192, b"c"],
        headers={"Content-Type": "text/html"},
    )

    assert engine._buffer_http_response(response) is None
    assert response.closed is True
    assert engine.results["scan_stats"]["responses_size_limited"] == 1


def test_http_response_reader_redacts_sensitive_url_metadata_before_returning():
    engine = _engine()
    engine.network_policy = _policy()
    response = _ChunkResponse(
        chunks=[b"safe body"],
        headers={"Content-Type": "text/plain", "Content-Length": "9"},
        url="https://app.example.test/search?access_token=private&sort=recent",
    )
    response.request = SimpleNamespace(
        url="https://app.example.test/search?session=private-session&sort=recent"
    )

    assert engine._buffer_http_response(response) is response
    assert response.url == "https://app.example.test/search?sort=recent"
    assert response.request.url == "https://app.example.test/search?sort=recent"
    assert "private" not in response.url
    assert "private-session" not in response.request.url


def test_http_response_reader_uses_safe_fallback_when_url_metadata_cannot_be_normalized():
    engine = _engine()
    engine.target_url = "https://app.example.test/"
    engine.network_policy = _policy()
    too_many_fields = "&".join(f"field{index}=value{index}" for index in range(110))
    response = _ChunkResponse(
        chunks=[b"safe body"],
        headers={"Content-Type": "text/plain", "Content-Length": "9"},
        url="https://app.example.test/search?" + too_many_fields,
    )
    response.request = SimpleNamespace(url=response.url)

    assert engine._buffer_http_response(response) is response
    assert response.url == "https://app.example.test/"
    assert response.request.url == "https://app.example.test/"
    assert "field109" not in response.url


def test_http_response_reader_returns_a_bounded_buffered_response():
    engine = _engine()
    response = _ChunkResponse(
        chunks=[b"hello ", b"scanner"],
        headers={"Content-Type": "text/plain", "Content-Length": "13"},
    )

    assert engine._buffer_http_response(response) is response
    assert response.closed is True
    assert response._content_consumed is True
    assert response.text == "hello scanner"


class _RedirectSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


def test_scoped_redirects_recheck_scope_and_strip_credentials_on_origin_change():
    engine = _engine()
    engine.options = {"max_http_redirects": 4}
    engine.network_policy = SimpleNamespace(sanitize_discovery_url=lambda url, _base: url)
    engine._is_in_scope = lambda url: (urlsplit(url).hostname or "").endswith("example.test")
    engine._safe_request_permitted = lambda *_args, **_kwargs: True
    engine.consume_http_redirect = lambda: True
    engine._record_blocked_redirect = lambda: None
    engine._buffer_http_response = lambda response, _method="GET": response

    redirect = _ChunkResponse(
        headers={"Location": "https://api.example.test/next"},
        status=302,
        url="https://app.example.test/start",
    )
    final = _ChunkResponse(
        chunks=[b"ok"],
        headers={"Content-Type": "text/plain", "Content-Length": "2"},
        status=200,
        url="https://api.example.test/next",
    )
    session = _RedirectSession([redirect, final])

    result = engine._request_with_scoped_redirects(
        session,
        "POST",
        "https://app.example.test/start",
        {
            "headers": {
                "Authorization": "Bearer must-not-cross-origin",
                "Cookie": "session=must-not-cross-origin",
                "Content-Type": "application/json",
            },
            "auth": ("scanner-user", "sensitive-password"),
            "cookies": {"session": "sensitive-cookie"},
            "params": {"access_token": "must-not-cross-origin"},
            "json": {"query": "sample"},
        },
    )

    assert result is final
    assert redirect.closed is True
    assert len(session.calls) == 2
    method, url, kwargs = session.calls[1]
    assert (method, url) == ("GET", "https://api.example.test/next")
    assert "json" not in kwargs
    assert "auth" not in kwargs
    assert "cookies" not in kwargs
    assert "params" not in kwargs
    assert not any(key.casefold() in {"authorization", "cookie", "content-type"} for key in kwargs.get("headers", {}))


def test_scoped_redirects_block_external_destinations_without_following_them():
    engine = _engine()
    engine.options = {}
    engine.network_policy = SimpleNamespace(sanitize_discovery_url=lambda *_args: None)
    engine._is_in_scope = lambda url: (urlsplit(url).hostname or "") == "app.example.test"
    engine._safe_request_permitted = lambda *_args, **_kwargs: True
    engine.consume_http_redirect = lambda: True
    blocked = []
    engine._record_blocked_redirect = lambda: blocked.append(True)
    engine._buffer_http_response = lambda response, _method="GET": response

    redirect = _ChunkResponse(
        headers={"Location": "https://attacker.invalid/steal?token=secret"},
        status=302,
        url="https://app.example.test/start",
    )
    session = _RedirectSession([redirect])

    result = engine._request_with_scoped_redirects(
        session, "GET", "https://app.example.test/start", {}
    )

    assert result is redirect
    assert len(session.calls) == 1
    assert blocked == [True]
    assert "Location" not in redirect.headers


def test_scoped_redirects_block_cross_origin_when_session_cookie_matches_destination():
    from requests.cookies import RequestsCookieJar

    engine = _engine()
    engine.options = {"max_http_redirects": 4}
    engine.network_policy = SimpleNamespace(sanitize_discovery_url=lambda url, _base: url)
    engine._is_in_scope = lambda url: (urlsplit(url).hostname or "").endswith("example.test")
    engine._safe_request_permitted = lambda *_args, **_kwargs: True
    engine.consume_http_redirect = lambda: pytest.fail("Credential-bearing redirect must not be followed")
    blocked = []
    engine._record_blocked_redirect = lambda: blocked.append(True)
    engine._buffer_http_response = lambda response, _method="GET": response

    redirect = _ChunkResponse(
        headers={"Location": "https://api.example.test/next"},
        status=302,
        url="https://app.example.test/start",
    )
    session = _RedirectSession([redirect])
    session.cookies = RequestsCookieJar()
    session.cookies.set("shared-session", "private-cookie", domain=".example.test", path="/")

    result = engine._request_with_scoped_redirects(
        session, "GET", "https://app.example.test/start", {}
    )

    assert result is redirect
    assert len(session.calls) == 1
    assert blocked == [True]


def test_scoped_redirects_do_not_forward_non_safe_bodies_cross_origin():
    engine = _engine()
    engine.options = {"max_http_redirects": 4}
    engine.network_policy = SimpleNamespace(sanitize_discovery_url=lambda url, _base: url)
    engine._is_in_scope = lambda url: (urlsplit(url).hostname or "").endswith("example.test")
    engine._safe_request_permitted = lambda *_args, **_kwargs: True
    engine.consume_http_redirect = lambda: pytest.fail("Blocked redirect must not consume a follow-up request")
    blocked = []
    engine._record_blocked_redirect = lambda: blocked.append(True)
    engine._buffer_http_response = lambda response, _method="GET": response

    redirect = _ChunkResponse(
        headers={"Location": "https://api.example.test/update"},
        status=307,
        url="https://app.example.test/update",
    )
    session = _RedirectSession([redirect])

    result = engine._request_with_scoped_redirects(
        session,
        "POST",
        "https://app.example.test/update",
        {"json": {"profile": "private"}, "auth": ("user", "password")},
    )

    assert result is redirect
    assert len(session.calls) == 1
    assert blocked == [True]


def test_scoped_redirects_reject_https_downgrade():
    engine = _engine()
    engine.options = {}
    engine.network_policy = SimpleNamespace(sanitize_discovery_url=lambda url, _base: url)
    engine._is_in_scope = lambda _url: True
    engine._safe_request_permitted = lambda *_args, **_kwargs: True
    engine.consume_http_redirect = lambda: True
    blocked = []
    engine._record_blocked_redirect = lambda: blocked.append(True)
    engine._buffer_http_response = lambda response, _method="GET": response

    redirect = _ChunkResponse(
        headers={"Location": "http://app.example.test/insecure"},
        status=302,
        url="https://app.example.test/start",
    )
    session = _RedirectSession([redirect])

    engine._request_with_scoped_redirects(
        session, "GET", "https://app.example.test/start", {}
    )

    assert len(session.calls) == 1
    assert blocked == [True]


def test_sync_crawler_blocks_out_of_scope_redirects(monkeypatch):
    import importlib
    crawler_module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    UniversalCrawlerModule = crawler_module.UniversalCrawlerModule
    monkeypatch.setattr(crawler_module, "is_stateful_request_target", lambda _url: False)
    monkeypatch.setattr(crawler_module, "is_critical_route_active_test_allowed", lambda *_args: True)

    class FakeContext:
        target_url = "https://app.example.test/"
        options = {}

        def __init__(self):
            self.calls = []

        def is_in_scope(self, url):
            return (urlsplit(url).hostname or "") == "app.example.test"

        def normalize_discovery_url(self, url, base_url=None):
            candidate = urljoin(base_url or self.target_url, url)
            return candidate if self.is_in_scope(candidate) else None

        def make_request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return _ChunkResponse(
                headers={"Location": "https://outside.invalid/landing"},
                status=302,
                url=url,
            )

    context = FakeContext()
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.context = context
    crawler.logger = logging.getLogger("sync-crawler-test")
    crawler._is_valid_target = lambda url: context.is_in_scope(url)
    crawler._resolve_scoped_redirect = lambda current, location: (
        urljoin(current, location)
        if context.is_in_scope(urljoin(current, location)) else None
    )

    assert crawler._fetch_sync("https://app.example.test/catalog") is None
    assert len(context.calls) == 1
    assert context.calls[0][2]["allow_redirects"] is False


def test_sync_crawler_analyzes_external_javascript_and_filters_out_of_scope_endpoints():
    from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule

    class FakeContext:
        target_url = "https://app.example.test/"

        def is_in_scope(self, url):
            return (urlsplit(url).hostname or "") == "app.example.test"

        def normalize_discovery_url(self, url, base_url=None):
            candidate = urljoin(base_url or self.target_url, url)
            return candidate if self.is_in_scope(candidate) else None

        def make_request(self, method, url, **kwargs):
            return _ChunkResponse(
                chunks=[b'fetch("/api/search"); fetch("https://outside.invalid/api/private")'],
                headers={"Content-Type": "application/javascript"},
                status=200,
                url=url,
            )

    context = FakeContext()
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.context = context
    crawler.logger = logging.getLogger("sync-js-test")
    crawler.scripts_parsed = set()
    crawler.js_endpoints = set()
    crawler._is_valid_target = lambda url: context.is_in_scope(url)
    crawler._fetch_and_parse_js_sync("https://app.example.test/assets/app.js")

    assert crawler.js_endpoints == {"https://app.example.test/api/search"}


def test_async_crawler_streams_and_rejects_over_limit_body(monkeypatch):
    import importlib

    crawler_module = importlib.import_module("scanner.modules.UniversalCrawlerModule")
    monkeypatch.setattr(
        crawler_module,
        "aiohttp",
        SimpleNamespace(ClientTimeout=lambda **_kwargs: object()),
    )

    class Stream:
        async def iter_chunked(self, size):
            for _ in range(33):
                yield b"a" * size
            yield b"c"

    class Response:
        status = 200
        headers = {"Content-Type": "text/html"}
        content = Stream()
        charset = "utf-8"

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

    class Session:
        def get(self, *_args, **_kwargs):
            return Response()

    crawler = object.__new__(crawler_module.UniversalCrawlerModule)
    crawler.polite_delay = 0
    crawler.logger = logging.getLogger("async-crawler-limit-test")
    crawler.context = SimpleNamespace(
        options={"timeout": 5},
        resolve_outbound_endpoint=lambda *_args: SimpleNamespace(addresses=("1.1.1.1",)),
        consume_network_operation=lambda *_args: True,
        remaining_scan_seconds=30,
    )

    result = asyncio.run(
        crawler._fetch_async(Session(), "https://app.example.test/")
    )
    assert result == (None, "")
