"""Regression coverage for P1 unified discovery intelligence."""

import json
import logging
import threading
from types import SimpleNamespace
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from scanner.discovery_intelligence import (
    analyse_javascript,
    discover_sitemaps,
    parse_sitemap_document,
    record_javascript_analysis,
)
from scanner.modules.APIDiscoveryModule import APIDiscoveryModule
from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule
from scanner.site_intelligence import build_application_graph
from scanner.scan_context import ScanContext


def _safe_url(url, base_url="https://app.example.test/"):
    if not isinstance(url, str) or not url:
        return None
    parsed = urlsplit(urljoin(base_url, url))
    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() not in {
        "app.example.test", "api.example.test"
    }:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    safe_query = [
        (key, "") for key, _value in parse_qsl(parsed.query, keep_blank_values=True)
        if key and key.casefold() not in {
            "token", "access_token", "session", "csrf", "email", "password"
        }
    ]
    host = parsed.hostname.lower()
    netloc = host + (f":{parsed.port}" if parsed.port else "")
    return urlunsplit((
        parsed.scheme.lower(), netloc, parsed.path or "/",
        "&".join(f"{key}=" for key, _value in safe_query), "",
    ))


class FakeDiscoveryContext:
    target_url = "https://app.example.test/"

    def __init__(self, responses=None):
        self.shared = {}
        self.shared_data = self.shared
        self._shared_lock = threading.RLock()
        self.responses = responses or {}
        self.calls = []

    def normalize_discovery_url(self, url, base_url=None):
        return _safe_url(url, base_url or self.target_url)

    def is_in_scope(self, url):
        return (urlsplit(url).hostname or "") in {
            "app.example.test", "api.example.test"
        }

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        if urls:
            current = self.shared.setdefault("urls_found", set())
            current.update(
                safe for item in urls
                if (safe := self.normalize_discovery_url(item))
            )
        if forms:
            self.shared.setdefault("forms_found", []).extend(forms)

    def merge_javascript_analysis(self, analysis):
        script = self.normalize_discovery_url(analysis.get("script_url"))
        page = self.normalize_discovery_url(analysis.get("page_url"))
        if not script:
            return
        inventory = self.shared.setdefault("javascript_asset_inventory", {})
        key = script if analysis.get("script_kind") == "external" else script + "|inline"
        record = inventory.setdefault(key, {
            "script_url": script,
            "script_kind": analysis.get("script_kind", "external"),
            "pages": [],
            "endpoints": [],
            "imports": [],
            "content_sha256": analysis.get("content_sha256", ""),
        })
        if page and page not in record["pages"]:
            record["pages"].append(page)
        for endpoint in analysis.get("endpoints", []):
            safe = self.normalize_discovery_url(endpoint.get("url"), script)
            if safe:
                cleaned = dict(endpoint)
                cleaned["url"] = safe
                identity = (safe, cleaned.get("method"), cleaned.get("protocol"))
                existing = {
                    (item.get("url"), item.get("method"), item.get("protocol"))
                    for item in record["endpoints"] if isinstance(item, dict)
                }
                if identity not in existing:
                    record["endpoints"].append(cleaned)
        for item in analysis.get("imports", []):
            safe = self.normalize_discovery_url(item, script)
            if safe and safe not in record["imports"]:
                record["imports"].append(safe)

    def merge_api_route_inventory(self, records):
        self.shared["api_route_inventory"] = [
            {
                **{key: value for key, value in item.items() if key != "parameters"},
                "parameters": [
                    {key: value for key, value in parameter.items() if key in {
                        "name", "in", "location", "type", "required"
                    }}
                    for parameter in item.get("parameters", [])
                    if isinstance(parameter, dict)
                    and not any(token in str(parameter.get("name") or "").casefold() for token in (
                        "password", "passwd", "secret", "token", "authorization",
                        "credential", "cookie", "session", "api_key", "csrf", "xsrf",
                    ))
                ],
            }
            for item in records
        ]

    def merge_sitemap_inventory(self, documents, relations):
        self.shared["sitemap_document_inventory"] = list(documents)
        self.shared["sitemap_index_relations"] = list(relations)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.get(url)
        return response() if callable(response) else response


class FakeResponse:
    def __init__(self, text, status=200, content_type="application/xml"):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": content_type}
        self.closed = False

    def close(self):
        self.closed = True


def test_shared_js_analyzer_extracts_endpoints_methods_imports_and_parameter_names():
    context = FakeDiscoveryContext()
    source = r"""
        import api from "./api-client.js";
        const users = fetch("/api/users/{userId}?page=2&access_token=private");
        const search = fetch("/api/search", { method: "POST", credentials: "same-origin" });
        axios.post("/api/items", { params: { sort: "name" }, data: { filter: "active" } });
        xhr.open("PATCH", "/api/users");
        const socket = new WebSocket("wss://app.example.test/socket");
        const events = new EventSource("/events/updates");
        fetch("https://outside.invalid/private");
        const auth = { password: "must-not-persist" };
    """

    result = analyse_javascript(
        source,
        "https://app.example.test/assets/app.js",
        "https://app.example.test/search",
        context,
    )

    assert result is not None
    endpoints = {item["url"]: item for item in result["endpoints"]}
    assert "https://app.example.test/api/users/{userId}?page=" in endpoints
    assert "https://app.example.test/api/items" in endpoints
    assert endpoints["https://app.example.test/api/search"]["method"] == "POST"
    assert "https://app.example.test/api/users" in endpoints
    assert "https://app.example.test/socket" in endpoints
    assert endpoints["https://app.example.test/socket"]["protocol"] == "websocket"
    assert "https://app.example.test/events/updates" in endpoints
    assert all("outside.invalid" not in url for url in endpoints)
    user_parameters = endpoints["https://app.example.test/api/users/{userId}?page="]["parameters"]
    assert ("userId", "path") in {(item["name"], item["location"]) for item in user_parameters}
    assert ("page", "query") in {(item["name"], item["location"]) for item in user_parameters}
    assert result["imports"] == ["https://app.example.test/assets/api-client.js"]
    serialized = json.dumps(result)
    assert "private" not in serialized
    assert "must-not-persist" not in serialized
    assert all("password" not in item["name"].casefold()
               for endpoint in endpoints.values() for item in endpoint["parameters"])


def test_js_inventory_correlates_one_script_to_multiple_pages_without_duplicate_endpoints():
    context = FakeDiscoveryContext()
    analysis = analyse_javascript(
        'fetch("/api/search?page=2")',
        "https://app.example.test/assets/search.js",
        "https://app.example.test/search",
        context,
    )
    record_javascript_analysis(context, analysis)
    second = dict(analysis)
    second["page_url"] = "https://app.example.test/catalog"
    record_javascript_analysis(context, second)

    record = context.shared["javascript_asset_inventory"]["https://app.example.test/assets/search.js"]
    assert set(record["pages"]) == {
        "https://app.example.test/search",
        "https://app.example.test/catalog",
    }
    assert len(record["endpoints"]) == 1


def test_sitemap_parser_handles_namespaced_index_and_rejects_non_sitemap_or_entity_xml():
    xml = """<?xml version="1.0"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>https://app.example.test/maps/part-1.xml</loc></sitemap>
    </sitemapindex>"""
    parsed = parse_sitemap_document(xml)
    assert parsed == {
        "kind": "index",
        "locations": ["https://app.example.test/maps/part-1.xml"],
    }
    assert parse_sitemap_document("<html><body>not a sitemap</body></html>") is None
    assert parse_sitemap_document(
        '<!DOCTYPE x [<!ENTITY x "boom">]><urlset><url><loc>&x;</loc></url></urlset>'
    ) is None


def test_sitemap_discovery_walks_index_and_robots_declared_maps_with_scope_caps():
    index = """<sitemapindex>
      <sitemap><loc>https://app.example.test/maps/part-1.xml</loc></sitemap>
      <sitemap><loc>https://outside.invalid/private.xml</loc></sitemap>
    </sitemapindex>"""
    part = """<urlset>
      <url><loc>https://app.example.test/catalog</loc></url>
      <url><loc>https://app.example.test/products?page=2&amp;access_token=private</loc></url>
      <url><loc>https://outside.invalid/private</loc></url>
    </urlset>"""
    robots_map = """<urlset>
      <url><loc>https://app.example.test/help</loc></url>
    </urlset>"""
    responses = {
        "https://app.example.test/sitemap.xml": FakeResponse(index),
        "https://app.example.test/sitemap_index.xml": FakeResponse("", status=404),
        "https://app.example.test/maps/part-1.xml": FakeResponse(part),
        "https://app.example.test/robots-map.xml": FakeResponse(robots_map),
    }
    context = FakeDiscoveryContext(responses)

    result = discover_sitemaps(
        context,
        declared_sitemaps=[
            "https://app.example.test/robots-map.xml",
            "https://outside.invalid/x.xml",
        ],
    )

    assert result["urls"] == {
        "https://app.example.test/catalog",
        "https://app.example.test/products?page=",
        "https://app.example.test/help",
    }
    assert len(result["documents"]) == 3
    assert result["index_relations"][0]["child_sitemaps"] == [
        "https://app.example.test/maps/part-1.xml"
    ]
    assert all("outside.invalid" not in item for item in result["urls"])
    assert context.shared["sitemap_documents_processed"] == {
        "https://app.example.test/sitemap.xml",
        "https://app.example.test/sitemap_index.xml",
        "https://app.example.test/maps/part-1.xml",
        "https://app.example.test/robots-map.xml",
    }
    assert len(context.calls) == 4


def test_openapi_multi_server_routes_and_parameters_are_inventoried_safely():
    context = FakeDiscoveryContext()
    context.shared.update({"urls_found": set(), "forms_found": []})
    module = object.__new__(APIDiscoveryModule)
    module.context = context
    module.logger = logging.getLogger("p1-openapi-discovery")
    module._data_lock = threading.Lock()

    spec = {
        "openapi": "3.1.0",
        "servers": [
            {"url": "/api/v2"},
            {"url": "https://outside.invalid/api"},
        ],
        "paths": {
            "/users/{userId}": {
                "parameters": [{
                    "name": "userId",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }],
                "get": {
                    "operationId": "getUser",
                    "tags": ["accounts"],
                    "parameters": [
                        {"name": "page", "in": "query", "schema": {"type": "integer"}},
                        {"name": "X-Tenant", "in": "header", "schema": {"type": "string"}},
                        {"name": "access_token", "in": "query", "example": "private-token",
                         "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
            }
        },
    }

    module._parse_api_spec(
        json.dumps(spec),
        "https://api.example.test/openapi.json",
        "application/json",
    )

    routes = context.shared["api_route_inventory"]
    assert len(routes) == 1
    route = routes[0]
    assert route["url"] == "https://api.example.test/api/v2/users/{userId}"
    assert route["operation_id"] == "getUser"
    assert route["read_only"] is True
    assert {(item["name"], item["in"]) for item in route["parameters"]} == {
        ("userId", "path"), ("page", "query"), ("X-Tenant", "header")
    }
    form = context.shared["forms_found"][0]
    assert form["document_url"] == "https://api.example.test/openapi.json"
    assert form["source"] == "openapi"
    access_token = next(item for item in form["inputs"] if item.get("name") == "access_token")
    assert access_token.get("value") == ""
    assert "private-token" not in repr(context.shared)


def test_application_graph_links_pages_js_endpoints_sitemaps_api_operations_and_forms():
    context = {
        "urls_found": {"https://app.example.test/search", "https://app.example.test/api/search"},
        "page_inventory": {"https://app.example.test/search"},
        "asset_references": {"https://app.example.test/assets/app.js"},
        "javascript_asset_inventory": {
            "https://app.example.test/assets/app.js": {
                "script_url": "https://app.example.test/assets/app.js",
                "script_kind": "external",
                "content_sha256": "a" * 64,
                "pages": ["https://app.example.test/search"],
                "imports": [],
                "endpoints": [{
                    "url": "https://app.example.test/api/search?q=",
                    "method": "GET",
                    "protocol": "http_api",
                    "parameters": [{"name": "q", "location": "query", "type": "string"}],
                }],
            }
        },
        "sitemap_document_inventory": [
            {"url": "https://app.example.test/sitemap.xml", "kind": "index",
             "url_count": 0, "child_count": 1,
             "child_sitemaps": ["https://app.example.test/maps/pages.xml"]},
            {"url": "https://app.example.test/maps/pages.xml", "kind": "urlset",
             "url_count": 2, "child_count": 0, "child_sitemaps": []},
        ],
        "sitemap_index_relations": [{
            "index_url": "https://app.example.test/sitemap.xml",
            "child_sitemaps": ["https://app.example.test/maps/pages.xml"],
        }],
        "api_route_inventory": [{
            "url": "https://app.example.test/api/search",
            "document_url": "https://app.example.test/openapi.json",
            "method": "GET",
            "operation_id": "searchItems",
            "tags": ["catalog"],
            "parameters": [{"name": "query", "in": "query", "type": "string"}],
            "source": "openapi",
            "read_only": True,
        }],
        "forms_found": [{
            "url": "https://app.example.test/api/search",
            "page_url": "https://app.example.test/search",
            "document_url": "https://app.example.test/openapi.json",
            "method": "get",
            "source": "openapi",
            "inputs": [{"name": "query", "type": "string", "in": "query"}],
        }],
    }
    graph = build_application_graph(
        "https://app.example.test/",
        {},
        {"context": context, "vulnerabilities": []},
    )

    nodes = {node["type"] for node in graph["nodes"]}
    edges = {edge["type"] for edge in graph["edges"]}
    assert {
        "javascript_asset", "sitemap_document", "api_operation", "form", "input_field"
    } <= nodes
    assert {
        "loads_script", "declares_endpoint", "indexes_sitemap",
        "contains_form", "documents_endpoint", "accepts_parameter",
    } <= edges
    assert graph["summary"]["javascript_assets"] == 1
    assert graph["summary"]["sitemap_documents"] == 2
    assert graph["summary"]["page_script_relationships"] >= 1
    serialized = json.dumps(graph)
    assert "access_token" not in serialized
    assert "private-token" not in serialized



def test_scan_context_promotes_js_parameters_into_api_inventory_and_source_page_forms():
    scanner = SimpleNamespace(
        results={"context": {}},
        vulnerability_lock=threading.RLock(),
        target_url="https://app.example.test/",
        options={},
        network_policy=SimpleNamespace(
            sanitize_discovery_url=lambda url, base_url=None: _safe_url(
                url, base_url or "https://app.example.test/"
            )
        ),
    )
    context = ScanContext(scanner)
    analysis = analyse_javascript(
        'fetch("/api/search?q=term&access_token=private")',
        "https://app.example.test/assets/search.js",
        "https://app.example.test/search",
        context,
    )
    record_javascript_analysis(context, analysis)

    routes = context.get_shared_data("api_route_inventory")
    forms = context.get_shared_data("forms_found")
    assert len(routes) == 1
    assert routes[0]["source"] == "javascript"
    assert routes[0]["read_only"] is True
    assert {(item["name"], item["location"]) for item in routes[0]["parameters"]} == {
        ("q", "query")
    }
    assert len(forms) == 1
    assert forms[0]["page_url"] == "https://app.example.test/search"
    assert forms[0]["url"] == "https://app.example.test/api/search?q="
    assert forms[0]["source"] == "javascript"
    assert all("value" not in item for item in forms[0]["inputs"])
    assert "private" not in repr(context.shared_data)



class _StreamingCrawlerResponse:
    def __init__(self, chunks, content_type="application/javascript", content_length=None):
        self.chunks = list(chunks)
        self.status_code = 200
        self.headers = {"Content-Type": content_type}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)
        self.encoding = "utf-8"
        self.closed = False
        self.iterations = 0

    def iter_content(self, chunk_size=65536):
        self.chunk_size = chunk_size
        for chunk in self.chunks:
            self.iterations += 1
            yield chunk

    @property
    def text(self):
        raise AssertionError("Crawler must not materialize the full streamed response body")

    def close(self):
        self.closed = True


def test_sync_crawler_response_reader_streams_within_limit_and_closes_response():
    response = _StreamingCrawlerResponse([b"const a = ", b"'bounded';"])
    body = UniversalCrawlerModule._read_bounded_sync_response(response, 64)

    assert body == "const a = 'bounded';"
    assert response.chunk_size == 65536
    assert response.closed is True


def test_sync_crawler_response_reader_stops_on_overflow_and_closes_response():
    response = _StreamingCrawlerResponse(
        [b"12345", b"67890", b"must-not-be-read"]
    )
    body = UniversalCrawlerModule._read_bounded_sync_response(response, 8)

    assert body is None
    assert response.iterations == 2
    assert response.closed is True


def test_sync_crawler_response_reader_rejects_oversized_content_length_before_streaming():
    response = _StreamingCrawlerResponse([b"not-read"], content_length=100)

    body = UniversalCrawlerModule._read_bounded_sync_response(response, 8)

    assert body is None
    assert response.iterations == 0
    assert response.closed is True


def test_sync_external_javascript_fallback_uses_streaming_reader():
    source = "fetch('/api/catalog/items')"
    response = _StreamingCrawlerResponse([source.encode("utf-8")])
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.context = SimpleNamespace(target_url="https://app.example.test/")
    crawler._is_valid_target = lambda _url: True
    crawler._scope_filtered_url = lambda url, _base: url
    crawler._fetch_sync = lambda _url: response
    observed = []
    crawler._analyse_javascript = (
        lambda body, _script_url, _page_url: observed.append(body) or {"imports": []}
    )

    crawler._fetch_and_parse_js_sync(
        "https://app.example.test/assets/app.js",
        source_page="https://app.example.test/catalog",
        depth=2,
    )

    assert observed == [source]
    assert response.closed is True


def test_sync_html_crawl_uses_streaming_reader_without_accessing_response_text():
    response = _StreamingCrawlerResponse(
        [b"<html><body>safe</body></html>"],
        content_type="text/html; charset=utf-8",
    )
    crawler = object.__new__(UniversalCrawlerModule)
    crawler.max_depth = 0
    crawler.polite_delay = 0
    crawler.urls_found = set()
    crawler.scripts_parsed = set()
    crawler._is_valid_target = lambda _url: True
    crawler._fetch_sync = lambda _url: response
    crawler._record_page_inventory = lambda _url: None
    parsed = []
    crawler._extract_from_content = (
        lambda body, _url, _content_type: parsed.append(body) or (set(), set())
    )

    crawler._crawl_static_sync("https://app.example.test/")

    assert parsed == ["<html><body>safe</body></html>"]
    assert response.closed is True



def test_js_analyzer_recovers_http_methods_from_request_config_objects():
    context = FakeDiscoveryContext()
    source = r"""
        axios.request({
            url: "/api/items?category=tools&access_token=must-not-persist",
            method: "DELETE",
            data: { displayName: "private-body-value", nested: { count: 2 } },
            headers: { Authorization: "Bearer synthetic-private-token" }
        });
        $.ajax({
            url: "/api/search",
            type: "POST",
            data: { query: "private-search-term", page: 3 }
        });
        $http({
            url: "/api/orders",
            method: "PUT",
            data: { status: "private-order-state" }
        });
        axios.request({ url: "https://outside.invalid/private", method: "PATCH" });
    """

    result = analyse_javascript(
        source,
        "https://app.example.test/assets/request-client.js",
        "https://app.example.test/catalog",
        context,
    )

    routes = {
        (item["url"], item["method"]): item
        for item in result["endpoints"]
    }
    assert routes[("https://app.example.test/api/items?category=", "DELETE")]["evidence"] == (
        "javascript_request_config"
    )
    assert routes[("https://app.example.test/api/search", "POST")]["method_source"] == "explicit"
    assert routes[("https://app.example.test/api/orders", "PUT")]["method"] == "PUT"
    assert not any("outside.invalid" in item["url"] for item in result["endpoints"])
    assert not any(
        item["method"] == "GET" and item["url"] == "https://app.example.test/api/items?category="
        for item in result["endpoints"]
    )
    serialized = json.dumps(result)
    for secret in (
        "must-not-persist",
        "private-body-value",
        "synthetic-private-token",
        "private-search-term",
        "private-order-state",
    ):
        assert secret not in serialized


def test_js_analyzer_resolves_axios_base_url_and_default_method_without_losing_nested_commas():
    context = FakeDiscoveryContext()
    source = r"""
        axios.request({
            baseURL: "/api/v2",
            url: "catalog/items",
            params: { filter: "active", fields: ["id", "name"] },
            transformRequest: [function (data) { return data; }],
            headers: { "X-Mode": "safe" }
        });
    """

    result = analyse_javascript(
        source,
        "https://app.example.test/assets/client.js",
        "https://app.example.test/catalog",
        context,
    )

    endpoint = next(
        item for item in result["endpoints"]
        if item["url"] == "https://app.example.test/api/v2/catalog/items"
    )
    assert endpoint["method"] == "GET"
    assert endpoint["method_source"] == "framework_default"
    assert endpoint["evidence"] == "javascript_request_config"
    assert ("filter", "query") in {
        (item["name"], item["location"]) for item in endpoint["parameters"]
    }
    assert "active" not in json.dumps(result)
