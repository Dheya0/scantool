"""Regression tests for modern application-surface discovery."""

from types import SimpleNamespace

from scanner.modules.ModernAttackSurfaceModule import ModernAttackSurfaceModule


class FakeResponse:
    def __init__(self, status=200, headers=None, text="", request_headers=None):
        self.status_code = status
        self.headers = headers or {}
        self.text = text
        self.request = SimpleNamespace(headers=request_headers or {})
        self.closed = False

    def close(self):
        self.closed = True

    def iter_content(self, chunk_size=8192):
        yield self.text.encode("utf-8")

    def json(self):
        import json
        return json.loads(self.text)


class FakeContext:
    def __init__(self, responses=None):
        self.target_url = "https://app.example/"
        self.responses = responses or {}
        self.findings = []
        self.shared = {
            "urls_found": {
                "https://app.example/",
                "https://app.example/api/profile",
                "https://app.example/static/app.js",
                "https://sub.app.example/api/profile",
                "https://outside.example/api/profile",
            }
        }
        self.calls = []

    def is_in_scope(self, url):
        return url.startswith("https://app.example/")

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def make_request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.get(url)
        if callable(response):
            return response(kwargs)
        return response

    def add_vulnerability(self, **finding):
        self.findings.append(finding)


def _module(context):
    module = object.__new__(ModernAttackSurfaceModule)
    module.context = context
    module.logger = SimpleNamespace(info=lambda *a, **k: None)
    return module


def test_base_urls_restricts_to_same_origin_and_scope():
    context = FakeContext()
    module = _module(context)

    urls = module._base_urls()

    assert urls
    assert all(url.startswith("https://app.example/") for url in urls)
    assert not any("sub.app.example" in url for url in urls)
    assert not any("outside.example" in url for url in urls)


def test_cors_requires_two_reflected_origins_and_credentials():
    context = FakeContext()
    def response(kwargs):
        origin = kwargs["headers"]["Origin"]
        return FakeResponse(
            headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            },
            request_headers={"Cookie": "session=fixture"},
        )
    context.responses["https://app.example/api/profile"] = response
    module = _module(context)
    inventory = {"cors_checks": []}

    module._check_cors(["https://app.example/api/profile"], inventory)

    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "CORS Trusts Arbitrary Origins with Credentials"
    assert finding["severity"] == "Medium"
    assert finding["confidence"] == 0.90
    assert len(finding["evidence"]["probes"]) == 2


def test_cors_does_not_report_wildcard_origin_as_credentialed_reflection():
    context = FakeContext()
    context.responses["https://app.example/api/profile"] = lambda kwargs: FakeResponse(
        headers={"Access-Control-Allow-Origin": "*"}
    )
    module = _module(context)
    inventory = {"cors_checks": []}

    module._check_cors(["https://app.example/api/profile"], inventory)

    assert context.findings == []
    assert inventory["cors_checks"] == [{
        "url": "https://app.example/api/profile",
        "result": "wildcard_origin",
    }]


def test_openapi_documentation_is_inventory_not_vulnerability():
    context = FakeContext()
    context.responses["https://app.example/openapi.json"] = FakeResponse(
        headers={"Content-Type": "application/json"},
        text='{"openapi":"3.1.0","paths":{"/health":{"get":{}}}}',
    )
    module = _module(context)
    inventory = {
        "api_documentation": [],
        "identity_metadata": [],
        "git_metadata": [],
    }

    module._discover_documentation(inventory)

    assert inventory["api_documentation"] == [{
        "url": "https://app.example/openapi.json",
        "kind": "openapi_or_swagger",
        "content_type": "application/json",
    }]
    assert context.findings == []


def test_git_head_requires_a_valid_reference_before_reporting():
    context = FakeContext()
    context.responses["https://app.example/.git/HEAD"] = FakeResponse(
        text="ref: refs/heads/main\n"
    )
    module = _module(context)
    inventory = {"api_documentation": [], "identity_metadata": [], "git_metadata": []}

    module._discover_documentation(inventory)

    assert inventory["git_metadata"] == [{
        "url": "https://app.example/.git/HEAD",
        "kind": "git_head",
    }]
    assert len(context.findings) == 1
    assert context.findings[0]["name"] == "Exposed Git Repository Metadata"


def test_websocket_and_source_map_signatures_are_detected():
    assert ModernAttackSurfaceModule.WS_RE.search(
        'const socket = new WebSocket("ws://socket.example.test/live");'
    )
    assert ModernAttackSurfaceModule.SOURCE_MAP_RE.search(
        "//# sourceMappingURL=app.bundle.js.map"
    )
    assert not ModernAttackSurfaceModule.WS_RE.search(
        'const socket = new WebSocket("wss://socket.example.test/live");'
    )


def test_bounded_response_reader_rejects_oversized_content_length_and_closes():
    context = FakeContext()
    module = _module(context)
    response = FakeResponse(
        headers={"Content-Length": "100"},
        text="x" * 100,
    )

    assert module._read_bounded_text(response, max_bytes=16) is None
    assert response.closed is True


def test_bounded_response_reader_stops_when_decoded_body_exceeds_limit():
    class StreamingResponse(FakeResponse):
        def iter_content(self, chunk_size=8192):
            yield b"1234"
            yield b"5678"

    module = _module(FakeContext())
    response = StreamingResponse(headers={"Content-Length": "8"}, text="")

    assert module._read_bounded_text(response, max_bytes=5) is None
    assert response.closed is True


def test_bounded_response_reader_returns_small_text_and_closes_response():
    class StreamingResponse(FakeResponse):
        def iter_content(self, chunk_size=8192):
            yield b'{"openapi":'
            yield b'"3.1.0"}'

    module = _module(FakeContext())
    response = StreamingResponse(headers={"Content-Length": "20"}, text="")

    assert module._read_bounded_text(response, max_bytes=64) == '{"openapi":"3.1.0"}'
    assert response.closed is True


def test_script_discovery_falls_back_to_bounded_same_origin_homepage_html():
    context = FakeContext(responses={
        "https://app.example/": FakeResponse(
            headers={"Content-Type": "text/html"},
            text=(
                '<html><script src="/static/app.js"></script>'
                '<script src="https://outside.example/evil.js"></script>'
                '<script src="data:text/javascript,alert(1)"></script></html>'
            ),
        )
    })
    context.shared["urls_found"] = set()
    module = _module(context)

    scripts = module._discover_script_urls()

    assert scripts == ["https://app.example/static/app.js"]
    assert context.calls[0][2]["stream"] is True


def test_javascript_source_map_and_websocket_findings_are_low_noise_and_bounded():
    js_url = "https://app.example/static/app.js"
    map_url = "https://app.example/static/app.js.map"
    context = FakeContext(responses={
        js_url: FakeResponse(
            headers={"Content-Type": "application/javascript"},
            text=(
                'const socket = new WebSocket("ws://socket.example.test/live");'
                '\\n//# sourceMappingURL=app.js.map'
            ),
        ),
        map_url: FakeResponse(
            headers={"Content-Type": "application/json"},
            text='{"version":3,"sources":["src/app.js"],"sourcesContent":["const x = 1;"]}',
        ),
    })
    context.shared["urls_found"] = {js_url}
    module = _module(context)
    inventory = {"websocket_references": [], "source_maps": []}

    module._inspect_javascript(inventory)

    websocket = next(f for f in context.findings if f["name"] == "Insecure WebSocket Transport Reference")
    source_map = next(f for f in context.findings if f["name"] == "Public JavaScript Source Map Contains Embedded Sources")
    assert websocket["severity"] == "Info"
    assert source_map["severity"] == "Low"
    assert inventory["source_maps"][0]["embedded_source_count"] == 1
    assert all(call[2]["stream"] is True for call in context.calls)
