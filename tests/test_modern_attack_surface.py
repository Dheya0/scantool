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
            request_headers={},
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
