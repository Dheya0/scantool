"""Regression coverage for passive, language-agnostic technology fingerprinting."""

from types import SimpleNamespace

from scanner.modules.FingerprintModule import FingerprintModule


class FakeContext:
    def __init__(self):
        self.shared = {"technologies": {}}
        self.findings = []

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def add_vulnerability(self, **kwargs):
        self.findings.append(kwargs)


class FakeResponse:
    def __init__(self, headers=None, body="", url="https://app.example.test/", status=200, cookies=None,
                 request_headers=None):
        self.headers = headers or {}
        self.text = body
        self.url = url
        self.status_code = status
        self.cookies = cookies or []
        self.request = SimpleNamespace(headers=request_headers or {})


def _module():
    context = FakeContext()
    return FingerprintModule(context), context


def _names(context):
    inventory = context.shared.get("technology_inventory", {})
    return set(inventory.get("technologies", {}))


def test_detects_multiple_runtime_framework_and_frontend_signals_without_overwriting():
    module, context = _module()
    response = FakeResponse(
        headers={
            "Server": "uvicorn",
            "X-Powered-By": "Express",
            "Set-Cookie": "connect.sid=secret-session-value; Path=/; HttpOnly",
            "Content-Type": "text/html; charset=utf-8",
        },
        body=(
            '<html><div id="root" data-reactroot></div>'
            '<script id="__NEXT_DATA__">{}</script>'
            '<script src="/_next/static/chunks/app.js"></script></html>'
        ),
        url="https://app.example.test/dashboard?access_token=never-store",
    )

    module.analyze_response(response)

    names = _names(context)
    assert {"Uvicorn", "Python", "Express.js", "Node.js", "React", "Next.js"} <= names
    inventory = context.shared["technology_inventory"]
    assert inventory["technology_count"] >= 6
    assert context.shared["technologies"]["framework"] in {"Express.js", "Next.js"}
    serialized = repr(inventory)
    assert "secret-session-value" not in serialized
    assert "access_token" not in serialized
    assert "never-store" not in serialized
    assert "__NEXT_DATA__" not in serialized


def test_detects_php_python_java_dotnet_ruby_elixir_and_rust_ecosystems():
    module, context = _module()
    responses = [
        FakeResponse(
            headers={"X-Powered-By": "PHP"},
            url="https://app.example.test/index.php",
        ),
        FakeResponse(
            headers={"Set-Cookie": "csrftoken=csrf-secret; Path=/"},
            body='<input name="csrfmiddlewaretoken" value="private">',
            url="https://app.example.test/login",
        ),
        FakeResponse(
            headers={"Set-Cookie": "JSESSIONID=session-secret; Path=/"},
            body="Whitelabel Error Page org.springframework.web",
            url="https://app.example.test/java",
        ),
        FakeResponse(
            headers={"X-AspNet-Version": "4.0"},
            body="<input type=hidden name=__VIEWSTATE value=private>",
            url="https://app.example.test/legacy",
        ),
        FakeResponse(
            body='<form><input name="authenticity_token"></form>',
            url="https://app.example.test/rails",
        ),
        FakeResponse(
            body='<div phx-click="save" class="phx-connected"></div>',
            url="https://app.example.test/live",
        ),
        FakeResponse(
            body='<html><meta name="generator" content="Rocket"></html> actix-web',
            url="https://app.example.test/rust",
        ),
        FakeResponse(
            body="net/http: panic serving request; github.com/gofiber/fiber",
            url="https://app.example.test/go",
        ),
        FakeResponse(
            body="io.ktor.server.engine embeddedServer",
            url="https://app.example.test/kotlin",
        ),
        FakeResponse(
            body="playframework play.api.mvc",
            url="https://app.example.test/scala",
        ),
        FakeResponse(
            body="Symfony\\Component\\HttpKernel",
            url="https://app.example.test/symfony",
        ),
        FakeResponse(
            body="FastAPI fastapi.applications",
            url="https://app.example.test/fastapi",
        ),
    ]

    for response in responses:
        module.analyze_response(response)

    names = _names(context)
    assert {"PHP", "Django", "Python", "Java Servlet", "Java", "ASP.NET", ".NET",
            "Spring Framework", "ASP.NET Web Forms", "Ruby on Rails", "Ruby",
            "Phoenix LiveView", "Elixir", "Rust web stack", "Rust",
            "Go web stack", "Go", "Ktor", "Kotlin", "Play Framework", "Scala",
            "Symfony", "FastAPI"} <= names


def test_detects_common_cms_frontend_and_build_tool_markers():
    module, context = _module()
    response = FakeResponse(
        headers={"Content-Type": "text/html"},
        body=(
            '<meta name="generator" content="WordPress 6.0">'
            '<script src="/wp-content/themes/site.js"></script>'
            '<div ng-version="17"></div><section data-v-a1b2c3></section>'
            '<astro-island></astro-island><div x-data="menu"></div>'
            '<script src="/@vite/client"></script>'
        ),
    )

    module.analyze_response(response)

    names = _names(context)
    assert {"WordPress", "Angular", "Vue.js", "Astro", "Alpine.js", "Vite"} <= names


def test_identifies_streaming_and_rpc_protocols_from_metadata_not_payload_values():
    module, context = _module()
    cases = [
        ({"Content-Type": "text/event-stream"}, "Server-Sent Events"),
        ({"Content-Type": "application/grpc"}, "gRPC"),
        ({"Content-Type": "application/soap+xml"}, "SOAP"),
        ({"Content-Type": "application/graphql-response+json"}, "GraphQL"),
        ({"Content-Type": "application/cbor"}, "CBOR"),
        ({"Upgrade": "websocket"}, "WebSocket"),
    ]
    for headers, expected in cases:
        module.analyze_response(FakeResponse(headers=headers, url="https://app.example.test/api/stream"))

    names = _names(context)
    assert {expected for _, expected in cases} <= names


def test_graphql_route_and_request_media_types_are_inventoried():
    module, context = _module()
    response = FakeResponse(
        headers={"Content-Type": "application/json"},
        url="https://app.example.test/api/graphql",
        request_headers={"Content-Type": "application/graphql"},
    )

    module.analyze_response(response)

    assert {"GraphQL"} <= _names(context)
    assert context.shared["technology_inventory"]["technologies"]["GraphQL"]["category"] == "protocol"


def test_confidence_uses_distinct_signal_classes_not_repeated_responses():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={"Server": "nginx"},
        url="https://app.example.test/a",
    ))
    first = context.shared["technology_inventory"]["technologies"]["Nginx"]["confidence"]

    module.analyze_response(FakeResponse(
        headers={"Server": "nginx"},
        url="https://app.example.test/b",
    ))
    second = context.shared["technology_inventory"]["technologies"]["Nginx"]["confidence"]

    assert first == second

    module.analyze_response(FakeResponse(
        headers={"Server": "nginx", "X-Powered-By": "PHP"},
        url="https://app.example.test/c.php",
    ))
    assert context.shared["technology_inventory"]["technologies"]["Nginx"]["confidence"] == first
    assert "PHP" in _names(context)


def test_binary_responses_do_not_get_scanned_as_html_text():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={"Content-Type": "image/png"},
        body='<div ng-version="99"></div> /wp-content/',
    ))
    assert _names(context) == set()


def test_server_version_finding_does_not_echo_raw_header_value():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={"Server": "nginx/1.24.0-private-build"},
    ))
    assert len(context.findings) == 1
    assert context.findings[0]["evidence"] == {
        "header_name": "Server",
        "version_disclosed": True,
    }


def test_inventory_has_global_evidence_limits():
    module, context = _module()
    module.MAX_TOTAL_SIGNALS = 3
    signals = []
    for index in range(8):
        signals.append({
            "name": f"Tech-{index}",
            "category": "framework",
            "source": "header:test",
            "indicator": f"safe marker {index}",
            "confidence": 0.7,
            "path": f"/page-{index}",
        })
    module._persist_signals(signals)
    inventory = context.shared["technology_inventory"]
    assert inventory["signal_count"] <= 3
    assert inventory["technology_count"] <= 3



def test_detects_soap_xmlrpc_and_jsonrpc_by_protocol_envelopes():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={"Content-Type": "text/xml; charset=utf-8"},
        body='<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"></soap:Envelope>',
        url="https://app.example.test/service",
    ))
    module.analyze_response(FakeResponse(
        headers={"Content-Type": "text/xml"},
        body="<methodCall><methodName>health</methodName></methodCall>",
        url="https://app.example.test/xmlrpc",
    ))
    module.analyze_response(FakeResponse(
        headers={"Content-Type": "application/json"},
        body='{"jsonrpc":"2.0","method":"health","id":1}',
        url="https://app.example.test/rpc",
    ))

    assert {"SOAP", "XML-RPC", "JSON-RPC"} <= _names(context)


def test_unicode_application_content_is_processed_without_locale_assumptions():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={"Content-Type": "text/html; charset=utf-8"},
        body='<html lang="ar" dir="rtl"><h1>لوحة التحكم</h1><div data-reactroot></div></html>',
        url="https://app.example.test/ar/dashboard",
    ))
    assert "React" in _names(context)


def test_edge_platform_headers_are_identified_without_storing_header_values():
    module, context = _module()
    module.analyze_response(FakeResponse(
        headers={
            "CF-Ray": "private-correlation-id",
            "X-Vercel-ID": "private-deployment-id",
        },
    ))

    inventory = context.shared["technology_inventory"]
    assert {"Cloudflare", "Vercel"} <= set(inventory["technologies"])
    serialized = repr(inventory)
    assert "private-correlation-id" not in serialized
    assert "private-deployment-id" not in serialized


def test_fingerprint_passively_inventories_jsonrpc_request_and_response_metadata():
    import json

    request = SimpleNamespace(
        method="POST",
        url="https://app.example.test/rpc?access_token=never-store",
        headers={"Content-Type": "application/json"},
        body=json.dumps({
            "jsonrpc": "2.0",
            "method": "orders.lookup",
            "params": {"orderId": "private-order-1", "accessToken": "private-token"},
            "id": "private-request-id",
        }),
    )
    response = FakeResponse(
        headers={"Content-Type": "application/json"},
        body=json.dumps({
            "jsonrpc": "2.0",
            "result": {"customerName": "private-customer"},
            "id": "private-request-id",
        }),
        url="https://app.example.test/rpc?access_token=never-store",
        request_headers={"Content-Type": "application/json"},
    )
    response.request = request

    module, context = _module()
    module.analyze_response(response)

    inventory = context.shared["protocol_message_inventory"]
    observations = inventory["observations"]
    assert len(observations) == 2
    request_record = next(item for item in observations if item["direction"] == "request")
    response_record = next(item for item in observations if item["direction"] == "response")
    assert request_record["protocol"] == "json-rpc"
    assert request_record["endpoint_path"] == "/rpc"
    assert request_record["http_method"] == "POST"
    assert request_record["messages"][0]["method"] == "orders.lookup"
    assert request_record["messages"][0]["parameter_names"] == ["orderId"]
    assert response_record["messages"][0]["message_kind"] == "success_response"
    serialized = repr(inventory)
    for secret in (
        "private-order-1", "private-token", "private-request-id",
        "private-customer", "never-store", "accessToken",
    ):
        assert secret not in serialized
    assert inventory["raw_messages_persisted"] is False
    assert inventory["message_values_persisted"] is False
    assert inventory["active_protocol_requests_sent"] == 0
    assert context.findings == []


def test_fingerprint_passively_inventories_xmlrpc_types_without_values():
    request = SimpleNamespace(
        method="POST",
        url="https://app.example.test/xmlrpc",
        headers={"Content-Type": "text/xml"},
        body="""<methodCall><methodName>orders.lookup</methodName><params>
          <param><value><string>private-customer</string></value></param>
          <param><value><int>42</int></value></param>
        </params></methodCall>""",
    )
    response = FakeResponse(
        headers={"Content-Type": "text/xml"},
        body="<methodResponse><params><param><value><string>private-result</string></value></param></params></methodResponse>",
        url="https://app.example.test/xmlrpc",
    )
    response.request = request

    module, context = _module()
    module.analyze_response(response)

    inventory = context.shared["protocol_message_inventory"]
    request_record = next(item for item in inventory["observations"] if item["direction"] == "request")
    response_record = next(item for item in inventory["observations"] if item["direction"] == "response")
    assert request_record["protocol"] == "xml-rpc"
    assert request_record["method"] == "orders.lookup"
    assert request_record["parameter_types"] == ["string", "int"]
    assert response_record["message_kind"] == "success_response"
    assert "private-customer" not in repr(inventory)
    assert "private-result" not in repr(inventory)


def test_fingerprint_does_not_inventory_out_of_scope_rpc_response():
    module, context = _module()

    context.is_in_scope = lambda _url: False
    module.context = context
    response = FakeResponse(
        headers={"Content-Type": "application/json"},
        body='{"jsonrpc":"2.0","result":"must-not-be-recorded","id":1}',
        url="https://outside.example.test/rpc",
    )

    module.analyze_response(response)

    assert "protocol_message_inventory" not in context.shared


def test_fingerprint_caps_rpc_observations_and_skips_unbuffered_streams():
    module, context = _module()
    module.MAX_RPC_OBSERVATIONS = 1

    response = FakeResponse(
        headers={"Content-Type": "application/json"},
        body='{"jsonrpc":"2.0","result":"one","id":1}',
        url="https://app.example.test/rpc",
    )
    module.analyze_response(response)

    second = FakeResponse(
        headers={"Content-Type": "application/json"},
        body='{"jsonrpc":"2.0","result":"two","id":2}',
        url="https://app.example.test/other-rpc",
    )
    module.analyze_response(second)
    assert context.shared["protocol_message_inventory"]["observation_count"] == 1

    unbuffered = FakeResponse(
        headers={"Content-Type": "application/json"},
        body='{"jsonrpc":"2.0","result":"streamed","id":3}',
        url="https://app.example.test/stream",
    )
    unbuffered._content_consumed = False
    unbuffered._content = False
    before = context.shared["protocol_message_inventory"]["observation_count"]
    module.analyze_response(unbuffered)
    assert context.shared["protocol_message_inventory"]["observation_count"] == before


def test_report_template_parses_and_includes_sanitized_rpc_inventory_section():
    from pathlib import Path
    from jinja2 import Environment

    template_path = (
        Path(__file__).resolve().parents[1]
        / "scanner" / "templates" / "report_template.html"
    )
    source = template_path.read_text(encoding="utf-8")
    Environment().parse(source)

    assert 'id="protocol-message-inventory"' in source
    assert "protocol_message_inventory.get('observation_count'" in source
    assert "parameter_names" in source
    assert "parameter_types" in source
    assert "No additional RPC calls were sent." in source
