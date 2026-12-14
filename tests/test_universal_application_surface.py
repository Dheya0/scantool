"""Tests for unified application contracts, protocol routing, and scope enforcement."""

import json
import logging
from types import SimpleNamespace

from scanner.modules.UniversalApplicationSurfaceModule import UniversalApplicationSurfaceModule


class FakeResponse:
    def __init__(self, body, content_type="application/json", status=200):
        self.status_code = status
        self.headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body.encode("utf-8"))),
        }
        self.encoding = "utf-8"
        self._body = body
        self.closed = False

    @property
    def text(self):
        return self._body

    def iter_content(self, chunk_size=8192):
        data = self._body.encode("utf-8")
        for index in range(0, len(data), chunk_size):
            yield data[index:index + chunk_size]

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self, responses=None):
        self.target_url = "https://api.example.test/"
        self.options = {"scope_domains": "", "scope_ports": []}
        self.remaining_scan_seconds = 300
        self.responses = responses or {}
        self.calls = []
        self.shared = {
            "urls_found": set(),
            "apis_found": set(),
            "forms_found": [],
            "technology_inventory": {"technologies": {}},
            "browser_network_observations": [],
        }

    def is_in_scope(self, url):
        return isinstance(url, str) and (
            url.startswith("https://api.example.test/")
            or url.startswith("http://api.example.test/")
        )

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def merge_discovery_results(self, urls=None, forms=None):
        if urls:
            self.shared.setdefault("urls_found", set()).update(urls)
        if forms:
            existing = self.shared.setdefault("forms_found", [])
            for item in forms:
                if item not in existing:
                    existing.append(item)

    def make_request(self, method, url, **kwargs):
        self.calls.append((method.upper(), url, kwargs))
        response = self.responses.get(url)
        if callable(response):
            return response(method, url, kwargs)
        return response


def _module(context):
    module = object.__new__(UniversalApplicationSurfaceModule)
    module.context = context
    module.logger = logging.getLogger("universal-surface-tests")
    module._docs_seen = set()
    return module


def test_asyncapi_v2_inventory_captures_channels_and_scoped_protocol_servers():
    context = FakeContext()
    module = _module(context)
    data = {
        "asyncapi": "2.6.0",
        "info": {"title": "Orders", "version": "1.0.0"},
        "servers": {
            "production": {"url": "api.example.test:443", "protocol": "wss"},
            "broker": {"url": "outside.example.org:1883", "protocol": "mqtt"},
        },
        "channels": {
            "orders/{orderId}": {
                "publish": {"message": {"name": "OrderCreated"}},
                "subscribe": {"message": {"name": "OrderUpdated"}},
            }
        },
    }

    contract = module._parse_asyncapi(data, "https://api.example.test/asyncapi.json")

    assert contract["kind"] == "asyncapi"
    assert contract["version"] == "2.6.0"
    assert contract["channel_count"] == 1
    channel = contract["channels"][0]
    assert channel["operations"] == ["publish", "subscribe"]
    assert set(channel["message_names"]) == {"OrderCreated", "OrderUpdated"}
    servers = {item["name"]: item for item in contract["servers"]}
    assert servers["production"]["scope_status"] == "declared_scope"
    assert servers["production"]["host"] == "api.example.test"
    assert servers["broker"]["scope_status"] == "not_authorized_or_unresolved"
    assert servers["broker"]["host"] == ""
    assert contract["remote_references_fetched"] == 0


def test_asyncapi_v3_operations_resolve_local_channel_references_only():
    module = _module(FakeContext())
    data = {
        "asyncapi": "3.0.0",
        "servers": {
            "default": {"host": "api.example.test", "protocol": "https"}
        },
        "channels": {"orders": {"address": "orders"}},
        "operations": {
            "sendOrder": {
                "action": "send",
                "channel": {"$ref": "#/channels/orders"},
            },
            "externalOperation": {
                "action": "receive",
                "channel": {"$ref": "https://outside.example/asyncapi.yaml#/channels/orders"},
            },
        },
    }

    contract = module._parse_asyncapi(data, "https://api.example.test/asyncapi.json")

    assert contract["version"] == "3.0.0"
    assert contract["channels"][0]["operations"] == ["send"]
    assert contract["remote_references_fetched"] == 0


def test_wsdl_inventory_extracts_scoped_soap_endpoint_and_operations_without_import_fetch():
    module = _module(FakeContext())
    xml = """<?xml version="1.0"?>
    <definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
      xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
      targetNamespace="https://api.example.test/orders">
      <import namespace="external" location="https://outside.example.org/remote.wsdl"/>
      <message name="CreateOrderRequest"><part name="order" element="tns:Order"/></message>
      <binding name="OrdersBinding" type="tns:OrdersPortType">
        <operation name="CreateOrder">
          <soap:operation soapAction="https://api.example.test/CreateOrder"/>
        </operation>
      </binding>
      <service name="OrdersService">
        <port name="OrdersPort" binding="tns:OrdersBinding">
          <soap:address location="https://api.example.test/soap/orders"/>
        </port>
        <port name="ExternalPort" binding="tns:OrdersBinding">
          <soap:address location="https://outside.example.org/soap/orders"/>
        </port>
      </service>
    </definitions>"""
    root = module._parse_xml_document(xml)

    contract = module._parse_wsdl(root, "https://api.example.test/orders.wsdl")

    assert contract["kind"] == "wsdl"
    assert contract["operation_count"] == 1
    assert contract["operations"][0]["endpoint"] == "https://api.example.test/soap/orders"
    assert contract["operations"][0]["soap_action_present"] is True
    assert contract["remote_imports_fetched"] == 0
    assert "outside.example.org" not in repr(contract)


def test_wadl_inventory_builds_only_safe_read_forms_and_holds_mutations_back():
    module = _module(FakeContext())
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/orders/{orderId}">
          <method name="GET" id="readOrder">
            <request><param name="orderId" style="template" required="true" default="secret-order-default"/></request>
          </method>
          <method name="POST" id="createOrder">
            <request><param name="name" style="query"/></request>
          </method>
          <method name="DELETE" id="deleteOrder"/>
        </resource>
      </resources>
    </application>"""
    root = module._parse_xml_document(xml)
    contract = module._parse_wadl(root, "https://api.example.test/application.wadl")
    forms = []
    module._record_wadl_forms(contract, forms)

    assert contract["operation_count"] == 3
    assert [item["method"] for item in forms] == ["get"]
    assert forms[0]["inputs"][0]["in"] == "path"
    assert forms[0]["inputs"][0]["value"] == ""
    assert sum(item["operator_opt_in_required"] for item in contract["operations"]) == 2


def test_xml_parser_rejects_dtd_and_entity_declarations():
    module = _module(FakeContext())
    xml = """<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    <definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><service/></definitions>"""
    assert module._parse_xml_document(xml) is None


def test_external_wadl_base_is_rejected_without_any_outbound_request():
    module = _module(FakeContext())
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://outside.example.org/">
        <resource path="private"><method name="GET"/></resource>
      </resources>
    </application>"""
    root = module._parse_xml_document(xml)

    contract = module._parse_wadl(root, "https://api.example.test/application.wadl")

    assert contract["scope_status"] == "base_out_of_scope"
    assert contract["operations"] == []


def test_candidate_discovery_fetches_contracts_with_get_only_and_builds_advisory_routing():
    asyncapi = {
        "asyncapi": "2.6.0",
        "servers": {"ws": {"url": "api.example.test/live", "protocol": "wss"}},
        "channels": {"updates": {"subscribe": {"message": {"name": "Update"}}}},
    }
    context = FakeContext(responses={
        "https://api.example.test/asyncapi.json": FakeResponse(json.dumps(asyncapi)),
    })
    module = _module(context)

    module.run()

    inventory = context.shared["universal_application_surface"]
    assert inventory["summary"]["asyncapi_documents"] == 1
    assert "websocket" in inventory["routing_plan"]["detected_protocols"]
    assert inventory["routing_plan"]["routing_is_advisory"] is True
    assert inventory["routing_plan"]["active_modules_auto_enabled"] == []
    assert inventory["safety"]["network_methods_used"] == ["GET"]
    assert inventory["safety"]["state_changing_requests_executed"] == 0
    assert all(method == "GET" for method, _, _ in context.calls)


def test_routing_uses_technology_and_browser_inventory_for_graphql_grpc_and_sse():
    context = FakeContext()
    context.shared["technology_inventory"]["technologies"] = {
        "GraphQL": {"name": "GraphQL"},
        "gRPC": {"name": "gRPC"},
        "Server-Sent Events": {"name": "Server-Sent Events"},
    }
    context.shared["browser_network_observations"] = [{
        "resource_type": "WebSocket",
        "protocol": "websocket",
    }]
    module = _module(context)

    route = module._routing_plan({"asyncapi": [], "wsdl": [], "wadl": []})

    assert {"grpc", "sse", "websocket"} <= set(route["detected_protocols"])
    assert "graphql" not in route["detected_protocols"]
    assert "graphql" in route["candidate_protocols"]
    assert not any(item["surface"] == "graphql" for item in route["routes"])
    assert any(item["surface"] == "grpc" for item in route["coverage_gaps"])
    assert any(item["surface"] == "websocket_messages" for item in route["coverage_gaps"])


def test_contract_reader_closes_response_and_rejects_oversized_document():
    module = _module(FakeContext())
    response = FakeResponse("x" * (module.MAX_DOCUMENT_BYTES + 1))
    assert module._read_bounded_text(response) is None
    assert response.closed is True



def test_contract_reference_urls_remove_credentials_and_sensitive_query_values():
    module = _module(FakeContext())
    safe = module._safe_reference_url(
        "https://contract-user:contract-pass@api.example.test/service"
        "?access_token=secret-token&version=2#private-fragment"
    )
    assert safe == "https://api.example.test/service?version="
    assert "contract-user" not in safe
    assert "contract-pass" not in safe
    assert "secret-token" not in safe
    assert "private-fragment" not in safe


def test_asyncapi_inventory_does_not_persist_server_url_path_or_query_values():
    module = _module(FakeContext())
    contract = module._parse_asyncapi({
        "asyncapi": "2.6.0",
        "servers": {
            "prod": {
                "url": "api.example.test/private-path?access_token=private-token",
                "protocol": "wss",
            }
        },
        "channels": {"updates": {"subscribe": {"message": {"name": "Update"}}}},
    }, "https://api.example.test/asyncapi.json")

    serialized = repr(contract)
    assert "private-token" not in serialized
    assert "private-path" not in serialized
    assert "access_token" not in serialized
    assert contract["servers"][0]["path_segment_count"] == 1



def test_wsdl_20_inventory_extracts_interface_operations_and_scoped_endpoint():
    module = _module(FakeContext())
    xml = """<?xml version="1.0"?>
    <description xmlns="http://www.w3.org/ns/wsdl"
      targetNamespace="https://api.example.test/orders">
      <interface name="OrdersInterface">
        <operation name="CreateOrder"/>
        <operation name="GetOrder"/>
      </interface>
      <service name="OrdersService" interface="tns:OrdersInterface">
        <endpoint name="OrdersEndpoint" binding="tns:OrdersBinding"
          address="https://api.example.test/wsdl2/orders"/>
      </service>
    </description>"""
    root = module._parse_xml_document(xml)

    contract = module._parse_wsdl(root, "https://api.example.test/orders.wsdl")

    assert contract["wsdl_version"] == "2.0"
    assert contract["operation_count"] == 2
    assert contract["scoped_endpoint_count"] == 1
    assert contract["soap_endpoint_count"] == 0
    assert {item["name"] for item in contract["operations"]} == {"CreateOrder", "GetOrder"}


def test_wadl_stateful_methods_require_explicit_allowlist():
    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/orders">
          <method name="GET" id="listOrders"/>
          <method name="POST" id="createOrder"/>
          <method name="DELETE" id="deleteOrders"/>
        </resource>
      </resources>
    </application>"""
    root = module._parse_xml_document(xml)
    contract = module._parse_wadl(root, "https://api.example.test/application.wadl")
    forms = []
    module._record_wadl_forms(contract, forms)

    assert [item["method"] for item in forms] == ["get", "post"]
    delete = next(item for item in contract["operations"] if item["method"] == "DELETE")
    assert delete["operator_opt_in_required"] is True



def test_asyncapi_non_http_default_ports_require_explicit_scope_port_authorization():
    context = FakeContext()
    module = _module(context)
    contract_data = {
        "asyncapi": "2.6.0",
        "servers": {"broker": {"url": "api.example.test", "protocol": "mqtt"}},
        "channels": {"events": {"subscribe": {"message": {"name": "Event"}}}},
    }

    without_port = module._parse_asyncapi(
        contract_data, "https://api.example.test/asyncapi.json"
    )
    assert without_port["servers"][0]["scope_status"] == "not_authorized_or_unresolved"
    assert without_port["servers"][0]["host"] == ""

    context.options["scope_ports"] = [1883]
    with_port = module._parse_asyncapi(
        contract_data, "https://api.example.test/asyncapi.json"
    )
    assert with_port["servers"][0]["scope_status"] == "declared_scope"
    assert with_port["servers"][0]["port"] == 1883



def test_wadl_json_representation_becomes_typed_json_body_points():
    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/profile">
          <method name="POST" id="updateProfile">
            <request>
              <representation mediaType="application/json">
                <param name="displayName" style="plain" required="true" default="must-not-be-kept"/>
                <param name="timezone" style="plain"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    root = module._parse_xml_document(xml)
    contract = module._parse_wadl(root, "https://api.example.test/application.wadl")
    forms = []
    module._record_wadl_forms(contract, forms)

    assert len(forms) == 1
    form = forms[0]
    assert form["content_type"] == "json"
    assert form["body_content_type"] == "application/json"
    assert form["body_template"] == {"displayName": "", "timezone": ""}
    assert {item["name"] for item in form["inputs"]} == {"displayName", "timezone"}
    assert all(item["type"] == "api_json" and item["in"] == "body" for item in form["inputs"])
    assert "must-not-be-kept" not in repr(form)


def test_wadl_json_representation_flows_into_base_injection_collector():
    from scanner.base_module import ScannerModule

    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/profile">
          <method name="POST" id="updateProfile">
            <request>
              <representation mediaType="application/json">
                <param name="displayName" style="plain" required="true"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    contract = module._parse_wadl(
        module._parse_xml_document(xml),
        "https://api.example.test/application.wadl",
    )
    forms = []
    module._record_wadl_forms(contract, forms)
    context.merge_discovery_results(forms=forms)

    collector = object.__new__(ScannerModule)
    collector.context = context
    collector.logger = logging.getLogger("wadl-json-input-tests")
    points = collector._collect_injection_points()

    point = next(item for item in points if item["param"] == "displayName")
    assert point["method"] == "post"
    assert point["body_kind"] == "json"
    assert point["context"]["body_template"] == {"displayName": ""}
    assert point["context"]["json_path"] == ["displayName"]


def test_wadl_xml_representation_is_marked_as_xml_without_retaining_values():
    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/import">
          <method name="POST" id="importXml">
            <request>
              <representation mediaType="application/xml">
                <param name="document" style="plain" default="secret-xml-default"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    contract = module._parse_wadl(
        module._parse_xml_document(xml),
        "https://api.example.test/application.wadl",
    )
    forms = []
    module._record_wadl_forms(contract, forms)

    assert len(forms) == 1
    assert forms[0]["content_type"] == "xml"
    assert forms[0]["body_content_type"] == "application/xml"
    assert all(item.get("value") == "" for item in forms[0]["inputs"])
    assert "secret-xml-default" not in repr(forms[0])



def test_wadl_json_representation_becomes_typed_json_body_points():
    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/profile">
          <method name="POST" id="updateProfile">
            <request>
              <representation mediaType="application/json">
                <param name="displayName" style="plain" required="true" default="must-not-be-kept"/>
                <param name="timezone" style="plain"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    root = module._parse_xml_document(xml)
    contract = module._parse_wadl(root, "https://api.example.test/application.wadl")
    forms = []
    module._record_wadl_forms(contract, forms)

    assert len(forms) == 1
    form = forms[0]
    assert form["content_type"] == "json"
    assert form["body_content_type"] == "application/json"
    assert form["body_template"] == {"displayName": "", "timezone": ""}
    assert {item["name"] for item in form["inputs"]} == {"displayName", "timezone"}
    assert all(item["type"] == "api_json" and item["in"] == "body" for item in form["inputs"])
    assert "must-not-be-kept" not in repr(form)


def test_wadl_json_representation_flows_into_base_injection_collector():
    from scanner.base_module import ScannerModule

    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/profile">
          <method name="POST" id="updateProfile">
            <request>
              <representation mediaType="application/json">
                <param name="displayName" style="plain" required="true"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    contract = module._parse_wadl(
        module._parse_xml_document(xml),
        "https://api.example.test/application.wadl",
    )
    forms = []
    module._record_wadl_forms(contract, forms)
    context.merge_discovery_results(forms=forms)

    collector = object.__new__(ScannerModule)
    collector.context = context
    collector.logger = logging.getLogger("wadl-json-input-tests")
    points = collector._collect_injection_points()

    point = next(item for item in points if item["param"] == "displayName")
    assert point["method"] == "post"
    assert point["body_kind"] == "json"
    assert point["context"]["body_template"] == {"displayName": ""}
    assert point["context"]["json_path"] == ["displayName"]


def test_wadl_xml_representation_is_marked_as_xml_without_retaining_values():
    context = FakeContext()
    context.options["wadl_allowed_stateful_methods"] = ["POST"]
    module = _module(context)
    xml = """<application xmlns="http://wadl.dev.java.net/2009/02">
      <resources base="https://api.example.test/">
        <resource path="v1/import">
          <method name="POST" id="importXml">
            <request>
              <representation mediaType="application/xml">
                <param name="document" style="plain" default="secret-xml-default"/>
              </representation>
            </request>
          </method>
        </resource>
      </resources>
    </application>"""
    contract = module._parse_wadl(
        module._parse_xml_document(xml),
        "https://api.example.test/application.wadl",
    )
    forms = []
    module._record_wadl_forms(contract, forms)

    assert len(forms) == 1
    assert forms[0]["content_type"] == "xml"
    assert forms[0]["body_content_type"] == "application/xml"
    assert all(item.get("value") == "" for item in forms[0]["inputs"])
    assert "secret-xml-default" not in repr(forms[0])


def test_protocol_router_reports_inventory_parsers_without_enabling_active_checks():
    context = FakeContext()
    context.shared["technology_inventory"]["technologies"] = {
        "JSON-RPC": {"name": "JSON-RPC"},
        "XML-RPC": {"name": "XML-RPC"},
        "gRPC": {"name": "gRPC"},
        "gRPC-Web": {"name": "gRPC-Web"},
    }
    routing = _module(context)._routing_plan({"asyncapi": [], "wsdl": [], "wadl": [], "openapi": []})
    routes = {item["surface"]: item for item in routing["routes"]}
    assert routes["json-rpc"]["protocol_adapter"]["status"] == "inventory_parser_available"
    assert routes["xml-rpc"]["protocol_adapter"]["active_execution_enabled"] is False
    assert routes["json-rpc"]["execution_policy"] == "metadata_parser_available_active_execution_disabled"
    assert routes["grpc"]["protocol_adapter"]["status"] == "inventory_parser_available"
    assert routes["grpc-web"]["protocol_adapter"]["status"] == "inventory_parser_available"
    assert routes["grpc"]["execution_policy"] == "grpc_inventory_only_trusted_descriptor_set_required_for_field_resolution"
    assert routes["grpc"]["descriptor_registry_status"] == "not_configured"
    assert routes["grpc-web"]["protocol_adapter"]["protobuf_payloads_decoded"] is True
    assert routes["grpc-web"]["protocol_adapter"]["protobuf_decode_level"] == "wire_metadata_or_operator_trusted_descriptor_set"
    assert routes["grpc-web"]["protocol_adapter"]["protobuf_schema_resolved"] == "when_matching_descriptor_set_is_supplied"
    assert routing["active_modules_auto_enabled"] == []
    assert any(
        item["surface"] == "grpc"
        and item["status"] == "wire_metadata_available_descriptor_set_required"
        for item in routing["coverage_gaps"]
    )
    assert any(
        item["surface"] == "grpc-web"
        and item["status"] == "wire_metadata_available_descriptor_set_required"
        for item in routing["coverage_gaps"]
    )
    assert any(
        item["surface"] == "json-rpc"
        and item["status"] == "metadata_parser_available_active_testing_not_implemented"
        for item in routing["coverage_gaps"]
    )


def test_browser_observed_grpc_method_uses_loaded_descriptor_registry_for_routing():
    context = FakeContext()
    context.shared["browser_network_observations"] = [{
        "url": "https://api.example.test/sample.Inventory/Get",
        "method": "POST",
        "resource_type": "XHR",
        "protocol": "grpc",
        "request_content_type": "application/grpc",
        "response_mime_type": "application/grpc",
        "grpc_method_path": "/sample.Inventory/Get",
        "grpc_descriptor_matched": True,
    }]
    context.shared["grpc_descriptor_registry_summary"] = {
        "descriptor_status": "loaded",
        "descriptor_methods_loaded": 4,
    }

    routing = _module(context)._routing_plan({
        "asyncapi": [], "wsdl": [], "wadl": [], "openapi": [],
    })
    grpc_route = next(item for item in routing["routes"] if item["surface"] == "grpc")
    grpc_gap = next(item for item in routing["coverage_gaps"] if item["surface"] == "grpc")

    assert "grpc" in routing["detected_protocols"]
    assert grpc_route["descriptor_registry_status"] == "loaded"
    assert grpc_route["descriptor_methods_loaded"] == 4
    assert grpc_route["execution_policy"] == "descriptor_aware_passive_decode_active_rpc_disabled"
    assert grpc_route["active_rpc_invocation_enabled"] is False
    assert grpc_gap["status"] == "descriptor_aware_passive_decoder_available_active_rpc_disabled"


def test_browser_protocol_marker_discovers_graphql_on_custom_route():
    context = FakeContext()
    context.shared["browser_network_observations"] = [{
        "url": "https://api.example.test/gateway/execute",
        "method": "POST",
        "resource_type": "Fetch",
        "protocol": "graphql",
        "graphql_operation_present": True,
        "request_content_type": "application/json",
        "response_mime_type": "application/json",
    }]
    module = _module(context)

    route = module._routing_plan({"asyncapi": [], "wsdl": [], "wadl": []})

    assert "graphql" in route["detected_protocols"]
    graphql_route = next(item for item in route["routes"] if item["surface"] == "graphql")
    assert graphql_route["recommended_modules"] == ["GraphQLSecurityModule"]


def test_graphql_path_name_alone_is_not_confirmed_protocol_discovery():
    context = FakeContext()
    context.shared["apis_found"] = {"https://api.example.test/graphql"}
    context.shared["forms_found"] = [{
        "url": "https://api.example.test/v2/graphql",
        "method": "post",
    }]
    route = _module(context)._routing_plan({"asyncapi": [], "wsdl": [], "wadl": [], "openapi": []})

    assert "graphql" not in route["detected_protocols"]
    assert "graphql" in route["candidate_protocols"]
    assert not any(item["surface"] == "graphql" for item in route["routes"])
