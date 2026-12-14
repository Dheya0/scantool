"""Protocol security and passive WebSocket frame-inventory regressions."""

import json
import logging

from scanner.modules.ProtocolSecurityModule import ProtocolSecurityModule
from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule
from scanner.protocol_adapters import build_protobuf_descriptor_registry


class _Response:
    def __init__(self, body, status=200, content_type="application/json"):
        self.text = body
        self.content = body.encode("utf-8")
        self.status_code = status
        self.headers = {"Content-Type": content_type}


class _Session:
    def close(self):
        self.closed = True


class _ProtocolContext:
    target_url = "https://api.example.test/"
    remaining_scan_seconds = 120

    def __init__(self, options=None, anonymous_body=None):
        self.options = options or {}
        self.shared = {}
        self.calls = []
        self.findings = []
        self.anonymous_body = anonymous_body or (
            '{"jsonrpc":"2.0","error":{"code":-32601,"message":"not found"},"id":1}'
        )

    def snapshot_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, _url):
        return True

    def make_request(self, method, url, **kwargs):
        self.calls.append(("authenticated", method, url, kwargs))
        return _Response(
            '{"jsonrpc":"2.0","result":{"status":"ok"},"id":"esscan-rpc"}'
        )

    def create_scoped_session(self):
        return _Session()

    def make_scoped_session_request(self, session, method, url, **kwargs):
        self.calls.append(("anonymous", method, url, kwargs))
        return _Response(self.anonymous_body)

    def add_vulnerability(self, **kwargs):
        self.findings.append(kwargs)


class _BrowserContext:
    target_url = "https://api.example.test/"
    options = {}

    def __init__(self):
        self.shared = {}

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def set_shared_data(self, key, value):
        self.shared[key] = value

    def is_in_scope(self, _url):
        return True


class _PerformanceDriver:
    def __init__(self, messages):
        self.messages = [
            {"message": json.dumps({"message": item})}
            for item in messages
        ]

    def get_log(self, _name):
        return self.messages


def _frame_event(method, payload, opcode=1, request_id="ws-1", timestamp=1.0):
    return {
        "method": method,
        "params": {
            "requestId": request_id,
            "timestamp": timestamp,
            "response": {"opcode": opcode, "payloadData": payload},
        },
    }


def _crawler_for_browser_events():
    module = object.__new__(UniversalCrawlerModule)
    module.context = _BrowserContext()
    module.logger = logging.getLogger("websocket-frame-test")
    module._browser_observation_sequence = 0
    module._browser_session_id = "test-browser-session"
    module._browser_frame_pages = {
        "frame-1": "https://api.example.test/page"
    }
    module._browser_frame_loaders = {"frame-1": "loader-1"}
    module._browser_inflight_requests = {}
    module._browser_websocket_requests = {}
    module._websocket_frames_seen = 0
    module._websocket_frame_observations = []
    module.urls_found = set()
    module.apis_found = set()
    module.forms_found = []
    module._store_browser_request_form = lambda *_args, **_kwargs: None
    module._is_valid_target = lambda _url: True
    return module


def test_rpc_method_authorization_comparison_is_only_run_for_explicitly_allowlisted_method():
    context = _ProtocolContext(options={
        "protocol_active_test_authorized": True,
        "protocol_read_only_methods": ["status.get"],
        "cookies": [{"name": "sid", "value": "primary-session"}],
    })
    context.shared["browser_network_observations"] = [{
        "url": "https://api.example.test/rpc",
        "protocol": "json-rpc",
        "rpc_message_metadata": {
            "protocol": "json-rpc",
            "message_kind": "request",
            "messages": [{"message_kind": "request", "method": "status.get"}],
        },
    }]

    ProtocolSecurityModule(context).run()

    summary = context.shared["protocol_security_summary"]
    assert summary["active_methods_tested"] == 1
    assert summary["anonymous_success_candidates"] == 0
    assert summary["protected_methods_observed"] == 1
    assert len(context.calls) == 2
    assert all(call[1] == "POST" for call in context.calls)
    assert all(call[3]["allow_redirects"] is False for call in context.calls)
    assert context.findings == []


def test_rpc_method_returned_to_anonymous_session_is_review_candidate_not_confirmed_finding():
    success_body = '{"jsonrpc":"2.0","result":{"status":"public"},"id":1}'
    context = _ProtocolContext(
        options={
            "protocol_active_test_authorized": True,
            "protocol_read_only_methods": ["status.get"],
            "cookies": [{"name": "sid", "value": "primary-session"}],
        },
        anonymous_body=success_body,
    )
    context.shared["browser_network_observations"] = [{
        "url": "https://api.example.test/rpc",
        "protocol": "json-rpc",
        "rpc_message_metadata": {
            "protocol": "json-rpc",
            "message_kind": "request",
            "messages": [{"message_kind": "request", "method": "status.get"}],
        },
    }]

    ProtocolSecurityModule(context).run()

    assert len(context.findings) == 1
    finding = context.findings[0]
    assert finding["name"] == "RPC Method Authorization Review Candidate"
    assert finding["evidence"]["candidate_only"] is True
    assert finding["evidence"]["parameters_sent"] == 0
    assert '"status":"public"' not in str(finding)
    assert "response_values_persisted" in finding["evidence"]


def test_rpc_execution_is_not_attempted_without_active_authorization_and_allowlist():
    context = _ProtocolContext(options={
        "cookies": [{"name": "sid", "value": "primary-session"}],
    })
    context.shared["browser_network_observations"] = [{
        "url": "https://api.example.test/rpc",
        "protocol": "json-rpc",
        "rpc_message_metadata": {
            "protocol": "json-rpc",
            "messages": [{"message_kind": "request", "method": "status.get"}],
        },
    }]

    ProtocolSecurityModule(context).run()

    assert context.calls == []
    assert context.shared["protocol_security_summary"]["active_methods_tested"] == 0


def test_browser_crawler_records_websocket_frame_direction_hash_and_rpc_metadata_only():
    module = _crawler_for_browser_events()
    request = {
        "method": "Network.webSocketCreated",
        "params": {
            "requestId": "ws-1",
            "timestamp": 1.0,
            "url": "wss://api.example.test/live",
            "initiator": {"type": "script"},
        },
    }
    sent_payload = json.dumps({
        "jsonrpc": "2.0",
        "method": "status.get",
        "params": {"accountId": "private-account-123"},
        "id": "private-request-id",
    })
    received_payload = json.dumps({
        "jsonrpc": "2.0",
        "result": {"password": "private-frame-secret"},
        "id": "private-request-id",
    })
    module._extract_network_logs(
        _PerformanceDriver([
            request,
            _frame_event("Network.webSocketFrameSent", sent_payload, timestamp=2.0),
            _frame_event("Network.webSocketFrameReceived", received_payload, timestamp=3.0),
        ]),
        "https://api.example.test/page",
    )

    observations = module.context.shared["browser_network_observations"]
    websocket = observations[0]
    frames = module.context.shared["websocket_frame_observations"]
    summary = module.context.shared["websocket_frame_capture_summary"]

    assert websocket["resource_type"] == "WebSocket"
    assert websocket["websocket_frames_recorded"] is True
    assert websocket["websocket_frames_sent"] == 1
    assert websocket["websocket_frames_received"] == 1
    assert websocket["protocol"] == "json-rpc"
    assert websocket["rpc_methods_observed"] == ["status.get"]
    assert len(frames) == 2
    assert {item["direction"] for item in frames} == {"sent", "received"}
    assert all(item["payload_captured"] is False for item in frames)
    assert summary["frames_observed"] == 2
    assert summary["payload_values_persisted"] is False

    serialized = repr({
        "observations": observations,
        "frames": frames,
        "summary": summary,
    })
    for secret in (
        "private-account-123",
        "private-request-id",
        "private-frame-secret",
        sent_payload,
        received_payload,
    ):
        assert secret not in serialized


def _trusted_grpc_descriptor_registry():
    import base64
    from google.protobuf.descriptor_pb2 import FileDescriptorProto, FileDescriptorSet

    file_proto = FileDescriptorProto(name="security_test.proto", package="testing")
    request = file_proto.message_type.add(name="GetRequest")
    field = request.field.add(name="query")
    field.number = 1
    field.label = field.LABEL_OPTIONAL
    field.type = field.TYPE_STRING

    response = file_proto.message_type.add(name="GetResponse")
    field = response.field.add(name="result_name")
    field.number = 1
    field.label = field.LABEL_OPTIONAL
    field.type = field.TYPE_STRING
    secret = response.field.add(name="access_token")
    secret.number = 2
    secret.label = secret.LABEL_OPTIONAL
    secret.type = secret.TYPE_STRING

    service = file_proto.service.add(name="Catalog")
    method = service.method.add(name="Get")
    method.input_type = ".testing.GetRequest"
    method.output_type = ".testing.GetResponse"

    descriptor_set = FileDescriptorSet()
    descriptor_set.file.add().CopyFrom(file_proto)
    encoded = base64.b64encode(descriptor_set.SerializeToString()).decode("ascii")
    return build_protobuf_descriptor_registry(encoded)


class _GrpcPerformanceDriver(_PerformanceDriver):
    def __init__(self, messages, response_body):
        super().__init__(messages)
        self.response_body = response_body
        self.commands = []

    def execute_cdp_cmd(self, command, params):
        self.commands.append((command, params))
        if command != "Network.getResponseBody":
            raise AssertionError("Unexpected CDP command")
        return {"body": self.response_body, "base64Encoded": True}


def _grpc_response_frame(message_bytes):
    return bytes([0]) + len(message_bytes).to_bytes(4, "big") + message_bytes


def test_captured_grpc_response_is_decoded_with_trusted_descriptor_and_reported_without_values():
    import base64
    from google.protobuf import message_factory

    registry = _trusted_grpc_descriptor_registry()
    assert registry["status"] == "loaded"
    method_path = "/testing.Catalog/Get"
    descriptor = registry["pool"].FindMessageTypeByName("testing.GetResponse")
    response_class = message_factory.GetMessageClass(descriptor)
    payload = response_class(
        result_name="synthetic-result-value",
        access_token="synthetic-private-token",
    ).SerializeToString()
    framed = _grpc_response_frame(payload)
    request_id = "grpc-request-1"
    driver = _GrpcPerformanceDriver([
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": request_id,
                "timestamp": 1.0,
                "type": "XHR",
                "documentURL": "https://api.example.test/page",
                "request": {
                    "url": "https://api.example.test" + method_path,
                    "method": "POST",
                    "headers": {"Content-Type": "application/grpc"},
                    "postData": "",
                },
            },
        },
        {
            "method": "Network.responseReceived",
            "params": {
                "requestId": request_id,
                "response": {"status": 200, "mimeType": "application/grpc"},
            },
        },
        {
            "method": "Network.loadingFinished",
            "params": {
                "requestId": request_id,
                "encodedDataLength": len(framed),
            },
        },
    ], base64.b64encode(framed).decode("ascii"))

    module = _crawler_for_browser_events()
    module._grpc_descriptor_registry = registry
    module._grpc_message_decode_enabled = True
    module._grpc_message_observations = []
    module._grpc_payload_capture_summary = {
        "capture_authorized": True,
        "descriptor_status": "loaded",
        "descriptor_files_loaded": 1,
        "descriptor_services_loaded": 1,
        "descriptor_methods_loaded": 1,
        "descriptor_source_sha256": registry["descriptor_source_sha256"],
        "grpc_requests_observed": 0,
        "grpc_responses_observed": 0,
        "grpc_response_bodies_read": 0,
        "grpc_messages_inspected": 0,
        "grpc_messages_schema_resolved": 0,
        "grpc_messages_skipped": 0,
        "raw_message_values_persisted": False,
        "field_values_persisted": False,
        "active_rpc_requests_sent": 0,
        "skip_reasons": {},
    }
    module.context.set_shared_data("grpc_descriptor_registry_summary", {
        "descriptor_status": "loaded",
        "descriptor_files_loaded": 1,
        "descriptor_services_loaded": 1,
        "descriptor_methods_loaded": 1,
    })
    module._extract_network_logs(driver, "https://api.example.test/page")

    observations = module.context.shared["browser_network_observations"]
    grpc_request = next(item for item in observations if item.get("protocol") == "grpc")
    messages = module.context.shared["grpc_message_observations"]
    capture = module.context.shared["grpc_payload_capture_summary"]
    assert grpc_request["grpc_method_path"] == method_path
    assert grpc_request["grpc_descriptor_matched"] is True
    assert len(driver.commands) == 1
    assert len(messages) == 1
    assert messages[0]["protobuf_messages"][0].get("descriptor_decode_status") == "decoded", messages[0]["protobuf_messages"][0]
    assert messages[0]["protobuf_schema_resolved"] is True, messages[0]
    assert messages[0]["direction"] == "response"
    fields = messages[0]["protobuf_messages"][0]["protobuf_fields"]
    assert [field["field_name"] for field in fields] == ["result_name"]
    assert messages[0]["protobuf_messages"][0]["sensitive_field_names_omitted"] == 1
    assert capture["grpc_response_bodies_read"] == 1
    assert capture["grpc_messages_schema_resolved"] == 1
    assert capture["raw_message_values_persisted"] is False
    assert "synthetic-result-value" not in repr(module.context.shared)
    assert "synthetic-private-token" not in repr(module.context.shared)

    module.context.snapshot_shared_data = lambda key, default=None: module.context.shared.get(key, default)
    ProtocolSecurityModule(module.context).run()
    protocol_summary = module.context.shared["protocol_security_summary"]
    assert protocol_summary["grpc_endpoints_observed"] == 1
    assert protocol_summary["grpc_descriptor_matched_endpoints"] == 1
    assert protocol_summary["grpc_messages_schema_resolved"] == 1
    assert protocol_summary["grpc_active_methods_tested"] == 0
    assert protocol_summary["grpc_field_values_persisted"] is False
    rpc_inventory = module.context.shared["protocol_message_inventory"]
    grpc_graph_item = next(
        item for item in rpc_inventory["observations"] if item["protocol"] == "grpc"
    )
    assert grpc_graph_item["descriptor_method_path"] == method_path
    assert grpc_graph_item["messages"][0]["parameter_names"] == ["result_name"]
    assert "synthetic-result-value" not in repr(rpc_inventory)
    assert "synthetic-private-token" not in repr(rpc_inventory)


def test_grpc_response_body_is_not_read_without_explicit_synthetic_decode_consent():
    registry = _trusted_grpc_descriptor_registry()
    request_id = "grpc-request-no-consent"
    driver = _GrpcPerformanceDriver([
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": request_id,
                "timestamp": 1.0,
                "type": "XHR",
                "documentURL": "https://api.example.test/page",
                "request": {
                    "url": "https://api.example.test/testing.Catalog/Get",
                    "method": "POST",
                    "headers": {"Content-Type": "application/grpc"},
                },
            },
        },
        {
            "method": "Network.responseReceived",
            "params": {
                "requestId": request_id,
                "response": {"status": 200, "mimeType": "application/grpc"},
            },
        },
        {
            "method": "Network.loadingFinished",
            "params": {"requestId": request_id, "encodedDataLength": 12},
        },
    ], "")

    module = _crawler_for_browser_events()
    module._grpc_descriptor_registry = registry
    module._grpc_message_decode_enabled = False
    module._grpc_message_observations = []
    module._grpc_payload_capture_summary = {
        "capture_authorized": False,
        "descriptor_status": "loaded",
        "descriptor_files_loaded": 1,
        "descriptor_services_loaded": 1,
        "descriptor_methods_loaded": 1,
        "descriptor_source_sha256": registry["descriptor_source_sha256"],
        "grpc_requests_observed": 0,
        "grpc_responses_observed": 0,
        "grpc_response_bodies_read": 0,
        "grpc_messages_inspected": 0,
        "grpc_messages_schema_resolved": 0,
        "grpc_messages_skipped": 0,
        "raw_message_values_persisted": False,
        "field_values_persisted": False,
        "active_rpc_requests_sent": 0,
        "skip_reasons": {},
    }

    module._extract_network_logs(driver, "https://api.example.test/page")

    assert driver.commands == []
    assert module.context.shared["grpc_message_observations"] == []
    summary = module.context.shared["grpc_payload_capture_summary"]
    assert summary["grpc_response_bodies_read"] == 0
    assert summary["skip_reasons"] == {"descriptor_decode_not_authorized": 1}


def test_websocket_capture_limits_retained_frame_metadata():
    module = _crawler_for_browser_events()
    request = {
        "method": "Network.webSocketCreated",
        "params": {
            "requestId": "ws-1",
            "timestamp": 1.0,
            "url": "wss://api.example.test/live",
        },
    }
    events = [request]
    events.extend(
        _frame_event(
            "Network.webSocketFrameReceived",
            '{"type":"heartbeat","id":%d}' % index,
            timestamp=float(index + 2),
        )
        for index in range(260)
    )

    module._extract_network_logs(_PerformanceDriver(events), "https://api.example.test/page")

    summary = module.context.shared["websocket_frame_capture_summary"]
    assert summary["frames_observed"] == 260
    assert summary["frames_metadata_retained"] == 250
    assert summary["frame_capture_complete"] is False
    assert len(module.context.shared["websocket_frame_observations"]) == 250
