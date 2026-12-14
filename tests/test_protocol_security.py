"""Protocol security and passive WebSocket frame-inventory regressions."""

import json
import logging

from scanner.modules.ProtocolSecurityModule import ProtocolSecurityModule
from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule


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
