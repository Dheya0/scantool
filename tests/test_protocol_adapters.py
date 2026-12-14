"""Regression tests for inventory-first protocol adapters."""
import json
import pytest

from scanner.protocol_adapters import (
    JSONRPCAdapter, XMLRPCAdapter, GRPCAdapter, GRPCWebAdapter,
    build_protocol_test_plan, describe_protocol_adapter, get_protocol_adapter,
)


def test_jsonrpc_request_inventory_keeps_metadata_and_discards_values():
    inventory = JSONRPCAdapter().inspect(json.dumps({
        "jsonrpc": "2.0", "method": "orders.lookup",
        "params": {
            "orderId": "private-order-123",
            "profile": {"displayName": "private-name", "accessToken": "private-token"},
        },
        "id": "secret-request-id",
    }))
    serialized = repr(inventory)
    assert inventory["protocol"] == "json-rpc"
    assert inventory["message_kind"] == "request"
    assert inventory["messages"][0]["method"] == "orders.lookup"
    assert inventory["messages"][0]["id_type"] == "string"
    assert set(inventory["messages"][0]["parameter_names"]) == {
        "orderId", "profile", "profile.displayName"
    }
    for secret in ("private-order-123", "private-name", "private-token", "secret-request-id", "accessToken"):
        assert secret not in serialized
    assert inventory["raw_message_persisted"] is False


def test_jsonrpc_notification_and_batch_metadata_are_classified():
    inventory = JSONRPCAdapter().inspect(json.dumps([
        {"jsonrpc": "2.0", "method": "health.check", "params": []},
        {"jsonrpc": "2.0", "result": {"status": "private"}, "id": 7},
        {"jsonrpc": "2.0", "error": {"code": -32601, "message": "private-error"}, "id": 8},
    ]))
    assert inventory["batch"] is True
    assert inventory["message_count"] == 3
    assert inventory["messages"][0]["notification"] is True
    assert inventory["messages"][1]["message_kind"] == "success_response"
    assert inventory["messages"][2]["error_code"] == -32601
    assert "private" not in repr(inventory)
    assert "private-error" not in repr(inventory)


def test_jsonrpc_rejects_invalid_versions_unrecognized_messages_and_oversized_input():
    adapter = JSONRPCAdapter()
    assert adapter.inspect('{"jsonrpc":"1.0","method":"x","id":1}') is None
    assert adapter.inspect('{"jsonrpc":"2.0","params":{}}') is None
    assert adapter.inspect("x" * 256_001) is None


def test_sensitive_jsonrpc_method_identifiers_are_not_persisted():
    inventory = JSONRPCAdapter().inspect('{"jsonrpc":"2.0","method":"auth.getAccessToken","id":1}')
    assert inventory["messages"][0]["method"] == ""
    assert "AccessToken" not in repr(inventory)


def test_xmlrpc_request_inventory_keeps_types_not_values():
    xml = """<?xml version="1.0"?>
    <methodCall><methodName>orders.lookup</methodName><params>
      <param><value><string>private-customer</string></value></param>
      <param><value><int>42</int></value></param>
    </params></methodCall>"""
    inventory = XMLRPCAdapter().inspect(xml)
    assert inventory["protocol"] == "xml-rpc"
    assert inventory["message_kind"] == "request"
    assert inventory["method"] == "orders.lookup"
    assert inventory["parameter_count"] == 2
    assert inventory["parameter_types"] == ["string", "int"]
    assert "private-customer" not in repr(inventory)
    assert "42" not in repr(inventory)
    assert inventory["message_values_persisted"] is False


def test_xmlrpc_fault_inventory_retains_safe_member_names_only():
    xml = """<methodResponse><fault><value><struct>
      <member><name>faultCode</name><value><int>5</int></value></member>
      <member><name>faultString</name><value><string>private fault details</string></value></member>
      <member><name>accessToken</name><value><string>private-token</string></value></member>
    </struct></value></fault></methodResponse>"""
    inventory = XMLRPCAdapter().inspect(xml)
    assert inventory["message_kind"] == "fault_response"
    assert inventory["fault_present"] is True
    assert inventory["fault_struct_member_names"] == ["faultCode", "faultString"]
    assert "private" not in repr(inventory)
    assert "private-token" not in repr(inventory)


def test_xmlrpc_rejects_dtd_entities_and_oversized_input():
    adapter = XMLRPCAdapter()
    assert adapter.inspect('<!DOCTYPE x [<!ENTITY p SYSTEM "file:///etc/passwd">]><methodCall/>') is None
    assert adapter.inspect("<methodCall/>" + (" " * 256_001)) is None


def test_registry_exposes_parsers_and_never_enables_active_execution():
    for protocol in ("json-rpc", "xml-rpc"):
        adapter = get_protocol_adapter(protocol)
        description = describe_protocol_adapter(protocol)
        plan = build_protocol_test_plan(protocol)
        assert adapter is not None
        assert description["status"] == "inventory_parser_available"
        assert description["active_execution_enabled"] is False
        assert plan["operator_selection_required"] is True
        assert plan["candidate_checks"]
        with pytest.raises(PermissionError):
            adapter.execute("https://api.example.test/rpc")


def test_unknown_protocol_has_no_phantom_adapter_or_active_execution():
    assert get_protocol_adapter("protobuf") is None
    plan = build_protocol_test_plan("protobuf")
    assert plan["adapter_status"] == "unavailable"
    assert plan["active_execution_enabled"] is False


def _grpc_frame(payload, compressed=False):
    return bytes([1 if compressed else 0]) + len(payload).to_bytes(4, "big") + payload


def test_grpc_frame_inventory_records_only_counts_and_compression_metadata():
    adapter = GRPCAdapter()
    # field 1 (varint) = 150; field 2 (length-delimited) contains
    # a synthetic string that must never appear in retained metadata.
    secret_a = bytes([0x08, 0x96, 0x01, 0x12, 0x14]) + b"private-user-marker"
    secret_b = b"compressed-protobuf-frame"
    inventory = adapter.inspect(
        _grpc_frame(secret_a) + _grpc_frame(secret_b, compressed=True)
    )

    assert inventory["protocol"] == "grpc"
    assert inventory["transport"] == "grpc_http2"
    assert inventory["frame_count"] == 2
    assert inventory["data_frame_count"] == 2
    assert inventory["compressed_frame_count"] == 1
    assert inventory["data_payload_bytes"] == len(secret_a) + len(secret_b)
    assert inventory["protobuf_payloads_decoded"] is True
    assert inventory["protobuf_schema_resolved"] is False
    assert inventory["protobuf_messages"][0]["decode_status"] == "decoded"
    assert inventory["protobuf_messages"][0]["fields"] == [
        {"field_number": 1, "occurrences": 1, "wire_types": [0], "encoded_value_bytes": 2},
        {"field_number": 2, "occurrences": 1, "wire_types": [2], "encoded_value_bytes": 20},
    ]
    assert inventory["protobuf_messages"][1]["decode_status"] == "compressed_frame_not_decoded"
    assert inventory["frame_payloads_persisted"] is False
    assert inventory["field_values_persisted"] is False
    serialized = repr(inventory)
    assert "private-user-marker" not in serialized
    assert "compressed-protobuf-frame" not in serialized


def test_grpc_rejects_invalid_flags_truncated_lengths_and_oversized_input():
    adapter = GRPCAdapter()
    assert adapter.inspect(b"") is None
    assert adapter.inspect(bytes([2, 0, 0, 0, 0])) is None
    assert adapter.inspect(bytes([0, 0, 0, 0, 5]) + b"abc") is None
    assert adapter.inspect(b"x" * 256_001) is None


def test_grpc_web_binary_inventory_extracts_trailer_names_without_values():
    adapter = GRPCWebAdapter()
    payload = b"opaque-protobuf-secret"
    newline = bytes([13, 10])
    trailer = (
        b"grpc-status: 0" + newline
        + b"content-type: application/grpc" + newline
        + b"x-request-id: private-correlation-value" + newline
        + b"x-access-token: private-access-token" + newline
    )
    body = _grpc_frame(payload) + bytes([0x80]) + len(trailer).to_bytes(4, "big") + trailer
    inventory = adapter.inspect(body)

    assert inventory["protocol"] == "grpc-web"
    assert inventory["transport"] == "grpc_web_binary"
    assert inventory["frame_count"] == 2
    assert inventory["data_frame_count"] == 1
    assert inventory["trailer_frame_count"] == 1
    assert inventory["trailer_field_names"] == ["grpc-status", "content-type", "x-request-id"]
    assert "private-correlation-value" not in repr(inventory)
    assert "private-access-token" not in repr(inventory)
    assert "opaque-protobuf-secret" not in repr(inventory)
    assert inventory["trailer_values_persisted"] is False


def test_grpc_web_text_decodes_base64_framing_only():
    import base64

    adapter = GRPCWebAdapter()
    payload = _grpc_frame(b"base64-private-protobuf")
    encoded = base64.b64encode(payload)
    inventory = adapter.inspect(encoded, text_encoded=True)

    assert inventory["transport"] == "grpc_web_text"
    assert inventory["frame_count"] == 1
    assert inventory["data_payload_bytes"] == len(b"base64-private-protobuf")
    assert "base64-private-protobuf" not in repr(inventory)


def test_grpc_web_rejects_unknown_frame_types_and_invalid_text_base64():
    import base64

    adapter = GRPCWebAdapter()
    assert adapter.inspect(bytes([0x82, 0, 0, 0, 0])) is None
    assert adapter.inspect(b"not-valid-base64", text_encoded=True) is None
    valid = base64.b64encode(_grpc_frame(b"secret"))
    assert adapter.inspect(valid, text_encoded=True)["frame_count"] == 1


def test_registry_exposes_grpc_parsers_but_keeps_active_execution_disabled():
    for protocol in ("grpc", "grpc-web"):
        adapter = get_protocol_adapter(protocol)
        description = describe_protocol_adapter(protocol)
        plan = build_protocol_test_plan(protocol)
        assert adapter is not None
        assert description["status"] == "inventory_parser_available"
        assert description["active_execution_enabled"] is False
        assert description["protobuf_payloads_decoded"] is True
        assert description["protobuf_decode_level"] == "wire_metadata_only"
        assert description["protobuf_schema_resolved"] is False
        assert plan["operator_selection_required"] is True
        assert plan["candidate_checks"]
        with pytest.raises(PermissionError):
            adapter.execute("https://api.example.test/rpc")
