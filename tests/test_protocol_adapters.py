"""Regression tests for inventory-first protocol adapters."""
import json
import pytest

from scanner.protocol_adapters import (
    JSONRPCAdapter, XMLRPCAdapter, build_protocol_test_plan,
    describe_protocol_adapter, get_protocol_adapter,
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
    assert get_protocol_adapter("grpc") is None
    plan = build_protocol_test_plan("grpc")
    assert plan["adapter_status"] == "unavailable"
    assert plan["active_execution_enabled"] is False
