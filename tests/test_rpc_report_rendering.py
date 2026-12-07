"""Render smoke tests for sanitized RPC observations in scan reports."""

from pathlib import Path

from jinja2 import Environment


ROOT = Path(__file__).resolve().parents[1]
REPORT_TEMPLATE = ROOT / "scanner" / "templates" / "report_template.html"


def test_full_report_template_parses_with_jinja():
    source = REPORT_TEMPLATE.read_text(encoding="utf-8")
    Environment().parse(source)


def test_rpc_report_section_renders_only_safe_metadata():
    source = REPORT_TEMPLATE.read_text(encoding="utf-8")
    start = source.index("{% set protocol_message_inventory")
    end = source.index('<div class="page-break"></div>', start)
    section = source[start:end]

    inventory = {
        "observation_count": 2,
        "observations": [
            {
                "protocol": "json-rpc",
                "endpoint_path": "/rpc/{id}",
                "direction": "request",
                "http_method": "POST",
                "http_status": 200,
                "messages": [
                    {
                        "message_kind": "request",
                        "method": "orders.lookup",
                        "parameter_names": ["orderId", "profile.displayName"],
                    }
                ],
            },
            {
                "protocol": "xml-rpc",
                "endpoint_path": "/xmlrpc",
                "direction": "response",
                "http_method": "POST",
                "http_status": 200,
                "message_kind": "success_response",
                "method": "",
                "parameter_types": ["string", "int"],
            },
        ],
        "raw_messages_persisted": False,
        "message_values_persisted": False,
        "active_protocol_requests_sent": 0,
    }
    rendered = Environment(autoescape=True).from_string(section).render(
        results={"context": {"protocol_message_inventory": inventory}},
        lang="en",
    )

    assert "Observed RPC Message Inventory" in rendered
    assert "orders.lookup" in rendered
    assert "profile.displayName" in rendered
    assert "xml-rpc" in rendered
    assert "string, int" in rendered
    assert "POST 200" in rendered
    assert "No additional RPC calls were sent." in rendered
    for secret in ("private-value", "request-id-value", "raw-message-value"):
        assert secret not in rendered
