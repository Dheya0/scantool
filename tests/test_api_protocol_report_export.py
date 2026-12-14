"""Portable report exports must keep API/protocol summaries numeric and sanitized."""

from scanner.main_routes import _safe_export_engine_summary


def test_api_security_summary_export_keeps_only_bounded_metrics():
    exported = _safe_export_engine_summary(
        {
            "operations_discovered": 18,
            "operations_tested": 5,
            "contract_mismatches": 2,
            "bola_verified": 1,
            "bopla_verified": 1,
            "state_changing_requests_sent": False,
            "not_tested_reasons": {"critical_route": 3},
            "endpoint_url": "https://api.example.test/private/users/123",
            "request_body": {"password": "never-export"},
        },
        (
            "operations_discovered",
            "operations_tested",
            "contract_mismatches",
            "bola_verified",
            "bopla_verified",
            "state_changing_requests_sent",
        ),
    )

    assert exported == {
        "operations_discovered": 18,
        "operations_tested": 5,
        "contract_mismatches": 2,
        "bola_verified": 1,
        "bopla_verified": 1,
        "state_changing_requests_sent": False,
    }
    assert "request_body" not in str(exported)
    assert "private/users/123" not in str(exported)


def test_protocol_export_includes_frame_counts_but_never_frame_payloads():
    exported = _safe_export_engine_summary(
        {
            "websocket_frames_observed": 12,
            "websocket_payload_values_persisted": False,
            "rpc_endpoints_observed": 2,
            "observed_methods": ["status.get"],
            "sample_frame": {"payload": "private-message"},
        },
        (
            "websocket_frames_observed",
            "websocket_payload_values_persisted",
            "rpc_endpoints_observed",
        ),
    )

    assert exported == {
        "websocket_frames_observed": 12,
        "websocket_payload_values_persisted": False,
        "rpc_endpoints_observed": 2,
    }
    assert "private-message" not in str(exported)


def test_engine_summary_export_rejects_negative_nan_and_nested_values():
    exported = _safe_export_engine_summary(
        {
            "requests_sent": -1,
            "requests_blocked": float("nan"),
            "verified": {"count": 3},
            "active": True,
        },
        ("requests_sent", "requests_blocked", "verified", "active"),
    )

    assert exported == {"active": True}
