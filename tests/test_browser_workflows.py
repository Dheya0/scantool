"""Tests for passive, multi-step browser workflow reconstruction."""

from scanner.modules.BrowserWorkflowAnalysisModule import BrowserWorkflowAnalysisModule


class WorkflowContext:
    def __init__(self, observations, transitions=None, forms=None):
        self.data = {
            "browser_network_observations": observations,
            "browser_dom_transitions": transitions or [],
            "forms_found": forms or [],
        }
        self.transient_cleared = False
        self.options = {}

    def get_shared_data(self, key, default=None):
        return self.data.get(key, default)

    def set_shared_data(self, key, value):
        self.data[key] = value

    def clear_browser_replay_forms(self):
        self.transient_cleared = True


def make_module(context):
    module = BrowserWorkflowAnalysisModule.__new__(BrowserWorkflowAnalysisModule)
    module.context = context
    module.logger = __import__("logging").getLogger("workflow-analysis-tests")
    return module


def observation(index, method, url, status, **extra):
    record = {
        "sequence_index": index,
        "timestamp": float(index),
        "source_page": "https://app.example.test/dashboard",
        "url": url,
        "method": method,
        "resource_type": "Fetch",
        "initiator_type": "script",
        "frame_id": "main-frame",
        "loader_id": "dashboard-loader",
        "response_status": status,
        "response_mime_type": "application/json",
        "failed": False,
    }
    record.update(extra)
    return record


def test_reconstructs_document_scoped_multi_step_flow_and_marks_order_not_causality():
    context = WorkflowContext([
        observation(3, "GET", "https://app.example.test/api/alerts", 200),
        observation(1, "GET", "https://app.example.test/api/profile", 200),
        observation(2, "POST", "https://app.example.test/api/preferences", 204),
    ], transitions=[{
        "url": "https://app.example.test/dashboard",
        "changed_features": ["element_count", "visible_text_sha256"],
    }], forms=[{
        "source": "browser_network",
        "url": "https://app.example.test/api/preferences",
        "method": "post",
        "source_page": "https://app.example.test/dashboard",
        "inputs": [{"name": "theme", "type": "api_json"}],
        "values_redacted": True,
    }])

    make_module(context).run()

    summary = context.data["browser_workflow_summary"]
    graph = context.data["browser_workflow_graph"]
    assert summary["flow_count"] == 1
    assert summary["observed_steps"] == 3
    assert summary["state_changing_endpoints"] == 1
    assert summary["state_changing_requests_executed_by_analyzer"] == 0
    assert summary["dom_transition_pages"] == 1

    flow = graph["flows"][0]
    assert [step["endpoint"] for step in flow["steps"]] == [
        "/api/profile", "/api/preferences", "/api/alerts"
    ]
    assert all(edge["relationship"] == "observed_order_only" for edge in graph["edges"])
    assert all(edge["causality_proven"] is False for edge in graph["edges"])
    assert flow["causality_proven"] is False
    assert graph["state_changing_endpoints"] == ["POST /api/preferences"]
    assert graph["browser_forms"][0]["input_names"] == ["theme"]
    assert context.transient_cleared is True


def test_aggregates_endpoint_status_variation_as_review_clue_not_a_vulnerability():
    context = WorkflowContext([
        observation(1, "GET", "https://app.example.test/api/profile", 200),
        observation(2, "GET", "https://app.example.test/api/profile", 403),
    ])
    make_module(context).run()

    graph = context.data["browser_workflow_graph"]
    assert len(graph["response_variations"]) == 1
    assert graph["response_variations"][0]["statuses"] == [200, 403]
    assert graph["response_variations"][0]["confirmed_vulnerability"] is False
    assert "vulnerabilities" not in context.data


def test_separates_different_document_loaders_into_distinct_flows():
    first = observation(1, "GET", "https://app.example.test/api/a", 200)
    second = observation(2, "GET", "https://app.example.test/api/b", 200, loader_id="new-loader")
    context = WorkflowContext([first, second])
    make_module(context).run()

    assert context.data["browser_workflow_summary"]["flow_count"] == 2


def test_endpoint_paths_normalize_long_numeric_and_uuid_identifiers():
    assert BrowserWorkflowAnalysisModule._route(
        "https://app.example.test/api/users/123456/orders/550e8400-e29b-41d4-a716-446655440000"
    ) == "/api/users/<id>/orders/<id>"


def test_empty_browser_observations_still_clear_transient_replay_data():
    context = WorkflowContext([])
    make_module(context).run()

    assert context.data["browser_workflow_summary"]["flow_count"] == 0
    assert context.transient_cleared is True



def navigation(index, session, frame, loader, source, destination, kind="document"):
    return {
        "sequence_index": index,
        "timestamp": float(index),
        "browser_session_id": session,
        "frame_id": frame,
        "loader_id": loader,
        "from_page": source,
        "to_page": destination,
        "event_type": kind,
        "relationship": "observed_navigation",
        "causality_proven": False,
    }


def test_reconstructs_cross_page_journey_and_correlates_api_requests_by_loader():
    observations = [
        observation(
            2, "GET", "https://app.example.test/api/me", 200,
            browser_session_id="session-a", frame_id="main-frame", loader_id="loader-dashboard",
        ),
        observation(
            4, "POST", "https://app.example.test/api/preferences", 204,
            browser_session_id="session-a", frame_id="main-frame", loader_id="loader-dashboard",
        ),
        observation(
            8, "GET", "https://app.example.test/api/reports", 200,
            browser_session_id="session-a", frame_id="main-frame", loader_id="loader-reports",
        ),
        observation(
            12, "GET", "https://app.example.test/api/me", 200,
            browser_session_id="session-b", frame_id="main-frame", loader_id="loader-dashboard",
        ),
    ]
    navigation_events = [
        navigation(1, "session-a", "main-frame", "loader-login", "", "https://app.example.test/login"),
        navigation(3, "session-a", "main-frame", "loader-dashboard", "https://app.example.test/login", "https://app.example.test/dashboard"),
        navigation(7, "session-a", "main-frame", "loader-reports", "https://app.example.test/dashboard", "https://app.example.test/reports"),
        navigation(11, "session-b", "main-frame", "loader-dashboard", "", "https://app.example.test/dashboard"),
    ]
    context = WorkflowContext(observations, forms=[{
        "source": "browser_network",
        "url": "https://app.example.test/api/preferences",
        "method": "post",
        "source_page": "https://app.example.test/dashboard",
        "inputs": [{"name": "theme", "type": "api_json"}],
        "values_redacted": True,
    }])
    context.data["browser_navigation_events"] = navigation_events

    make_module(context).run()

    summary = context.data["browser_workflow_summary"]
    graph = context.data["browser_workflow_graph"]
    assert summary["browser_session_count"] == 2
    assert summary["page_navigation_events"] == 4
    assert summary["cross_page_transition_count"] == 2
    assert summary["cross_page_session_journeys"] == 2

    session_a = next(item for item in graph["browser_sessions"] if item["browser_session_id"] == "session-a")
    assert [step["to_page"] for step in session_a["page_steps"]] == [
        "/login", "/dashboard", "/reports"
    ]
    dashboard_step = next(step for step in session_a["page_steps"] if step["to_page"] == "/dashboard")
    assert dashboard_step["api_request_count"] == 2
    assert dashboard_step["state_changing_api_observations"] == 1
    reports_step = next(step for step in session_a["page_steps"] if step["to_page"] == "/reports")
    assert reports_step["api_request_count"] == 1

    edges = {(item["from_page"], item["to_page"]) for item in graph["page_navigation_edges"]}
    assert edges == {("/login", "/dashboard"), ("/dashboard", "/reports")}
    assert all(item["causality_proven"] is False for item in graph["browser_sessions"])
    assert context.transient_cleared is True


def test_browser_workflow_analysis_never_merges_two_browser_sessions():
    events = [
        navigation(1, "browser-a", "same-frame", "loader-1", "", "https://app.example.test/home"),
        navigation(2, "browser-b", "same-frame", "loader-1", "", "https://app.example.test/home"),
        navigation(3, "browser-a", "same-frame", "loader-2", "https://app.example.test/home", "https://app.example.test/account"),
        navigation(4, "browser-b", "same-frame", "loader-2", "https://app.example.test/home", "https://app.example.test/settings"),
    ]
    context = WorkflowContext([])
    context.data["browser_navigation_events"] = events

    make_module(context).run()

    journeys = context.data["browser_workflow_graph"]["browser_sessions"]
    assert len(journeys) == 2
    assert {item["browser_session_id"] for item in journeys} == {"browser-a", "browser-b"}
    assert {step["to_page"] for journey in journeys for step in journey["page_steps"]} == {
        "/home", "/account", "/settings"
    }


def test_page_navigation_edges_are_observations_not_causal_claims():
    context = WorkflowContext([])
    context.data["browser_navigation_events"] = [
        navigation(1, "session", "frame", "one", "", "https://app.example.test/a"),
        navigation(2, "session", "frame", "two", "https://app.example.test/a", "https://app.example.test/b"),
    ]

    make_module(context).run()

    edge = context.data["browser_workflow_graph"]["page_navigation_edges"][0]
    assert edge["relationship"] == "observed_navigation_only"
    assert edge["causality_proven"] is False




def test_workflow_summary_preserves_websocket_capture_skip_reason():
    context = WorkflowContext([])
    context.data["websocket_frame_capture_summary"] = {
        "capture_status": "not_tested",
        "skip_reason_code": "dynamic_browser_crawling_disabled_until_request_level_path_interception",
        "frames_observed": 0,
        "frames_metadata_retained": 0,
        "payload_values_persisted": False,
        "frame_capture_complete": False,
    }

    make_module(context).run()

    summary = context.data["browser_workflow_summary"]
    assert summary["websocket_frame_capture_status"] == "not_tested"
    assert summary["websocket_frame_capture_skip_reason"] == (
        "dynamic_browser_crawling_disabled_until_request_level_path_interception"
    )
    assert summary["websocket_frame_capture_complete"] is False


def test_workflow_report_inventory_includes_websocket_and_sse_without_payloads():
    ws = observation(
        1, "WEBSOCKET", "wss://app.example.test/live", 101,
        browser_session_id="session-streams", frame_id="main-frame", loader_id="loader-home",
    )
    ws.update({
        "resource_type": "WebSocket",
        "protocol": "websocket",
        "handshake_observed": True,
        "closed": True,
        "websocket_frames_recorded": False,
    })
    sse = observation(
        2, "GET", "https://app.example.test/events", 200,
        browser_session_id="session-streams", frame_id="main-frame", loader_id="loader-home",
    )
    sse.update({
        "resource_type": "EventSource",
        "protocol": "server_sent_events",
        "eventsource_messages_seen": 7,
        "response_mime_type": "text/event-stream",
    })
    context = WorkflowContext([ws, sse])

    make_module(context).run()

    summary = context.data["browser_workflow_summary"]
    graph = context.data["browser_workflow_graph"]
    assert summary["websocket_observations"] == 1
    assert summary["websocket_handshakes_observed"] == 1
    assert summary["websocket_frame_capture_status"] == "not_reported"
    assert summary["websocket_frame_capture_complete"] is False
    assert summary["sse_streams_observed"] == 1
    assert summary["sse_messages_observed"] == 7
    steps = graph["flows"][0]["steps"]
    assert {step["protocol"] for step in steps} == {"websocket", "server_sent_events"}
    assert all(step.get("websocket_frames_recorded") is not True for step in steps)
