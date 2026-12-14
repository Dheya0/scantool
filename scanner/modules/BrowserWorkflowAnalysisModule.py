"""Reconstruct multi-step browser/API flows from passive, in-scope observations.

The graph records observed ordering, not proven causality. Mutating endpoints are
inventoried for review but are never replayed or invoked by this module.
"""

import hashlib
import re
from collections import defaultdict
from urllib.parse import urlparse

from ..base_module import ScannerModule


class BrowserWorkflowAnalysisModule(ScannerModule):
    PHASE = 5
    MAX_OBSERVATIONS = 500
    MAX_FLOWS = 200
    MAX_STEPS_PER_FLOW = 100
    MAX_EDGES = 500

    STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

    @staticmethod
    def _route(url):
        try:
            parsed = urlparse(str(url or ""))
            path = parsed.path or "/"
            path = re.sub(
                r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
                "/<id>", path, flags=re.I,
            )
            path = re.sub(r"/\d{5,}(?=/|$)", "/<id>", path)
            return path[:320]
        except (TypeError, ValueError):
            return "/"

    @staticmethod
    def _status_class(status):
        try:
            value = int(status)
        except (TypeError, ValueError):
            return "unknown"
        if value <= 0:
            return "unknown"
        return f"{value // 100}xx"

    @staticmethod
    def _endpoint_key(method, path):
        return f"{str(method or 'GET').upper()} {path}"

    def run(self):
        self._run_analysis(clear_replay_store=True)

    def run_preview(self):
        """Build a planning-time graph without consuming transient adaptive form captures."""
        self._run_analysis(clear_replay_store=False)

    def _run_analysis(self, clear_replay_store):
        raw_observations = self.context.get_shared_data("browser_network_observations", [])
        observations = [
            item for item in raw_observations[: self.MAX_OBSERVATIONS]
            if isinstance(item, dict)
        ] if isinstance(raw_observations, list) else []
        transitions = self.context.get_shared_data("browser_dom_transitions", [])
        transitions = [
            item for item in transitions if isinstance(item, dict)
        ] if isinstance(transitions, list) else []
        raw_navigation_events = self.context.get_shared_data("browser_navigation_events", [])
        navigation_events = [
            item for item in raw_navigation_events if isinstance(item, dict)
        ] if isinstance(raw_navigation_events, list) else []
        websocket_frames = self.context.get_shared_data("websocket_frame_observations", [])
        websocket_frames = [
            item for item in websocket_frames if isinstance(item, dict)
        ] if isinstance(websocket_frames, list) else []
        websocket_capture = self.context.get_shared_data("websocket_frame_capture_summary", {})
        websocket_capture = websocket_capture if isinstance(websocket_capture, dict) else {}
        websocket_capture_status = str(
            websocket_capture.get("capture_status")
            or ("captured" if "frame_capture_complete" in websocket_capture else "not_reported")
        )[:40]
        websocket_capture_skip_reason = str(
            websocket_capture.get("skip_reason_code") or ""
        )[:160]

        ordered = sorted(
            observations,
            key=lambda item: (
                int(item.get("sequence_index", 0) or 0),
                float(item.get("timestamp", 0.0) or 0.0),
            ),
        )

        navigation_events = sorted(
            navigation_events,
            key=lambda item: (
                int(item.get("sequence_index", 0) or 0),
                float(item.get("timestamp", 0.0) or 0.0),
            ),
        )

        grouped = defaultdict(list)
        endpoint_catalog = defaultdict(lambda: {
            "methods": set(),
            "statuses": set(),
            "source_pages": set(),
            "observations": 0,
            "state_changing": False,
            "failed_observations": 0,
        })

        for item in ordered:
            raw_source_page = item.get("source_page")
            source_page = self._route(raw_source_page) if raw_source_page else ""
            browser_session_id = str(item.get("browser_session_id") or "legacy-session")[:80]
            frame_id = str(item.get("frame_id") or "unknown-frame")[:160]
            loader_id = str(item.get("loader_id") or "unknown-loader")[:160]
            if source_page:
                grouped[(browser_session_id, source_page, frame_id, loader_id)].append(item)

            endpoint_path = self._route(item.get("url") or "")
            method = str(item.get("method") or "GET").upper()
            endpoint_key = self._endpoint_key(method, endpoint_path)
            endpoint = endpoint_catalog[endpoint_key]
            endpoint["methods"].add(method)
            endpoint["source_pages"].add(source_page or "unknown")
            endpoint["observations"] += 1

            if method in self.STATE_CHANGING_METHODS:
                endpoint["state_changing"] = True

            status = item.get("response_status")
            if status is not None:
                try:
                    endpoint["statuses"].add(int(status))
                except (TypeError, ValueError):
                    pass
            try:
                if item.get("failed") or (
                    status is not None and int(status) >= 500
                ):
                    endpoint["failed_observations"] += 1
            except (TypeError, ValueError):
                if item.get("failed"):
                    endpoint["failed_observations"] += 1

        flows = []
        edge_counts = defaultdict(int)
        flow_step_count = 0
        for (browser_session_id, source_page, frame_id, loader_id), items in list(grouped.items())[: self.MAX_FLOWS]:
            steps = []
            previous_endpoint = None
            for item in items[: self.MAX_STEPS_PER_FLOW]:
                endpoint_path = self._route(item.get("url") or "")
                method = str(item.get("method") or "GET").upper()
                endpoint_key = self._endpoint_key(method, endpoint_path)
                status = item.get("response_status")
                try:
                    normalized_status = int(status) if status is not None else None
                except (TypeError, ValueError):
                    normalized_status = None

                step = {
                    "sequence_index": int(item.get("sequence_index", 0) or 0),
                    "method": method,
                    "endpoint": endpoint_path,
                    "status": normalized_status,
                    "status_class": self._status_class(normalized_status),
                    "resource_type": str(item.get("resource_type") or "")[:20],
                    "protocol": str(item.get("protocol") or "http_api")[:40],
                    "eventsource_messages_seen": min(10000, int(item.get("eventsource_messages_seen", 0) or 0)),
                    "websocket_handshake_observed": bool(item.get("handshake_observed", False)),
                    "websocket_closed": bool(item.get("closed", False)),
                    "initiator_type": str(item.get("initiator_type") or "")[:40],
                    "response_mime_type": str(item.get("response_mime_type") or "")[:100],
                    "failed": bool(item.get("failed")),
                    "state_changing": method in self.STATE_CHANGING_METHODS,
                }
                steps.append(step)
                flow_step_count += 1

                # The sequence is observational only: async requests may be concurrent.
                if previous_endpoint and previous_endpoint != endpoint_key:
                    edge_counts[(previous_endpoint, endpoint_key)] += 1
                previous_endpoint = endpoint_key

            if not steps:
                continue
            flow_identity = f"{browser_session_id}|{source_page}|{frame_id}|{loader_id}"
            flow_id = hashlib.sha256(flow_identity.encode("utf-8")).hexdigest()[:16]
            flows.append({
                "id": flow_id,
                "browser_session_id": browser_session_id,
                "source_page": source_page,
                "frame_id": frame_id if frame_id != "unknown-frame" else "",
                "step_count": len(steps),
                "steps": steps,
                "sequence_semantics": "observed_order_only",
                "causality_proven": False,
            })

        edges = [
            {
                "from": source,
                "to": destination,
                "observations": count,
                "relationship": "observed_order_only",
                "causality_proven": False,
            }
            for (source, destination), count in sorted(
                edge_counts.items(), key=lambda item: (-item[1], item[0])
            )[: self.MAX_EDGES]
        ]

        endpoints = []
        state_changing = []
        response_variations = []
        failed_endpoint_count = 0
        for key, item in sorted(endpoint_catalog.items()):
            endpoint = {
                "key": key,
                "methods": sorted(item["methods"]),
                "statuses": sorted(item["statuses"]),
                "source_pages": sorted(item["source_pages"]),
                "observations": item["observations"],
                "state_changing": item["state_changing"],
                "failed_observations": item["failed_observations"],
            }
            endpoints.append(endpoint)
            if item["state_changing"]:
                state_changing.append(key)
            if len(item["statuses"]) > 1:
                response_variations.append({
                    "endpoint": key,
                    "statuses": sorted(item["statuses"]),
                    "observations": item["observations"],
                    "interpretation": "state_or_input_dependent_response",
                    "confirmed_vulnerability": False,
                })
            if item["failed_observations"]:
                failed_endpoint_count += 1

        dom_index = defaultdict(lambda: {"count": 0, "features": set()})
        for transition in transitions[:250]:
            route = self._route(transition.get("url") or "")
            item = dom_index[route]
            item["count"] += 1
            item["features"].update(
                str(value) for value in transition.get("changed_features", [])
            )
        dom_summary = [
            {
                "page": route,
                "transition_count": item["count"],
                "changed_features": sorted(item["features"]),
            }
            for route, item in sorted(dom_index.items())
        ]

        requests_by_loader = defaultdict(list)
        for item in ordered:
            session_id = str(item.get("browser_session_id") or "legacy-session")[:80]
            frame_id = str(item.get("frame_id") or "unknown-frame")[:160]
            loader_id = str(item.get("loader_id") or "")
            requests_by_loader[(session_id, frame_id, loader_id)].append(item)

        journeys_by_session_frame = defaultdict(list)
        page_edge_counts = defaultdict(lambda: {"count": 0, "event_types": set()})
        for event in navigation_events:
            session_id = str(event.get("browser_session_id") or "legacy-session")[:80]
            frame_id = str(event.get("frame_id") or "unknown-frame")[:160]
            journeys_by_session_frame[(session_id, frame_id)].append(event)

            source_route = self._route(event.get("from_page") or "") if event.get("from_page") else ""
            destination_route = self._route(event.get("to_page") or "")
            if source_route and destination_route and source_route != destination_route:
                edge = page_edge_counts[(source_route, destination_route)]
                edge["count"] += 1
                edge["event_types"].add(str(event.get("event_type") or "unknown"))

        browser_sessions = []
        for (session_id, frame_id), events in list(journeys_by_session_frame.items())[: self.MAX_FLOWS]:
            page_steps = []
            for event in events[: self.MAX_STEPS_PER_FLOW]:
                loader_id = str(event.get("loader_id") or "")
                linked_requests = requests_by_loader.get((session_id, frame_id, loader_id), [])
                api_endpoints = sorted({
                    self._endpoint_key(
                        item.get("method", "GET"),
                        self._route(item.get("url") or ""),
                    )
                    for item in linked_requests
                })
                mutating_count = sum(
                    1 for item in linked_requests
                    if str(item.get("method") or "GET").upper() in self.STATE_CHANGING_METHODS
                )
                failed_count = sum(1 for item in linked_requests if item.get("failed"))
                source_page = self._route(event.get("from_page") or "") if event.get("from_page") else ""
                destination_page = self._route(event.get("to_page") or "")
                page_steps.append({
                    "sequence_index": int(event.get("sequence_index", 0) or 0),
                    "from_page": source_page,
                    "to_page": destination_page,
                    "from_url": str(event.get("from_page") or ""),
                    "to_url": str(event.get("to_page") or ""),
                    "event_type": str(event.get("event_type") or "unknown")[:40],
                    "loader_id": loader_id,
                    "api_request_count": len(linked_requests),
                    "unique_api_endpoints": api_endpoints[:40],
                    "state_changing_api_observations": mutating_count,
                    "failed_api_observations": failed_count,
                    "relationship": "observed_navigation_and_loader_correlation",
                    "causality_proven": False,
                })
            if page_steps:
                browser_sessions.append({
                    "browser_session_id": session_id,
                    "frame_id": frame_id,
                    "navigation_count": len(page_steps),
                    "page_steps": page_steps,
                    "causality_proven": False,
                })

        page_navigation_edges = [
            {
                "from_page": source,
                "to_page": destination,
                "observations": details["count"],
                "event_types": sorted(details["event_types"]),
                "relationship": "observed_navigation_only",
                "causality_proven": False,
            }
            for (source, destination), details in sorted(
                page_edge_counts.items(), key=lambda item: (-item[1]["count"], item[0])
            )[: self.MAX_EDGES]
        ]

        public_forms = self.context.get_shared_data("forms_found", [])
        browser_forms = [
            {
                "method": str(item.get("method", "GET")).upper(),
                "endpoint": self._route(item.get("url") or ""),
                "source_page": self._route(item.get("source_page") or ""),
                "input_names": [
                    str(field.get("name", ""))[:100]
                    for field in item.get("inputs", [])
                    if isinstance(field, dict)
                ][:80],
                "values_redacted": bool(item.get("values_redacted", False)),
            }
            for item in public_forms
            if isinstance(item, dict) and item.get("source") == "browser_network"
        ] if isinstance(public_forms, list) else []

        graph = {
            "version": 1,
            "analysis": "passive_browser_workflow_reconstruction",
            "sequence_semantics": "observed_order_only",
            "flows": flows,
            "edges": edges,
            "endpoints": endpoints,
            "state_changing_endpoints": state_changing,
            "response_variations": response_variations,
            "dom_transitions": dom_summary,
            "browser_forms": browser_forms,
            "browser_sessions": browser_sessions,
            "page_navigation_edges": page_navigation_edges,
        }
        summary = {
            "network_observations": len(observations),
            "source_pages": len({
                item.get("source_page") for item in observations
                if item.get("source_page")
            }),
            "flow_count": len(flows),
            "sequence_edge_count": len(edges),
            "unique_endpoints": len(endpoints),
            "observed_steps": flow_step_count,
            "state_changing_endpoints": len(state_changing),
            "endpoints_with_response_variation": len(response_variations),
            "endpoints_with_failures": failed_endpoint_count,
            "dom_transition_pages": len(dom_summary),
            "browser_derived_forms": len(browser_forms),
            "browser_session_count": len(browser_sessions),
            "page_navigation_events": len(navigation_events),
            "cross_page_transition_count": len(page_navigation_edges),
            "cross_page_session_journeys": len(browser_sessions),
            "websocket_observations": sum(
                1 for item in observations if item.get("resource_type") == "WebSocket"
            ),
            "websocket_handshakes_observed": sum(
                1 for item in observations
                if item.get("resource_type") == "WebSocket" and item.get("handshake_observed")
            ),
            "websocket_frames_observed": min(
                10000,
                max(0, int(websocket_capture.get("frames_observed", len(websocket_frames)) or 0)),
            ),
            "websocket_frame_metadata_retained": len(websocket_frames),
            "websocket_frames_sent": sum(
                max(0, int(item.get("websocket_frames_sent", 0) or 0))
                for item in observations if item.get("resource_type") == "WebSocket"
            ),
            "websocket_frames_received": sum(
                max(0, int(item.get("websocket_frames_received", 0) or 0))
                for item in observations if item.get("resource_type") == "WebSocket"
            ),
            "websocket_frame_payloads_persisted": False,
            "websocket_frame_capture_status": websocket_capture_status,
            "websocket_frame_capture_skip_reason": websocket_capture_skip_reason,
            "websocket_frame_capture_complete": bool(
                websocket_capture.get("frame_capture_complete", False)
            ),
            "sse_streams_observed": sum(
                1 for item in observations if item.get("resource_type") == "EventSource"
            ),
            "sse_messages_observed": sum(
                min(10000, int(item.get("eventsource_messages_seen", 0) or 0))
                for item in observations if item.get("resource_type") == "EventSource"
            ),
            "state_changing_requests_executed_by_analyzer": 0,
            "causality_proven": False,
        }

        self.context.set_shared_data("browser_workflow_graph", graph)
        self.context.set_shared_data("browser_workflow_summary", summary)

        # The preview runs before adaptive probes and must preserve transient form
        # captures. The final enrichment pass runs after those probes and clears them.
        if clear_replay_store:
            clear_replay = getattr(self.context, "clear_browser_replay_forms", None)
            if callable(clear_replay):
                clear_replay()
            else:
                self.logger.warning(
                    "Transient browser replay store is unavailable; finalization will clear it if the engine exposes it."
                )
        self.logger.info("Browser workflow reconstruction summary: %s", summary)
