"""Policy-gated JSON-RPC/XML-RPC read-only method review.

Only parameterless methods that were passively observed and explicitly allowlisted
by the operator can be invoked. Each call is sent through ScanContext's normal
scope, critical-route, redirect, and request-budget gates. WebSocket and gRPC
message contents are inventoried; they are not actively replayed by this module.
"""
from __future__ import annotations

import hashlib
from urllib.parse import urlsplit, urlunsplit

from ..base_module import ScannerModule
from ..protocol_adapters import get_protocol_adapter
from ..safe_assessment import (
    is_critical_route_active_test_allowed,
    is_stateful_request_target,
)


MAX_RPC_ENDPOINTS = 20
MAX_RPC_METHODS = 30
MAX_RPC_REQUESTS = 60


def _rpc_success(inventory: object) -> bool:
    if not isinstance(inventory, dict):
        return False
    if inventory.get("protocol") == "json-rpc":
        messages = inventory.get("messages", [])
        return bool(
            isinstance(messages, list)
            and any(
                isinstance(item, dict) and item.get("message_kind") == "success_response"
                for item in messages
            )
        )
    if inventory.get("protocol") == "xml-rpc":
        return inventory.get("message_kind") == "success_response"
    return False


class ProtocolSecurityModule(ScannerModule):
    """Run a strictly allowlisted, parameterless RPC auth comparison."""

    PHASE = 4

    def run(self):
        observations = self.context.snapshot_shared_data(
            "browser_network_observations", []
        ) or []
        ws_frames = self.context.snapshot_shared_data(
            "websocket_frame_observations", []
        ) or []
        options = getattr(self.context, "options", {}) or {}
        allowlist = options.get("protocol_read_only_methods", [])
        allowlist = [
            str(item).strip()
            for item in (allowlist if isinstance(allowlist, (list, tuple, set)) else [])
            if isinstance(item, str) and item.strip()
        ][:MAX_RPC_METHODS]
        active_authorized = options.get("protocol_active_test_authorized") is True
        has_authenticated_session = bool(options.get("cookies"))
        endpoints = {}
        for item in observations[:1000] if isinstance(observations, list) else []:
            if not isinstance(item, dict):
                continue
            protocol = str(item.get("protocol") or "")
            if protocol not in {"json-rpc", "xml-rpc"}:
                continue
            url = str(item.get("url") or "")
            try:
                parsed = urlsplit(url)
            except ValueError:
                continue
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                continue
            endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            metadata = item.get("rpc_message_metadata")
            methods = []
            if protocol == "json-rpc" and isinstance(metadata, dict):
                for message in metadata.get("messages", [])[:20]:
                    if (
                        isinstance(message, dict)
                        and message.get("message_kind") == "request"
                        and message.get("method")
                    ):
                        methods.append(str(message["method"]))
            elif protocol == "xml-rpc" and isinstance(metadata, dict):
                if metadata.get("message_kind") == "request" and metadata.get("method"):
                    methods.append(str(metadata["method"]))
            if not methods:
                continue
            bucket = endpoints.setdefault(endpoint, {
                "protocol": protocol,
                "methods": set(),
                "observations": 0,
            })
            if bucket["protocol"] != protocol:
                continue
            bucket["methods"].update(methods)
            bucket["observations"] += 1

        summary = {
            "rpc_endpoints_observed": len(endpoints),
            "rpc_methods_observed": sum(len(item["methods"]) for item in endpoints.values()),
            "read_only_methods_allowlisted": len(allowlist),
            "active_authorization_enabled": active_authorized,
            "authenticated_session_configured": has_authenticated_session,
            "active_methods_tested": 0,
            "anonymous_success_candidates": 0,
            "protected_methods_observed": 0,
            "methods_not_tested": 0,
            "requests_sent": 0,
            "requests_blocked": 0,
            "websocket_frames_observed": len(ws_frames) if isinstance(ws_frames, list) else 0,
            "websocket_payload_values_persisted": False,
            "grpc_active_methods_tested": 0,
            "state_changing_requests_sent": False,
        }
        self._requests = 0
        if not active_authorized or not allowlist or not has_authenticated_session:
            summary["methods_not_tested"] = sum(
                len(item["methods"].intersection(allowlist))
                for item in endpoints.values()
            )
            self.context.set_shared_data("protocol_security_summary", summary)
            return

        for endpoint, record in list(endpoints.items())[:MAX_RPC_ENDPOINTS]:
            if self.context.remaining_scan_seconds <= 2:
                break
            if (
                not self.context.is_in_scope(endpoint)
                or is_stateful_request_target(endpoint)
                or not is_critical_route_active_test_allowed(endpoint, options)
            ):
                summary["methods_not_tested"] += len(record["methods"].intersection(allowlist))
                continue
            adapter = get_protocol_adapter(record["protocol"])
            if adapter is None or not callable(getattr(adapter, "execute_read_only", None)):
                summary["methods_not_tested"] += len(record["methods"].intersection(allowlist))
                continue
            session = self.context.create_scoped_session()
            try:
                for method_name in sorted(record["methods"].intersection(allowlist))[:MAX_RPC_METHODS]:
                    if self.context.remaining_scan_seconds <= 2 or self._requests + 2 > MAX_RPC_REQUESTS:
                        summary["methods_not_tested"] += 1
                        continue
                    try:
                        authenticated = adapter.execute_read_only(
                            self.context, endpoint, method_name, options
                        )
                        self._requests += 1
                        anonymous = adapter.execute_read_only(
                            self.context, endpoint, method_name, options, session=session
                        )
                        self._requests += 1
                    except (PermissionError, ValueError, TypeError) as exc:
                        self.logger.info(
                            "RPC method test was not permitted (%s).",
                            type(exc).__name__,
                        )
                        summary["methods_not_tested"] += 1
                        continue
                    for result in (authenticated, anonymous):
                        if result.get("request_sent") is True:
                            summary["requests_sent"] += 1
                        else:
                            summary["requests_blocked"] += 1
                    if not authenticated.get("request_sent") or not anonymous.get("request_sent"):
                        summary["methods_not_tested"] += 1
                        continue
                    summary["active_methods_tested"] += 1
                    auth_status = int(authenticated.get("response_status") or 0)
                    anon_status = int(anonymous.get("response_status") or 0)
                    auth_success = 200 <= auth_status < 300 and _rpc_success(
                        authenticated.get("response_inventory")
                    )
                    anon_success = 200 <= anon_status < 300 and _rpc_success(
                        anonymous.get("response_inventory")
                    )
                    if auth_success and anon_success:
                        summary["anonymous_success_candidates"] += 1
                        self.context.add_vulnerability(
                            name="RPC Method Authorization Review Candidate",
                            severity="Info",
                            description=(
                                "A parameterless, operator-allowlisted RPC method returned a successful "
                                "protocol response both with the scan identity and with an isolated empty "
                                "session. This is an authorization review candidate only; public methods "
                                "may be intentional and no parameters or state-changing operations were sent."
                            ),
                            cwe="CWE-862",
                            remediation=(
                                "Document whether the method is intentionally public. For protected methods, "
                                "enforce authorization server-side for every RPC operation and verify role "
                                "boundaries using dedicated test identities."
                            ),
                            evidence={
                                "url": endpoint,
                                "method": "POST",
                                "protocol": record["protocol"],
                                "rpc_method": method_name,
                                "authenticated_status": auth_status,
                                "anonymous_status": anon_status,
                                "authenticated_response_sha256": authenticated.get("response_hash"),
                                "anonymous_response_sha256": anonymous.get("response_hash"),
                                "parameters_sent": 0,
                                "method_operator_allowlisted": True,
                                "candidate_only": True,
                                "response_values_persisted": False,
                                "state_change_attempted": False,
                            },
                            confidence=0.35,
                            source_module=self.__class__.__name__,
                        )
                    elif auth_success and not anon_success:
                        summary["protected_methods_observed"] += 1
            finally:
                try:
                    session.close()
                except Exception:
                    pass

        self.context.set_shared_data("protocol_security_summary", summary)
        self.logger.info("Protocol security assessment summary: %s", summary)
