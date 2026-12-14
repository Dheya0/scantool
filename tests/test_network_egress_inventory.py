"""Static inventory guard for target-facing network egress.

Only modules with explicit policy/DNS/operation-budget integration may own a
raw network transport. New detection modules must use ScanContext.make_request
unless their transport is added to this audited allowlist with regression tests.
"""

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_DIR = ROOT / "scanner" / "modules"

NETWORK_SINKS = {
    "requests_session": re.compile(r"\brequests\.Session\s*\("),
    "requests_function": re.compile(r"\brequests\.(?:get|post|put|patch|delete|request)\s*\("),
    "session_method": re.compile(
        r"\b(?:session|self\.[A-Za-z_]\w*session)\.(?:get|post|put|patch|delete|request)\s*\("
    ),
    "raw_socket": re.compile(r"\bsocket\.create_connection\s*\("),
    "async_socket": re.compile(r"\basyncio\.open_connection\s*\("),
    "aiohttp_connector": re.compile(r"\baiohttp\.TCPConnector\s*\("),
    "browser_navigation": re.compile(r"\bdriver\.get\s*\("),
}

REVIEWED_TRANSPORTS = {
    "AccessControlModule.py": (
        "create_scoped_session",
        "make_scoped_session_request",
    ),
    "AIReconModule.py": (
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
    "HttpsModule.py": (
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
    "PortScanningModule.py": (
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
    "RequestSmugglingModule.py": (
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
    "ThreatIntelModule.py": (
        "NetworkScopePolicy",
        "PinnedScopeHTTPAdapter",
    ),
    "UniversalCrawlerModule.py": (
        "AiohttpScopeResolver",
        "is_request_permitted",
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
    "XSSModuleV5.py": (
        "resolve_outbound_endpoint",
        "consume_network_operation",
    ),
}


def test_every_detection_module_direct_network_sink_is_explicitly_reviewed():
    violations = []

    for path in sorted(MODULE_DIR.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        sinks = [name for name, pattern in NETWORK_SINKS.items() if pattern.search(source)]
        if not sinks:
            continue

        required_markers = REVIEWED_TRANSPORTS.get(path.name)
        if required_markers is None:
            violations.append(f"{path.name}: unreviewed direct network sinks {sinks}")
            continue

        missing = [marker for marker in required_markers if marker not in source]
        if missing:
            violations.append(
                f"{path.name}: sinks {sinks} missing scope/budget markers {missing}"
            )

    assert not violations, "\n".join(violations)


def test_oast_and_core_http_transports_remain_policy_pinned():
    oob = (ROOT / "scanner" / "oob_client.py").read_text(encoding="utf-8")
    core = (ROOT / "scanner" / "scanner_core.py").read_text(encoding="utf-8")

    for marker in ("NetworkScopePolicy", "PinnedScopeHTTPAdapter"):
        assert marker in oob
        assert marker in core
    assert "AiohttpScopeResolver" in core or "AiohttpScopeResolver" in (
        ROOT / "scanner" / "modules" / "UniversalCrawlerModule.py"
    ).read_text(encoding="utf-8")
