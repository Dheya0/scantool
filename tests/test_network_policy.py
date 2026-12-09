"""Focused tests for the centralized target egress policy and DNS-pinned HTTP transport."""

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import requests

from scanner.network_policy import (
    NetworkScopePolicy,
    PinnedScopeHTTPAdapter,
    ScopeViolation,
)


def records_for(ip_address):
    def _resolve(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip_address, port))
        ]
    return _resolve


def make_policy(
    target="https://app.example.test/",
    hosts=("example.test",),
    ports=(),
    port_scan_authorized=False,
    resolver=None,
    allow_internal=False,
    scope_paths=(),
    exact_hosts_only=False,
):
    return NetworkScopePolicy(
        target_url=target,
        allowed_hosts=hosts,
        scope_ports=ports,
        port_scan_authorized=port_scan_authorized,
        resolver=resolver or records_for("1.1.1.1"),
        allow_internal=allow_internal,
        scope_paths=scope_paths,
        exact_hosts_only=exact_hosts_only,
    )


def test_scope_uses_dns_label_boundaries():
    policy = make_policy()
    assert policy.host_is_allowed("example.test")
    assert policy.host_is_allowed("api.example.test")
    assert not policy.host_is_allowed("example.test.attacker.invalid")


def test_scope_rejects_external_host_and_unapproved_port():
    policy = make_policy()
    with pytest.raises(ScopeViolation):
        policy.authorize_url("https://outside.invalid/")
    with pytest.raises(ScopeViolation):
        policy.authorize_url("https://app.example.test:9443/")


def test_exact_path_scope_allows_only_the_selected_route_and_its_query_values():
    policy = make_policy(
        target="https://app.example.test/admin/users?search=ESSCAN_TEST",
        scope_paths=("/admin/users",),
        exact_hosts_only=True,
    )
    assert policy.is_url_allowed("https://app.example.test/admin/users")
    assert policy.is_url_allowed("https://app.example.test/admin/users?id=ESSCAN_TEST")
    assert not policy.is_url_allowed("https://app.example.test/admin/users/123")
    assert not policy.is_url_allowed("https://app.example.test/admin/roles")
    assert not policy.is_url_allowed("https://api.example.test/admin/users")


def test_scope_rejects_non_http_schemes_and_embedded_credentials():
    policy = make_policy()
    with pytest.raises(ScopeViolation):
        policy.authorize_url("file:///etc/passwd")
    with pytest.raises(ScopeViolation):
        policy.authorize_url("https://user:secret@app.example.test/")


def test_scope_fails_closed_for_private_dns_answers():
    policy = make_policy(resolver=records_for("10.20.30.40"))
    with pytest.raises(ScopeViolation):
        policy.authorize_url("https://app.example.test/")


def test_scope_rejects_mixed_public_and_private_dns_answers():
    def mixed_resolver(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("1.1.1.1", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.7", port)),
        ]

    policy = make_policy(resolver=mixed_resolver)
    with pytest.raises(ScopeViolation):
        policy.authorize_url("https://app.example.test/")


def test_internal_addresses_require_explicit_lab_override():
    policy = make_policy(
        target="http://lab.example.test/",
        hosts=("lab.example.test",),
        resolver=records_for("127.0.0.1"),
        allow_internal=True,
    )
    assert policy.authorize_url("http://lab.example.test/").addresses == ("127.0.0.1",)

    link_local = make_policy(
        target="http://lab.example.test/",
        hosts=("lab.example.test",),
        resolver=records_for("169.254.169.254"),
        allow_internal=True,
    )
    with pytest.raises(ScopeViolation):
        link_local.authorize_url("http://lab.example.test/")


def test_port_scan_requires_explicit_authorization_and_exact_ports():
    disabled = make_policy(target="https://app.example.test/")
    with pytest.raises(ScopeViolation):
        disabled.resolve_endpoint("app.example.test", 3306, purpose="port_scan")

    enabled = make_policy(
        target="https://app.example.test/",
        ports=(8080, 8443),
        port_scan_authorized=True,
    )
    assert enabled.port_scan_ports == (8080, 8443)
    assert enabled.resolve_endpoint(
        "app.example.test", 8080, purpose="port_scan"
    ).addresses == ("1.1.1.1",)
    with pytest.raises(ScopeViolation):
        enabled.resolve_endpoint("app.example.test", 3306, purpose="port_scan")


def test_http_transport_connects_to_validated_numeric_ip():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"pinned-transport-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        port = server.server_port
        policy = make_policy(
            target=f"http://scan.example.test:{port}/",
            hosts=("scan.example.test",),
            resolver=records_for("127.0.0.1"),
            allow_internal=True,
        )
        session = requests.Session()
        session.trust_env = False
        adapter = PinnedScopeHTTPAdapter(policy, max_retries=0)
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        response = session.get(
            f"http://scan.example.test:{port}/",
            timeout=(2, 2),
        )
        assert response.status_code == 200
        assert response.text == "pinned-transport-ok"
        session.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_port_scanner_authorizes_each_requested_port_before_connecting():
    import asyncio
    import logging
    from types import SimpleNamespace

    from scanner.modules.PortScanningModule import PortScanningModule

    calls = []
    scanned = []

    class FakeContext:
        target_url = "https://app.example.test/"
        port_scan_ports = (443, 8443)
        options = {"port_scan_timeout": 0.1}

        def update_progress(self, *_args):
            return None

        def resolve_outbound_endpoint(self, host, port, scheme, purpose):
            calls.append((host, port, scheme, purpose))
            assert purpose == "port_scan"
            assert port in self.port_scan_ports
            return SimpleNamespace(addresses=("8.8.8.8",))

        def get_shared_data(self, *_args):
            return {}

        def set_shared_data(self, *_args):
            return None

        def add_vulnerability(self, **_kwargs):
            return None

    module = PortScanningModule(FakeContext())
    module.logger = logging.getLogger("port-policy-test")

    async def fake_scan(target_ip, ports):
        scanned.extend((target_ip, port) for port in ports)
        return list(ports)

    module._run_async_scan = fake_scan
    module._execute_async_safely = asyncio.run

    module.run()

    assert calls == [
        ("app.example.test", 443, "https", "port_scan"),
        ("app.example.test", 8443, "https", "port_scan"),
    ]
    assert scanned == [("8.8.8.8", 443), ("8.8.8.8", 8443)]


def test_port_scanner_never_connects_when_policy_rejects_ports():
    import asyncio
    import logging

    from scanner.modules.PortScanningModule import PortScanningModule

    calls = []
    scanned = []

    class RejectingContext:
        target_url = "https://app.example.test/"
        port_scan_ports = (8443,)
        options = {"port_scan_timeout": 0.1}

        def update_progress(self, *_args):
            return None

        def resolve_outbound_endpoint(self, host, port, scheme, purpose):
            calls.append((host, port, purpose))
            raise ValueError("port not authorized")

        def get_shared_data(self, *_args):
            return {}

        def set_shared_data(self, *_args):
            return None

        def add_vulnerability(self, **_kwargs):
            raise AssertionError("No scan result may be emitted for rejected ports")

    module = PortScanningModule(RejectingContext())
    module.logger = logging.getLogger("port-policy-reject-test")

    async def fake_scan(target_ip, ports):
        scanned.extend((target_ip, port) for port in ports)
        return []

    module._run_async_scan = fake_scan
    module._execute_async_safely = asyncio.run

    module.run()

    assert calls == [("app.example.test", 8443, "port_scan")]
    assert scanned == []


def test_automatic_in_scope_redirect_consumes_an_operation():
    from scanner.scanner_core import _ScopedSession

    consumed = []
    session = _ScopedSession(
        lambda _url: True,
        lambda operation: consumed.append(operation) or True,
    )
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = "/next"
    response.url = "https://app.example.test/start"
    response.request = requests.Request("GET", response.url).prepare()

    assert session.get_redirect_target(response) == "/next"
    assert consumed == ["http_redirect"]


def test_automatic_redirect_is_not_followed_when_budget_is_exhausted():
    from scanner.scanner_core import _ScopedSession

    consumed = []
    session = _ScopedSession(
        lambda _url: True,
        lambda operation: consumed.append(operation) or False,
    )
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = "/next"
    response.url = "https://app.example.test/start"
    response.request = requests.Request("GET", response.url).prepare()

    assert session.get_redirect_target(response) is None
    assert consumed == ["http_redirect"]


def test_async_crawler_does_not_issue_http_request_after_budget_exhaustion():
    import asyncio
    import logging
    from types import SimpleNamespace
    from unittest.mock import Mock

    from scanner.modules.UniversalCrawlerModule import UniversalCrawlerModule

    crawler = object.__new__(UniversalCrawlerModule)
    crawler.polite_delay = 0
    crawler.logger = logging.getLogger("crawler-budget-tests")
    crawler.context = SimpleNamespace(
        options={"timeout": 5},
        resolve_outbound_endpoint=lambda *_args: SimpleNamespace(addresses=("8.8.8.8",)),
        consume_network_operation=lambda _kind: False,
    )
    session = SimpleNamespace(get=Mock())

    result = asyncio.run(
        crawler._fetch_async(session, "https://app.example.test/")
    )

    assert result == (None, "")
    session.get.assert_not_called()


def test_port_scanner_does_not_open_socket_after_budget_exhaustion(monkeypatch):
    import asyncio
    import logging
    from types import SimpleNamespace

    from scanner.modules.PortScanningModule import PortScanningModule

    module = object.__new__(PortScanningModule)
    module.context = SimpleNamespace(consume_network_operation=lambda _kind: False)
    module.logger = logging.getLogger("port-budget-test")
    import importlib
    port_scanner_module = importlib.import_module("scanner.modules.PortScanningModule")
    monkeypatch.setattr(
        port_scanner_module.asyncio,
        "open_connection",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("socket must not be opened")
        ),
    )

    assert asyncio.run(module._scan_port_async("8.8.8.8", 443)) is None


def test_request_smuggling_does_not_open_socket_after_budget_exhaustion(monkeypatch):
    import logging
    from types import SimpleNamespace

    from scanner.modules.RequestSmugglingModule import RequestSmugglingModule

    module = object.__new__(RequestSmugglingModule)
    module.context = SimpleNamespace(consume_network_operation=lambda _kind: False)
    module.logger = logging.getLogger("smuggling-budget-test")
    import importlib
    smuggling_module = importlib.import_module("scanner.modules.RequestSmugglingModule")
    monkeypatch.setattr(
        smuggling_module.socket,
        "create_connection",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("socket must not be opened")
        ),
    )

    assert module._send_raw(
        "https", "8.8.8.8", "app.example.test", 443, b"GET / HTTP/1.1\\r\\n\\r\\n"
    ) == b""


def test_https_module_does_not_open_socket_after_budget_exhaustion(monkeypatch):
    import logging
    from types import SimpleNamespace

    from scanner.modules.HttpsModule import HttpsModule

    module = object.__new__(HttpsModule)
    module.logger = logging.getLogger("https-budget-test")
    module.context = SimpleNamespace(
        target_url="https://app.example.test/",
        resolve_outbound_endpoint=lambda *_args: SimpleNamespace(addresses=("8.8.8.8",)),
        consume_network_operation=lambda _kind: False,
    )
    import importlib
    https_module = importlib.import_module("scanner.modules.HttpsModule")
    monkeypatch.setattr(
        https_module.socket,
        "create_connection",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("socket must not be opened")
        ),
    )

    assert module._verify_certificate_trust() is False


@pytest.mark.parametrize("url", [
    "https://[invalid/",
    "https://app.example.test/a\\\\b",
    "https://app.example.test/path\nwith-control",
])
def test_scope_rejects_malformed_urls_and_ambiguous_path_separators(url):
    policy = make_policy()
    assert policy.is_url_allowed(url) is False
    with pytest.raises(ScopeViolation):
        policy.authorize_url(url)
