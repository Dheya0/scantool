"""Integration checks for the per-scan browser egress proxy."""

import logging
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from scanner.network_policy import NetworkScopePolicy, PinnedScopeHTTPAdapter, ScopeViolation
from scanner.scoped_browser_proxy import ScopedBrowserProxy


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        payload = self.request.recv(4096)
        if payload:
            self.request.sendall(payload)


class _HttpHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = b"authorized browser fixture"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        return


class _ProxyScanner:
    def __init__(self, target_url, host, port):
        self.scan_id = "browser-proxy-test"
        self.logger = logging.getLogger("scoped-browser-proxy-test")
        self.network_operations = 0
        self.http_requests = 0
        self.resolver_calls = []
        def resolver(name, target_port, **_kwargs):
            self.resolver_calls.append(name)
            return socket.getaddrinfo("127.0.0.1", target_port, type=socket.SOCK_STREAM)

        self.network_policy = NetworkScopePolicy(
            target_url=target_url,
            allowed_hosts=[host],
            allow_internal=True,
            resolver=resolver,
        )
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.mount(
            "http://",
            PinnedScopeHTTPAdapter(self.network_policy, max_retries=0),
        )
        self.session.mount(
            "https://",
            PinnedScopeHTTPAdapter(self.network_policy, max_retries=0),
        )

    def make_request(self, method, url, **kwargs):
        self.http_requests += 1
        # Mirror EthicalSecurityScannerV7.make_request: this is an internal
        # observation switch, not a Requests argument.
        kwargs.pop("observe_passive", None)
        return self.session.request(method, url, **kwargs)

    def resolve_outbound_endpoint(self, host, port, scheme="https", purpose="http"):
        return self.network_policy.resolve_endpoint(
            host,
            port,
            scheme=scheme,
            purpose=purpose,
        )

    def consume_network_operation(self, _operation_type):
        if self._check_if_aborted():
            return False
        self.network_operations += 1
        return True

    def _check_if_aborted(self):
        return False

    def remaining_scan_seconds(self):
        return 30.0


def _read_proxy_response(sock):
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
    return bytes(response)


def _read_all(sock):
    response = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
    return bytes(response)


def test_browser_http_request_uses_pinned_scope_transport():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HttpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"http://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()

    try:
        with socket.create_connection(("127.0.0.1", int(proxy.proxy_url.rsplit(":", 1)[1])), timeout=5) as client:
            client.sendall(
                f"GET http://authorized.example.test:{port}/index HTTP/1.1\r\n"
                f"Host: authorized.example.test:{port}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            response = _read_all(client)

        assert response.startswith(b"HTTP/1.1 200")
        assert b"authorized browser fixture" in response
        assert scanner.http_requests == 1
        assert scanner.resolver_calls == ["authorized.example.test"]
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_http_request_outside_scope_is_denied_before_network_io():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HttpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"http://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()

    try:
        with socket.create_connection(("127.0.0.1", int(proxy.proxy_url.rsplit(":", 1)[1])), timeout=5) as client:
            client.sendall(
                f"GET http://outside.example.test:{port}/secret HTTP/1.1\r\n"
                f"Host: outside.example.test:{port}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            response = _read_proxy_response(client)

        assert response.startswith(b"HTTP/1.1 403")
        assert scanner.http_requests == 1
        assert scanner.resolver_calls == []
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_https_connect_tunnels_only_to_policy_validated_numeric_ip():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"https://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()

    try:
        proxy_port = int(proxy.proxy_url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as client:
            client.settimeout(5)
            client.sendall(
                f"CONNECT authorized.example.test:{port} HTTP/1.1\r\n"
                f"Host: authorized.example.test:{port}\r\n\r\n".encode("ascii")
            )
            response = _read_proxy_response(client)
            assert response.startswith(b"HTTP/1.1 200")
            client.sendall(b"scoped-tunnel-check")
            assert client.recv(64) == b"scoped-tunnel-check"

        assert scanner.network_operations == 1
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_https_connect_to_unapproved_host_is_denied_before_connect():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"https://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()

    try:
        proxy_port = int(proxy.proxy_url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as client:
            client.sendall(
                f"CONNECT outside.example.test:{port} HTTP/1.1\r\n"
                f"Host: outside.example.test:{port}\r\n\r\n".encode("ascii")
            )
            response = _read_proxy_response(client)

        assert response.startswith(b"HTTP/1.1 403")
        assert scanner.network_operations == 0
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_proxy_shutdown_closes_an_active_https_connect_tunnel():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"https://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()
    client = None

    try:
        proxy_port = int(proxy.proxy_url.rsplit(":", 1)[1])
        client = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        client.settimeout(5)
        client.sendall(
            f"CONNECT authorized.example.test:{port} HTTP/1.1\r\n"
            f"Host: authorized.example.test:{port}\r\n\r\n".encode("ascii")
        )
        response = _read_proxy_response(client)
        assert response.startswith(b"HTTP/1.1 200")
        assert scanner.network_operations == 1

        proxy.close()
        assert client.recv(1) == b""
    finally:
        if client is not None:
            client.close()
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_chunked_browser_http_request_is_rejected_without_forwarding_body():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HttpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"http://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()

    try:
        proxy_port = int(proxy.proxy_url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as client:
            client.sendall(
                f"POST http://authorized.example.test:{port}/submit HTTP/1.1\r\n"
                f"Host: authorized.example.test:{port}\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "4\r\ntest\r\n0\r\n\r\n".encode("ascii")
            )
            response = _read_all(client)

        assert response.startswith(b"HTTP/1.1 501")
        assert scanner.http_requests == 0
        assert scanner.resolver_calls == []
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_http_response_is_limited_while_streaming():
    class LargeResponseHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = b"A" * 4096
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), LargeResponseHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scanner = _ProxyScanner(
        f"http://authorized.example.test:{port}/",
        "authorized.example.test",
        port,
    )
    proxy = ScopedBrowserProxy(scanner).start()
    proxy._MAX_HTTP_RESPONSE_BYTES = 128

    try:
        proxy_port = int(proxy.proxy_url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as client:
            client.sendall(
                f"GET http://authorized.example.test:{port}/large HTTP/1.1\r\n"
                f"Host: authorized.example.test:{port}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            response = _read_all(client)

        assert response.startswith(b"HTTP/1.1 502")
        assert b"size limit" in response.lower()
        assert scanner.http_requests == 1
    finally:
        proxy.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
