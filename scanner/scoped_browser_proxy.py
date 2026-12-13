"""Per-scan loopback HTTP CONNECT proxy for browser egress.

The proxy is owned by one scanner instance and binds only to 127.0.0.1.
Plain HTTP requests are sent through the scanner's pinned Requests transport.
HTTPS CONNECT destinations are resolved through NetworkScopePolicy and the
proxy opens the tunnel to the first validated numeric IP, avoiding a second
DNS resolution by the browser or socket layer.
"""

from __future__ import annotations

import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .network_policy import ScopeViolation


class ScopedBrowserProxy:
    """Loopback browser proxy enforcing the active scan's host/IP/port scope."""

    _MAX_HTTP_BODY = 8 * 1024 * 1024
    _MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024
    # HTTPS CONNECT payloads are opaque to this non-MITM proxy. Bound the
    # cumulative tunnel traffic even though response MIME/length cannot be inspected.
    _MAX_TUNNEL_BYTES = 32 * 1024 * 1024
    _RELAY_BUFFER_LIMIT = 1024 * 1024

    def __init__(self, scanner):
        self.scanner = scanner
        self._server = None
        self._thread = None
        self._lock = threading.Lock()
        self._closed = False
        self._active_sockets = set()
        owner = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                self.connection = self.request
                self._tracked_connection = owner._register_socket(self.connection)
                # An unbuffered stream prevents the HTTP parser from reading
                # ahead into the TLS ClientHello after a CONNECT request.
                self.rfile = self.connection.makefile("rb", buffering=0)
                self.wfile = self.connection.makefile("wb", buffering=0)
                if not self._tracked_connection:
                    self.close_connection = True

            def finish(self):
                try:
                    super().finish()
                finally:
                    if self._tracked_connection:
                        owner._unregister_socket(self.connection)

            def log_message(self, _format, *_args):
                return

            def _send_error(self, code, message):
                body = (str(message)[:300] + "\n").encode("utf-8", "replace")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass
                self.close_connection = True

            def _forward_http(self):
                if self.headers.get("Upgrade"):
                    self._send_error(501, "Protocol upgrades are not supported by the scoped browser proxy.")
                    return

                parsed = urlsplit(self.path)
                if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                    self._send_error(400, "An absolute HTTP or HTTPS URL is required.")
                    return
                if parsed.username is not None or parsed.password is not None:
                    self._send_error(400, "URLs with embedded credentials are not allowed.")
                    return

                # Do not silently discard a chunked body: the unread bytes
                # would otherwise be parsed as another proxy request.
                if self.headers.get("Transfer-Encoding"):
                    self._send_error(501, "Chunked transfer encoding is not supported.")
                    return

                expectation = (self.headers.get("Expect") or "").strip().lower()
                if expectation == "100-continue":
                    self.send_response_only(100)
                    self.end_headers()
                elif expectation:
                    self._send_error(417, "Unsupported Expect header.")
                    return

                try:
                    body_length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self._send_error(400, "Invalid Content-Length.")
                    return
                if body_length < 0 or body_length > owner._MAX_HTTP_BODY:
                    self._send_error(413, "Browser request body exceeds the proxy limit.")
                    return

                try:
                    body = self.rfile.read(body_length) if body_length else None
                    filtered_headers = {
                        key: value
                        for key, value in self.headers.items()
                        if key.lower() not in {
                            "host",
                            "connection",
                            "proxy-connection",
                            "proxy-authorization",
                            "proxy-authenticate",
                            "keep-alive",
                            "transfer-encoding",
                            "content-length",
                            "upgrade",
                        }
                    }
                    response = owner.scanner.make_request(
                        self.command,
                        self.path,
                        headers=filtered_headers,
                        data=body,
                        allow_redirects=False,
                        stream=True,
                        observe_passive=False,
                    )
                    if response is None:
                        self._send_error(502, "The scan policy blocked or could not complete this browser request.")
                        return

                    try:
                        response_headers = dict(response.headers.items())
                        response_status = response.status_code
                        payload = bytearray()
                        if self.command.upper() != "HEAD" and response_status not in {204, 304}:
                            try:
                                declared_length = int(response_headers.get("Content-Length", "0") or "0")
                            except (TypeError, ValueError):
                                declared_length = 0
                            if declared_length > owner._MAX_HTTP_RESPONSE_BYTES:
                                self._send_error(502, "Browser response exceeds the scoped proxy size limit.")
                                return

                            for chunk in response.iter_content(chunk_size=65536):
                                if not chunk:
                                    continue
                                if len(payload) + len(chunk) > owner._MAX_HTTP_RESPONSE_BYTES:
                                    self._send_error(502, "Browser response exceeds the scoped proxy size limit.")
                                    return
                                payload.extend(chunk)
                    finally:
                        response.close()

                    self.send_response(response_status)
                    for key, value in response_headers.items():
                        if key.lower() in {
                            "connection",
                            "proxy-connection",
                            "keep-alive",
                            "transfer-encoding",
                            "content-length",
                            "content-encoding",
                            "upgrade",
                        }:
                            continue
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command.upper() != "HEAD" and payload:
                        self.wfile.write(payload)
                    self.close_connection = True
                except ScopeViolation as exc:
                    self._send_error(403, str(exc))
                except Exception as exc:
                    owner.scanner.logger.warning(
                        "Scoped browser HTTP proxy request failed: %s",
                        type(exc).__name__,
                    )
                    self._send_error(502, "The scoped browser proxy could not complete this request.")

            def _parse_connect_destination(self):
                parsed = urlsplit("https://" + self.path)
                if not parsed.hostname or parsed.username is not None or parsed.password is not None:
                    raise ScopeViolation("CONNECT destination is invalid.")
                try:
                    port = parsed.port
                except ValueError as exc:
                    raise ScopeViolation("CONNECT destination has an invalid port.") from exc
                if port is None:
                    raise ScopeViolation("CONNECT destination must include an explicit port.")
                return parsed.hostname, int(port)

            def do_CONNECT(self):
                upstream = None
                try:
                    if owner.scanner._check_if_aborted():
                        raise ScopeViolation("The scan has been cancelled or its resource budget has expired.")

                    host, port = self._parse_connect_destination()
                    endpoint = owner.scanner.resolve_outbound_endpoint(
                        host,
                        port,
                        "https",
                        "http",
                    )
                    if not owner.scanner.consume_network_operation("browser_connect"):
                        raise ScopeViolation("The scan network-operation budget is exhausted.")

                    remaining = owner.scanner.remaining_scan_seconds()
                    if remaining <= 0:
                        raise ScopeViolation("The scan wall-clock budget is exhausted.")
                    timeout = max(0.1, min(5.0, float(remaining)))
                    upstream = socket.create_connection(
                        (endpoint.addresses[0], endpoint.port),
                        timeout=timeout,
                    )
                    if not owner._register_socket(upstream):
                        raise ScopeViolation("The scoped browser proxy is shutting down.")
                    upstream.setblocking(False)

                    self.send_response(200, "Connection Established")
                    self.send_header("Proxy-Agent", "EthicalScanner-ScopedProxy")
                    self.end_headers()

                    self.close_connection = True
                    self.connection.setblocking(False)
                    self._relay_tunnel(upstream)
                except ScopeViolation as exc:
                    self._send_error(403, str(exc))
                except (OSError, ValueError) as exc:
                    owner.scanner.logger.warning(
                        "Scoped browser CONNECT failed: %s",
                        type(exc).__name__,
                    )
                    self._send_error(502, "The scoped browser CONNECT tunnel could not be opened.")
                finally:
                    if upstream is not None:
                        owner._unregister_socket(upstream)
                        try:
                            upstream.close()
                        except OSError:
                            pass
                    try:
                        self.connection.close()
                    except OSError:
                        pass

            def _relay_tunnel(self, upstream):
                client = self.connection
                sockets = (client, upstream)
                buffers = {client: bytearray(), upstream: bytearray()}
                eof = {client: False, upstream: False}
                deadline = time.monotonic() + max(
                    0.0,
                    float(owner.scanner.remaining_scan_seconds()),
                )
                transferred_bytes = 0

                while not (
                    eof[client] and eof[upstream]
                    and not buffers[client] and not buffers[upstream]
                ):
                    if owner.scanner._check_if_aborted():
                        break
                    if time.monotonic() >= deadline:
                        break

                    readable = [
                        sock for sock in sockets
                        if not eof[sock] and len(buffers[sock]) < owner._RELAY_BUFFER_LIMIT
                    ]
                    writable = [sock for sock in sockets if buffers[sock]]
                    if not readable and not writable:
                        break

                    try:
                        ready_read, ready_write, _ = select.select(
                            readable,
                            writable,
                            [],
                            0.2,
                        )
                    except (OSError, ValueError):
                        break

                    for source in ready_read:
                        destination = upstream if source is client else client
                        try:
                            chunk = source.recv(65536)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            eof[source] = True
                            continue
                        if not chunk:
                            eof[source] = True
                        else:
                            transferred_bytes += len(chunk)
                            if transferred_bytes > owner._MAX_TUNNEL_BYTES:
                                eof[client] = True
                                eof[upstream] = True
                                buffers[client].clear()
                                buffers[upstream].clear()
                                break
                            buffers[destination].extend(chunk)

                    for destination in ready_write:
                        pending = buffers[destination]
                        if not pending:
                            continue
                        try:
                            sent = destination.send(pending[:65536])
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            eof[destination] = True
                            continue
                        if sent <= 0:
                            eof[destination] = True
                        else:
                            del pending[:sent]

                    if eof[client] and not buffers[upstream]:
                        try:
                            upstream.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                    if eof[upstream] and not buffers[client]:
                        try:
                            client.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

            do_GET = _forward_http
            do_HEAD = _forward_http
            do_POST = _forward_http
            do_PUT = _forward_http
            do_PATCH = _forward_http
            do_DELETE = _forward_http
            do_OPTIONS = _forward_http

        class ThreadedProxyServer(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server_class = ThreadedProxyServer
        self._handler_class = ProxyHandler

    def _register_socket(self, sock) -> bool:
        with self._lock:
            if self._closed:
                try:
                    sock.close()
                except OSError:
                    pass
                return False
            self._active_sockets.add(sock)
            return True

    def _unregister_socket(self, sock) -> None:
        with self._lock:
            self._active_sockets.discard(sock)

    def start(self):
        with self._lock:
            if self._closed:
                raise RuntimeError("A closed scoped browser proxy cannot be restarted.")
            if self._server is not None:
                return self

            self._server = self._server_class(
                ("127.0.0.1", 0),
                self._handler_class,
            )
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name=f"scoped-browser-proxy-{self.scanner.scan_id[:8]}",
                daemon=True,
            )
            self._thread.start()
        return self

    @property
    def proxy_url(self) -> str:
        if self._server is None:
            raise RuntimeError("Scoped browser proxy has not been started.")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            server = self._server
            thread = self._thread
            active_sockets = list(self._active_sockets)
            self._active_sockets.clear()
            self._server = None
            self._thread = None

        # Closing accepted client and upstream sockets terminates active CONNECT
        # tunnels as well as the listening endpoint during scanner finalization.
        for sock in active_sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        if server is not None:
            try:
                server.shutdown()
            finally:
                server.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
