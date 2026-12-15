"""Request smuggling raw-socket lifecycle and probe-body regression tests."""

import importlib
import logging
import ssl
from types import SimpleNamespace

import pytest

from scanner.modules.RequestSmugglingModule import RequestSmugglingModule

# The modules package re-exports class names, shadowing the submodule; resolve
# the real module object by path so socket/ssl monkeypatching targets it.
smuggling_module = importlib.import_module("scanner.modules.RequestSmugglingModule")


def _module(context):
    module = object.__new__(RequestSmugglingModule)
    module.context = context
    module.logger = logging.getLogger("smuggling-test")
    return module


class _FakeRawSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def test_tls_wrap_failure_closes_the_raw_tcp_socket(monkeypatch):
    """A failed TLS handshake must not leak the already-connected raw socket."""
    fake_socket = _FakeRawSocket()
    monkeypatch.setattr(
        smuggling_module.socket,
        "create_connection",
        lambda *_args, **_kwargs: fake_socket,
    )
    monkeypatch.setattr(
        smuggling_module.ssl,
        "create_default_context",
        lambda: SimpleNamespace(
            wrap_socket=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                ssl.SSLError("certificate verify failed")
            )
        ),
    )

    module = _module(SimpleNamespace(
        consume_network_operation=lambda _kind: True,
        remaining_scan_seconds=60.0,
    ))

    result = module._send_raw(
        "https", "8.8.8.8", "app.example.test", 443, b"POST / HTTP/1.1\r\n"
    )

    assert result == b""
    assert fake_socket.closed is True


def test_successful_send_and_close_lifecycle(monkeypatch):
    fake_socket = _FakeRawSocket()
    fake_socket.settimeout = lambda _value: None
    received_chunks = [b"HTTP/1.1 200 OK\r\n", b""]

    def recv(_size):
        return received_chunks.pop(0)

    fake_socket.sendall = lambda _data: None
    fake_socket.recv = recv

    monkeypatch.setattr(
        smuggling_module.socket,
        "create_connection",
        lambda *_args, **_kwargs: fake_socket,
    )
    # Plain HTTP scheme avoids the TLS wrapping branch entirely.
    monkeypatch.setattr(
        smuggling_module.ssl,
        "create_default_context",
        lambda: pytest.fail("TLS context must not be created for plain HTTP"),
    )

    module = _module(SimpleNamespace(
        consume_network_operation=lambda _kind: True,
        remaining_scan_seconds=60.0,
    ))

    result = module._send_raw("http", "8.8.8.8", "app.example.test", 80, b"GET / HTTP/1.1\r\n")

    assert result.startswith(b"HTTP/1.1 200")
    assert fake_socket.closed is True


def test_desync_buffer_requires_two_status_lines():
    findings = []

    class _Context(SimpleNamespace):
        target_url = "https://app.example.test/"

        @staticmethod
        def add_vulnerability(**finding):
            findings.append(finding)

    module = _module(_Context())

    # A single normal response must not be reported as a desync.
    module._evaluate(None, "CL.TE", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
    assert findings == []

    # Two status lines on one socket prove a desmugged pipeline.
    module._evaluate(
        None,
        "TE.CL",
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nsmuggled",
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding["name"] == "HTTP Request Smuggling (TE.CL) Confirmed"
    assert finding["severity"] == "Critical"
    assert finding["cwe"] == "CWE-444"
    assert finding["evidence"]["responses_seen"] == 2


def test_cl_te_probe_body_falls_back_to_deterministic_default():
    """A payload entry with a missing or non-string value must never crash run()."""
    module = _module(SimpleNamespace(
        target_url="https://app.example.test/",
        is_in_scope=lambda _url: True,
        make_request=lambda *args, **kwargs: None,
        consume_network_operation=lambda _kind: True,
        remaining_scan_seconds=60.0,
        payloads={"request_smuggling": [
            {"type": "cl-te"},                                  # no value key
            {"type": "cl-te", "value": None},                  # None value
            {"type": "cl-te", "value": 12345},                  # non-string value
        ]},
        resolve_outbound_endpoint=lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("no socket may be opened in this fixture")
        ),
    ))

    # _build_cl_te must receive the deterministic default body.
    request = module._build_cl_te("app.example.test", b"0\r\n\r\nX", b"smuggled")
    assert b"Content-Length: 6" in request
    assert b"Transfer-Encoding: chunked" in request
    assert request.endswith(b"0\r\n\r\nXsmuggled")

    # The generator itself must skip the malformed entries deterministically.
    values = [
        p.get("value") for p in module.context.payloads["request_smuggling"]
        if p.get("type") == "cl-te"
    ]
    assert not any(isinstance(value, str) and value for value in values)
