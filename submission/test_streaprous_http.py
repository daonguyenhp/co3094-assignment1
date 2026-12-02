"""Unit tests for HTTP parsing/response logic; no raw socket is opened."""
from __future__ import annotations

import sys
import types
import unittest
import base64
import os
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import threading

REPO_ROOT = Path(__file__).resolve().parents[2]
FRAMEWORK_ROOT = REPO_ROOT / "CO3094_streaprous"
sys.path.insert(0, str(FRAMEWORK_ROOT))

# The raw transport imports netifaces at module load. These unit tests do not
# call interface discovery, so provide an import-only stub when it is absent.
try:
    import netifaces  # noqa: F401
except ImportError:
    sys.modules["netifaces"] = types.ModuleType("netifaces")

from daemon.request import HTTPParseError, Request
from daemon.response import Response
import daemon.httpadapter as httpadapter
from apps.sampleapp import app as sample_app


class RequestParsingTests(unittest.TestCase):
    def test_get_request_parses_method_path_and_case_insensitive_headers(self):
        request = Request().prepare(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: yes\r\n\r\n",
            {},
        )
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.path, "/index.html")
        self.assertEqual(request.headers["x-test"], "yes")
        self.assertEqual(request.body, "")

    def test_content_length_frames_a_split_request_body(self):
        first = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhe"
        second = b"llo"
        expected = Request.expected_message_length(first)
        self.assertEqual(expected, len(first) + len(second))
        request = Request().prepare(first + second, {})
        self.assertEqual(request.body, "hello")

    def test_malformed_request_and_content_length_are_rejected(self):
        with self.assertRaises(HTTPParseError):
            Request().prepare(b"GET / HTTP/1.1\r\nBroken\r\n\r\n", {})
        with self.assertRaises(HTTPParseError):
            Request.expected_message_length(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: nope\r\n\r\n"
            )


class ResponseTests(unittest.TestCase):
    def test_existing_prepare_content_type_and_build_content_api(self):
        response = Response()
        root = response.prepare_content_type("text/html")
        length, content = response.build_content("/index.html", root)
        self.assertEqual(length, len(content))
        self.assertIn(b"<html", content.lower())

    def test_index_is_real_html_and_content_length_counts_bytes(self):
        request = Request().prepare(b"GET / HTTP/1.1\r\nHost: local\r\n\r\n", {})
        response = Response().build_response(request)
        header, body = response.split(b"\r\n\r\n", 1)
        content_length = int(
            next(line.split(b":", 1)[1] for line in header.split(b"\r\n")
                 if line.lower().startswith(b"content-length:"))
        )
        self.assertIn(b"200 OK", header)
        self.assertIn(b"<", body)
        self.assertEqual(content_length, len(body))

    def test_missing_and_traversal_paths_return_404(self):
        response = Response()
        for path in ("/missing-file-3094.html", "/../../LICENSE"):
            request = Request().prepare(
                f"GET {path} HTTP/1.1\r\nHost: local\r\n\r\n".encode(), {}
            )
            self.assertIn(b"404 Not Found", response.build_response(request))


class RawAdapterTests(unittest.TestCase):
    def _adapter(self, routes=None):
        return httpadapter.HttpAdapter(
            "127.0.0.1", 9000, None, ("127.0.0.2", 45000), routes or {}
        )

    def test_raw_get_reads_split_segments_sends_200_and_closes(self):
        adapter = self._adapter()
        chunks = iter([
            b"GET / HTTP/1.1\r\nHost: ",
            b"vm\r\n\r\n",
        ])
        events = []
        sent = []
        def receive(*_):
            events.append("recv")
            return next(chunks)
        def send(_s, _c, data):
            events.append("send")
            sent.append(data)
            return len(data)
        def close(*_):
            events.append("close")
        with patch.object(httpadapter, "run_conn_recv", side_effect=receive), \
             patch.object(httpadapter, "run_conn_send", side_effect=send), \
             patch.object(httpadapter, "close_connection", side_effect=close):
            adapter.handle_client_raw(object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45000), {})
        self.assertEqual(len(sent), 1)
        self.assertIn(b"HTTP/1.1 200 OK", sent[0])
        self.assertIn(b"<", sent[0].split(b"\r\n\r\n", 1)[1])
        self.assertEqual(events, ["recv", "recv", "send", "close"])

    def test_raw_send_failure_still_closes_connection(self):
        events = []
        request = b"GET / HTTP/1.1\r\nHost: vm\r\n\r\n"
        with patch.object(httpadapter, "run_conn_recv", return_value=request), \
             patch.object(httpadapter, "run_conn_send", side_effect=OSError("send failed")), \
             patch.object(httpadapter, "close_connection", side_effect=lambda *_: events.append("close")):
            self._adapter().handle_client_raw(
                object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45005), {}
            )
        self.assertEqual(events, ["close"])

    def test_raw_malformed_request_returns_400_and_closes(self):
        adapter = self._adapter()
        sent = []
        with patch.object(httpadapter, "run_conn_recv", return_value=b"BAD\r\n\r\n"), \
             patch.object(httpadapter, "run_conn_send", side_effect=lambda _s, _c, data: sent.append(data) or len(data)), \
             patch.object(httpadapter, "close_connection") as close:
            adapter.handle_client_raw(object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45000), {})
        self.assertIn(b"400 Bad Request", sent[0])
        close.assert_called_once()

    def test_route_handler_result_becomes_http_body(self):
        def hello(headers, body):
            return b"<html>route</html>"
        adapter = self._adapter({("GET", "/hello"): hello})
        sent = []
        with patch.object(httpadapter, "run_conn_recv", return_value=b"GET /hello HTTP/1.1\r\nHost: vm\r\n\r\n"), \
             patch.object(httpadapter, "run_conn_send", side_effect=lambda _s, _c, data: sent.append(data) or len(data)), \
             patch.object(httpadapter, "close_connection"):
            adapter.handle_client_raw(object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45001), adapter.routes)
        self.assertIn(b"HTTP/1.1 200 OK", sent[0])
        self.assertTrue(sent[0].endswith(b"<html>route</html>"))

    def test_route_can_return_explicit_status_headers_and_body(self):
        body = b'{"type":"UPLOAD_STARTED"}'

        def created(headers, request_body):
            self.assertEqual(headers["x-observed-client-ip"], "127.0.0.9")
            self.assertEqual(request_body, "{}")
            return 201, {"Content-Type": "application/json"}, body

        client, server = socket.socketpair()
        client.settimeout(2)
        routes = {("POST", "/api/uploads"): created}
        adapter = httpadapter.HttpAdapter(
            "127.0.0.1", 0, server, ("127.0.0.9", 45009), routes
        )
        worker = threading.Thread(
            target=adapter.handle_client,
            args=(server, ("127.0.0.9", 45009), routes),
        )
        worker.start()
        request = (
            b"POST /api/uploads HTTP/1.1\r\nHost: localhost\r\n"
            b"X-Observed-Client-IP: 203.0.113.99\r\nContent-Length: 2\r\n\r\n{}"
        )
        client.sendall(request)
        response = bytearray()
        while True:
            block = client.recv(4096)
            if not block:
                break
            response.extend(block)
        worker.join(timeout=2)
        client.close()
        self.assertFalse(worker.is_alive())
        header, received_body = bytes(response).split(b"\r\n\r\n", 1)
        self.assertIn(b"HTTP/1.1 201 Created", header)
        self.assertIn(b"Content-Type: application/json", header)
        self.assertIn(
            f"Content-Length: {len(body)}".encode("ascii"), header
        )
        self.assertEqual(received_body, body)

    def test_raw_adapter_overwrites_client_supplied_observed_ip(self):
        observed = []

        def route(headers, body):
            observed.append(headers["x-observed-client-ip"])
            return b"ok"

        sent = []
        request = (
            b"GET /ip HTTP/1.1\r\nHost: vm\r\n"
            b"X-Observed-Client-IP: 203.0.113.99\r\n\r\n"
        )
        routes = {("GET", "/ip"): route}
        with (
            patch.object(httpadapter, "run_conn_recv", return_value=request),
            patch.object(
                httpadapter,
                "run_conn_send",
                side_effect=lambda _s, _c, data: sent.append(data) or len(data),
            ),
            patch.object(httpadapter, "close_connection"),
        ):
            self._adapter(routes).handle_client_raw(
                object(),
                SimpleNamespace(client_ip="127.0.0.9", client_port=45010),
                routes,
            )
        self.assertEqual(observed, ["127.0.0.9"])
        self.assertIn(b"200 OK", sent[0])

    def test_two_adapters_keep_request_and_route_state_separate(self):
        first = self._adapter({("GET", "/first"): lambda *_: b"one"})
        second = self._adapter({("GET", "/second"): lambda *_: b"two"})
        first.request.prepare(b"GET /first HTTP/1.1\r\nHost: vm\r\n\r\n", first.routes)
        second.request.prepare(b"GET /second HTTP/1.1\r\nHost: vm\r\n\r\n", second.routes)
        self.assertIsNot(first.request, second.request)
        self.assertEqual(first.request.path, "/first")
        self.assertEqual(second.request.path, "/second")
        self.assertIsNot(first.request.hook, second.request.hook)

    def test_basic_auth_rejects_missing_and_invalid_credentials(self):
        routes = sample_app.routes
        for authorization in (None, "Basic !!!"):
            extra = b"" if authorization is None else (
                f"Authorization: {authorization}\r\n".encode()
            )
            request = b"GET /protected HTTP/1.1\r\nHost: vm\r\n" + extra + b"\r\n"
            sent = []
            with patch.dict(os.environ, {
                    "STREAPROUS_DEMO_USER": "ky",
                    "STREAPROUS_DEMO_PASSWORD": "local-pass",
                }), \
                 patch.object(httpadapter, "run_conn_recv", return_value=request), \
                 patch.object(httpadapter, "run_conn_send", side_effect=lambda _s, _c, data: sent.append(data) or len(data)), \
                 patch.object(httpadapter, "close_connection"):
                self._adapter(routes).handle_client_raw(
                    object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45002), routes
                )
            self.assertIn(b"401 Unauthorized", sent[0])
            self.assertIn(b"WWW-Authenticate: Basic", sent[0])
            self.assertNotIn(b"secret page", sent[0])

    def test_basic_auth_accepts_correct_credentials_without_logging_them(self):
        routes = sample_app.routes
        token = base64.b64encode(b"ky:local-pass")
        request = b"GET /protected HTTP/1.1\r\nHost: vm\r\nAuthorization: Basic " + token + b"\r\n\r\n"
        sent = []
        with patch.dict(os.environ, {
                "STREAPROUS_DEMO_USER": "ky",
                "STREAPROUS_DEMO_PASSWORD": "local-pass",
            }), \
             patch.object(httpadapter, "run_conn_recv", return_value=request), \
             patch.object(httpadapter, "run_conn_send", side_effect=lambda _s, _c, data: sent.append(data) or len(data)), \
             patch.object(httpadapter, "close_connection"):
            self._adapter(routes).handle_client_raw(
                object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45003), routes
            )
        self.assertIn(b"HTTP/1.1 200 OK", sent[0])
        self.assertIn(b"Authenticated StreApRous route", sent[0])
        self.assertNotIn(token, sent[0])

    def test_basic_auth_fails_closed_when_demo_credentials_are_unconfigured(self):
        request = b"GET /protected HTTP/1.1\r\nHost: vm\r\n\r\n"
        sent = []
        routes = sample_app.routes
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(httpadapter, "run_conn_recv", return_value=request), \
             patch.object(httpadapter, "run_conn_send", side_effect=lambda _s, _c, data: sent.append(data) or len(data)), \
             patch.object(httpadapter, "close_connection"):
            self._adapter(routes).handle_client_raw(
                object(), SimpleNamespace(client_ip="127.0.0.2", client_port=45004), routes
            )
        self.assertIn(b"500 Internal Server Error", sent[0])

    def test_sample_protected_route_is_registered_with_auth_marker(self):
        handler = sample_app.routes[("GET", "/protected")]
        self.assertTrue(getattr(handler, "_streaprous_http_basic_auth", False))

if __name__ == "__main__":
    unittest.main()
