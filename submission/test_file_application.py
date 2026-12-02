"""Local StreApRous API and real UDP chat/file integration tests.

The HTTP harness uses the production HttpAdapter over localhost stream sockets.
It does not claim raw-socket VM or LAN acceptance.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "CO3094_streaprous"))
try:
    import netifaces  # noqa: F401
except ImportError:
    sys.modules["netifaces"] = types.ModuleType("netifaces")

from apps.channels import ChannelStore  # noqa: E402
from apps.collaboration_app import CollaborationApp  # noqa: E402
from apps.file_application import (  # noqa: E402
    FilePeerApplication,
    FileRelayApplication,
    FileSessions,
    mount_file_routes,
)
from apps.identity import sign_message  # noqa: E402
from apps.peer_runtime import PeerRuntime  # noqa: E402
from apps.registry import PeerRegistry  # noqa: E402
from apps.security import PayloadSecurity  # noqa: E402
from apps.tracker import TrackerService  # noqa: E402
from apps.upload_staging import UploadStager  # noqa: E402
from daemon import httpadapter  # noqa: E402


class _LocalHttpHarness:
    """Exercise the production adapter over a local-only TCP test socket."""

    def __init__(self, routes):
        routes = dict(routes)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                adapter = httpadapter.HttpAdapter(
                    "127.0.0.1",
                    self.server.server_address[1],
                    self.request,
                    self.client_address,
                    routes,
                )
                adapter.handle_client(self.request, self.client_address, routes)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            name="test-local-http",
            daemon=True,
        )
        self.thread.start()
        self.address = self.server.server_address

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(*self.address, timeout=5)
        values = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            values.setdefault("Content-Type", "application/json")
            values["Content-Length"] = str(len(payload))
        try:
            connection.request(method, path, body=payload, headers=values)
            response = connection.getresponse()
            raw = response.read()
            response_headers = dict(response.getheaders())
            try:
                decoded = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                decoded = raw
            return response.status, decoded, response_headers
        finally:
            connection.close()


def _basic_header(username="demo", password="local-pass"):
    token = base64.b64encode(
        (username + ":" + password).encode("utf-8")
    ).decode("ascii")
    return {"Authorization": "Basic " + token}


class FileApplicationIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.env_patch = patch.dict(
            os.environ,
            {
                "STREAPROUS_DEMO_USER": "demo",
                "STREAPROUS_DEMO_PASSWORD": "local-pass",
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.security = PayloadSecurity(Fernet.generate_key())
        self.private_keys = {
            peer_id: Ed25519PrivateKey.generate()
            for peer_id in ("alice", "bob")
        }
        self.public_keys = {
            peer_id: key.public_key()
            for peer_id, key in self.private_keys.items()
        }
        self.tracker_key = Ed25519PrivateKey.generate()
        self.registry = PeerRegistry()
        self.channels = ChannelStore()
        self.tracker = TrackerService(
            ("127.0.0.1", 0),
            self.tracker_key,
            self.public_keys,
            registry=self.registry,
            channels=self.channels,
        ).start()
        self.addCleanup(self.tracker.close)
        self.relay = FileRelayApplication(
            self.registry,
            ("127.0.0.1", 0),
            self.public_keys,
            self.tracker_key,
            security=self.security,
        )
        self.relay.service.start()
        self.addCleanup(self.relay.service.close)

        self.runtimes = {}
        self.file_peers = {}
        self.uploads = {}
        self.apps = {}
        self.http = {}
        for peer_id in ("alice", "bob"):
            source = root / "uploads" / peer_id
            download = root / "downloads" / peer_id
            source.mkdir(parents=True)
            download.mkdir(parents=True)
            runtime = PeerRuntime(
                peer_id,
                ("127.0.0.1", 0),
                self.tracker.address,
                self.private_keys[peer_id],
                self.public_keys,
                self.tracker_key.public_key(),
                self.security,
                heartbeat_seconds=60,
                ack_timeout=0.08,
                retry_limit=4,
            ).start()
            self.runtimes[peer_id] = runtime
            self.addCleanup(runtime.close)
            file_peer = FilePeerApplication(
                peer_id,
                ("127.0.0.1", 0),
                self.relay.service.address,
                self.private_keys[peer_id],
                self.tracker_key.public_key(),
                download,
                source,
                security=self.security,
            ).start()
            self.file_peers[peer_id] = file_peer
            self.addCleanup(file_peer.stop)
            upload_stager = UploadStager(source / ".staging")
            self.uploads[peer_id] = upload_stager
            self.addCleanup(upload_stager.close)
            collaboration = CollaborationApp(
                runtime,
                file_peer=file_peer,
                uploads=upload_stager,
            )
            mount_file_routes(collaboration, file_peer, upload_stager)
            self.apps[peer_id] = collaboration
            self.http[peer_id] = _LocalHttpHarness(collaboration.app.routes)
            self.addCleanup(self.http[peer_id].close)
        for app in self.apps.values():
            self.assertIn(("GET", "/protected"), app.app.routes)
            self.assertTrue(
                getattr(
                    app.app.routes[("POST", "/api/login")],
                    "_streaprous_http_basic_auth",
                    False,
                )
            )

    def _login(self, peer_id):
        status, body, _headers = self.http[peer_id].request(
            "POST",
            "/api/login",
            {"peer_id": peer_id},
            _basic_header(),
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["type"], "LOGIN_OK")
        self.assertEqual(body["peer_id"], peer_id)
        return body["session_token"]

    @staticmethod
    def _session(token):
        return {"X-Session-Token": token}

    def test_file_session_is_bound_to_peer_and_observed_udp_endpoint(self):
        alice = self.file_peers["alice"]
        token = alice.token
        endpoint = alice.service.address
        self.assertEqual(
            self.relay.sessions.authenticate(token, endpoint, "alice"),
            "alice",
        )
        other_port = (endpoint[0], endpoint[1] + 1)
        self.assertIsNone(
            self.relay.sessions.authenticate(token, other_port, "alice")
        )
        self.assertIsNone(
            self.relay.sessions.authenticate(token, endpoint, "bob")
        )
        self.assertFalse(self.relay.sessions.revoke(token, other_port, "alice"))
        self.assertTrue(self.relay.sessions.revoke(token, endpoint, "alice"))
        self.assertIsNone(
            self.relay.sessions.authenticate(token, endpoint, "alice")
        )

    def test_http_ui_auth_sessions_and_direct_chat(self):
        alice, bob = self.http["alice"], self.http["bob"]

        status, page, headers = alice.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"CO3094 Peer Collaboration", page)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        status, javascript, _ = alice.request("GET", "/static/js/app.js")
        self.assertEqual(status, 200)
        self.assertIn(b"/api/chat/send", javascript)
        self.assertIn(b"/api/uploads/chunk", javascript)
        status, stylesheet, _ = alice.request("GET", "/static/css/styles.css")
        self.assertEqual(status, 200)
        self.assertIn(b".messages", stylesheet)

        status, unauthorized, headers = alice.request("GET", "/protected")
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("WWW-Authenticate"), 'Basic realm="CO3094"')
        self.assertIn(b"401 Unauthorized", unauthorized)
        status, _wrong, _ = alice.request(
            "GET", "/protected", headers=_basic_header(password="wrong")
        )
        self.assertEqual(status, 401)
        status, protected, _ = alice.request(
            "GET", "/protected", headers=_basic_header()
        )
        self.assertEqual(status, 200)
        self.assertIn(b"Authenticated StreApRous route", protected)

        status, _state, _ = alice.request("GET", "/api/state")
        self.assertEqual(status, 401)
        status, _login, _ = alice.request("POST", "/api/login", {"peer_id": "alice"})
        self.assertEqual(status, 401)
        status, wrong_identity, _ = alice.request(
            "POST",
            "/api/login",
            {"peer_id": "bob"},
            _basic_header(),
        )
        self.assertEqual(status, 403)
        self.assertEqual(wrong_identity["reason"], "identity_mismatch")

        alice_token = self._login("alice")
        bob_token = self._login("bob")
        alice_headers = self._session(alice_token)
        bob_headers = self._session(bob_token)
        status, state, _ = alice.request("GET", "/api/state", headers=alice_headers)
        self.assertEqual(status, 200)
        self.assertEqual(state["peer_id"], "alice")
        status, bob_state, _ = bob.request("GET", "/api/state", headers=bob_headers)
        self.assertEqual(status, 200)
        self.assertEqual(bob_state["peer_id"], "bob")

        status, sent, _ = alice.request(
            "POST",
            "/api/chat/send",
            {"to": "bob", "channel": "general", "text": "hello over direct UDP"},
            alice_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(sent["type"], "CHAT_SENT")
        self.assertEqual(sent["to"], "bob")
        inbox = self.runtimes["bob"].chat.pull_inbox()["messages"]
        self.assertEqual(len(inbox), 1)
        self.assertEqual(inbox[0]["text"], "hello over direct UDP")

        status, _logout, _ = alice.request(
            "POST", "/api/logout", {}, alice_headers
        )
        self.assertEqual(status, 200)
        status, expired, _ = alice.request("GET", "/api/state", headers=alice_headers)
        self.assertEqual(status, 401)
        self.assertEqual(expired["reason"], "unauthorized")

    def test_browser_upload_is_chunked_and_file_arrives_with_matching_hash(self):
        alice = self.http["alice"]
        token = self._login("alice")
        headers = self._session(token)
        data = bytes((index * 37) % 256 for index in range(50_123))
        expected_hash = hashlib.sha256(data).hexdigest()
        status, started, _ = alice.request(
            "POST",
            "/api/uploads/start",
            {"name": "payload.bin", "size": len(data)},
            headers,
        )
        self.assertEqual(status, 201)
        upload_id = started["upload_id"]
        chunk_size = started["chunk_bytes"]
        self.assertLessEqual(chunk_size * 2, 64 * 1024)
        for seq, offset in enumerate(range(0, len(data), chunk_size)):
            chunk = data[offset : offset + chunk_size]
            status, ack, _ = alice.request(
                "POST",
                "/api/uploads/chunk",
                {
                    "upload_id": upload_id,
                    "seq": seq,
                    "data": base64.b64encode(chunk).decode("ascii"),
                },
                headers,
            )
            self.assertEqual(status, 200)
            self.assertEqual(ack["type"], "UPLOAD_CHUNK_OK")
        status, ready, _ = alice.request(
            "POST", "/api/uploads/complete", {"upload_id": upload_id}, headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(ready["sha256"], expected_hash)
        file_sockets = {
            self.file_peers["alice"].service.socket,
            self.file_peers["bob"].service.socket,
            self.relay.service.socket,
        }
        captured = []
        real_sendto = socket.socket.sendto

        def capture_file_datagram(sock, wire, address):
            if sock in file_sockets:
                captured.append((sock, bytes(wire)))
            return real_sendto(sock, wire, address)

        with patch.object(socket.socket, "sendto", new=capture_file_datagram):
            status, queued, _ = alice.request(
                "POST",
                "/api/file/send",
                {"to": "bob", "upload_id": upload_id},
                headers,
            )
            self.assertEqual(status, 202, queued)
            self.assertEqual(queued["type"], "FILE_QUEUED")
            file_id = queued["file_id"]
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                receiver = self.file_peers["bob"].files.get_transfer(file_id)
                sender = self.file_peers["alice"].files.get_transfer(file_id)
                if (
                    receiver is not None
                    and receiver["state"] == "complete"
                    and sender is not None
                    and sender["state"] == "complete"
                ):
                    break
                time.sleep(0.02)
        self.assertEqual(sender["state"], "complete", sender)
        self.assertEqual(receiver["state"], "complete", receiver)
        self.assertEqual(sender["progress"], 100.0)
        self.assertEqual(receiver["progress"], 100.0)
        destination = Path(receiver["path"])
        self.assertEqual(destination.read_bytes(), data)
        self.assertEqual(hashlib.sha256(destination.read_bytes()).hexdigest(), expected_hash)
        self.assertEqual(sender["algorithm"], "cubic")
        self.assertLessEqual(sender["in_flight_bytes"], min(sender["cwnd_bytes"], sender["rwnd_bytes"]))
        observed_types = set()
        chunk_directions = set()
        for sock, wire in captured:
            envelope = json.loads(wire)
            self.assertEqual(set(envelope), {"v", "type", "ciphertext"})
            self.assertEqual(envelope["type"], "SECURE_MESSAGE")
            self.assertNotIn(b"FILE_CHUNK", wire)
            self.assertNotIn(b"payload.bin", wire)
            context = (
                "file-down"
                if sock is self.relay.service.socket
                else "file-up"
            )
            message = self.security.open(envelope, context)
            observed_types.add(message["type"])
            if message["type"] == "FILE_CHUNK":
                chunk_directions.add(context)
        self.assertTrue(captured)
        self.assertTrue({"FILE_CHUNK", "ACK", "FILE_OK"} <= observed_types)
        self.assertEqual(chunk_directions, {"file-up", "file-down"})
        status, progress, _ = alice.request(
            "GET", "/api/file/progress", headers=headers
        )
        self.assertEqual(status, 200)
        self.assertTrue(any(item["file_id"] == file_id for item in progress["transfers"]))

    def test_browser_sessions_expire_and_are_not_process_identity(self):
        class Clock:
            now = 100.0

            def __call__(self):
                return self.now

        clock = Clock()
        from apps.collaboration_app import BrowserSessions

        sessions = BrowserSessions("alice", ttl_seconds=10, clock=clock)
        first = sessions.create()["session_token"]
        second = sessions.create()["session_token"]
        self.assertNotEqual(first, second)
        self.assertEqual(sessions.authenticate(first), "alice")
        self.assertEqual(sessions.authenticate(second), "alice")
        clock.now += 11
        self.assertIsNone(sessions.authenticate(first))
        self.assertIsNone(sessions.authenticate(second))


if __name__ == "__main__":
    unittest.main()
