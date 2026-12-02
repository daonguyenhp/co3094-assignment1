"""Payload encryption, context binding and encrypted UDP transport tests."""

import json
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "CO3094_streaprous"))

from apps.file_relay import UdpFileService  # noqa: E402
from apps.p2p_chat import ChatService  # noqa: E402
from apps.security import PayloadSecurity, SecurityError  # noqa: E402


class PayloadSecurityTests(unittest.TestCase):
    def setUp(self):
        self.key = Fernet.generate_key()
        self.security = PayloadSecurity(self.key)
        self.other = PayloadSecurity(Fernet.generate_key())

    def test_authenticated_payload_round_trip_is_bound_to_context(self):
        message = {"type": "CHAT_DIRECT", "text": "secret"}
        envelope = self.security.seal(message, "chat:bob")
        self.assertEqual(self.security.open(envelope, "chat:bob"), message)
        for security, context, invalid in (
            (self.other, "chat:bob", envelope),
            (self.security, "chat:alice", envelope),
            (self.security, "chat:bob", message),
        ):
            with self.assertRaises(SecurityError):
                security.open(invalid, context)

    def test_tamper_wrong_key_expiry_and_malformed_envelopes_fail(self):
        envelope = self.security.seal({"type": "FILE_CHUNK", "seq": 2}, "file-up")
        corrupted = dict(envelope)
        token = corrupted["ciphertext"]
        corrupted["ciphertext"] = token[:-1] + ("A" if token[-1] != "A" else "B")
        for invalid in (
            corrupted,
            dict(envelope, extra="field"),
            dict(envelope, v=True),
            dict(envelope, type="PLAINTEXT"),
        ):
            with self.assertRaises(SecurityError):
                self.security.open(invalid, "file-up")
        with self.assertRaises(SecurityError):
            self.other.open(envelope, "file-up")
        with patch("cryptography.fernet.time.time", return_value=1_000_000):
            expired = self.security.seal({"text": "old"}, "chat:bob")
        with patch("cryptography.fernet.time.time", return_value=1_000_061):
            with self.assertRaises(SecurityError):
                self.security.open(expired, "chat:bob")

    def test_udp_service_rejects_plaintext_wrong_context_and_tampering(self):
        security = self.security

        class Recorder:
            def __init__(self):
                self.messages = []
                self.event = threading.Event()

            @staticmethod
            def decode_datagram(data):
                message = json.loads(data)
                if not isinstance(message, dict):
                    raise ValueError("invalid")
                return message

            def handle_message(self, message, address):
                self.messages.append((message, address))
                self.event.set()

            def tick(self):
                pass

            def close(self):
                pass

        recorder = Recorder()
        service = UdpFileService(
            ("127.0.0.1", 0),
            security=security,
            outbound_context="file-up",
            inbound_context="file-up",
        )
        service.attach(recorder)
        service.start()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sender.close)
        self.addCleanup(service.close)
        plaintext = json.dumps({"v": 1, "type": "FILE_CHUNK"}).encode()
        wrong_context = json.dumps(
            security.seal({"v": 1, "type": "FILE_CHUNK"}, "file-down")
        ).encode()
        valid = security.seal({"v": 1, "type": "FILE_CHUNK", "seq": 0}, "file-up")
        tampered = dict(valid)
        token = tampered["ciphertext"]
        tampered["ciphertext"] = token[:-1] + ("A" if token[-1] != "A" else "B")
        for wire in (
            plaintext,
            wrong_context,
            json.dumps(tampered).encode(),
        ):
            sender.sendto(wire, service.address)
        time.sleep(0.05)
        self.assertEqual(recorder.messages, [])
        sender.sendto(json.dumps(valid).encode(), service.address)
        self.assertTrue(recorder.event.wait(1))
        self.assertEqual(recorder.messages[0][0]["seq"], 0)

    def test_chat_service_has_no_plaintext_fallback(self):
        security = self.security
        peer = ChatService(peer_id="bob", security=security)
        inner = {
            "v": 1,
            "type": "CHAT_DIRECT",
            "from": "alice",
            "to": "bob",
            "channel": "general",
            "msg_id": "message-1",
            "text": "secret",
        }
        encrypted = security.seal(inner, "chat:bob")
        self.assertEqual(
            peer.receive_message(
                encrypted,
                expected_from="alice",
                expected_to="bob",
                expected_msg_id="message-1",
                expected_channel="general",
                expected_kind="direct",
            )["type"],
            "CHAT_DELIVERED",
        )
        self.assertEqual(
            peer.receive_message(
                inner,
                expected_from="alice",
                expected_to="bob",
                expected_msg_id="message-2",
                expected_channel="general",
                expected_kind="direct",
            )["reason"],
            "invalid_envelope",
        )
        self.assertEqual(len(peer.pull_inbox()["messages"]), 1)


if __name__ == "__main__":
    unittest.main()
