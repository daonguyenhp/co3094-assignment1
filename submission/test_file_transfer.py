"""Test UDP file transfers with the packaged framework."""

import hashlib
import base64
import sys
import tempfile
import time
import unittest
import uuid
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "CO3094_streaprous")
)

# Resolve the uninstalled framework before importing its apps.
from apps.file_relay import FileRelay, UdpFileService, decode_datagram  # noqa: E402
from apps.congestion_control import (  # noqa: E402
    CongestionConfig,
    CongestionController,
)
from apps.file_transfer import (  # noqa: E402
    CHUNK_SIZE,
    MAX_FILE_SIZE,
    MAX_RECEIVER_WINDOW_BYTES,
    RECEIVER_WINDOW_BYTES,
    RECEIVER_WINDOW_CHUNKS,
    FileProtocolError,
    FileTransfer,
    packet,
    validate_message,
)


class Network:
    """Simulate virtual time and queued packet delivery."""

    def __init__(
        self,
        root,
        drop=None,
        transform=None,
        congestion_algorithm="cubic",
        receive_window_bytes=RECEIVER_WINDOW_BYTES,
        shared_capacity_bytes=None,
    ):
        """Build three peers and a relay with controlled delivery."""
        self.now = 0.0
        self.queue = deque()
        self.drop = drop or (lambda source, message: False)
        self.transform = transform or (lambda source, message: message)
        self.congestion_algorithm = congestion_algorithm
        self.receive_window_bytes = receive_window_bytes
        self.shared_capacity_bytes = shared_capacity_bytes
        self.shared_in_flight = {}
        self.shared_bottleneck_drops = 0
        self.shared_bottleneck_peak = 0
        self.trace = []
        self.addresses = {
            "alice": ("127.0.0.1", 10001),
            "bob": ("127.0.0.1", 10002),
            "eve": ("127.0.0.1", 10003),
        }
        self.relay_address = ("127.0.0.1", 10000)
        self.tokens = {"token-" + p: p for p in self.addresses}
        self.relay = FileRelay(
            self.authenticate,
            self.addresses.get,
            self.relay_send,
            clock=lambda: self.now,
        )
        self.clients = {
            p: FileTransfer(
                p,
                lambda m, p=p: self.client_send(p, m),
                root / p,
                self.relay_address,
                clock=lambda: self.now,
                congestion_algorithm=congestion_algorithm,
                receive_window_bytes=receive_window_bytes,
            )
            for p in self.addresses
        }

    def authenticate(self, token, address):
        """Match a fixture token to its registered endpoint."""
        peer = self.tokens.get(token)
        return peer if self.addresses.get(peer) == address else None

    def enqueue(self, source, target, message, address):
        """Record a packet and apply loss or mutation rules."""
        message = dict(message)
        self.trace.append((source, target, message))
        if self.drop(source, message):
            return
        if (
            self.shared_capacity_bytes is not None
            and source in {"alice", "eve"}
            and message.get("type") == "FILE_CHUNK"
        ):
            key = (message["file_id"], message["seq"])
            if key not in self.shared_in_flight:
                chunk_size = len(base64.b64decode(message["data"], validate=True))
                current = sum(self.shared_in_flight.values())
                if current + chunk_size > self.shared_capacity_bytes:
                    self.shared_bottleneck_drops += 1
                    return
                self.shared_in_flight[key] = chunk_size
                self.shared_bottleneck_peak = max(
                    self.shared_bottleneck_peak,
                    sum(self.shared_in_flight.values()),
                )
        self.queue.append(
            (target, self.transform(source, message), address)
        )

    def client_send(self, peer, message):
        """Queue an authenticated client datagram for the relay."""
        self.enqueue(
            peer,
            "relay",
            dict(message, token="token-" + peer),
            self.addresses[peer],
        )

    def relay_send(self, peer, message):
        """Queue a relay datagram for the selected peer."""
        self.enqueue("relay", peer, message, self.relay_address)

    def drain(self):
        """Deliver all queued messages and their immediate replies."""
        while self.queue:
            target, message, address = self.queue.popleft()
            if (
                self.shared_capacity_bytes is not None
                and target in {"alice", "eve"}
                and message.get("type") == "ACK"
            ):
                self.shared_in_flight.pop(
                    (message["file_id"], message["seq"]), None
                )
            handler = self.relay if target == "relay" else self.clients[target]
            handler.handle_message(message, address)

    def step(self, delta=0.1):
        """Advance time, run timers, and drain the packet queue."""
        self.now += delta
        for client in self.clients.values():
            client.tick()
        self.relay.tick()
        self.drain()

    def finish(self, file_id, limit=3000, delta=0.1):
        """Advance time until the sender terminates or fail the test."""
        for _ in range(limit):
            self.step(delta)
            status = self.clients["alice"].get_transfer(file_id)
            if status["state"] in {"complete", "failed"}:
                return status
        raise AssertionError("transfer did not terminate")

    def close(self):
        """Close all fixture peers and the relay."""
        for client in self.clients.values():
            client.close()
        self.relay.close()


class FileTests(unittest.TestCase):
    """Verify reliability, validation, bounds, and safe storage."""

    def setUp(self):
        """Create an isolated download root and virtual network."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.net = Network(self.root)
        self.addCleanup(self.net.close)

    def start(self, data=b"hello", name="source.bin"):
        """Queue a fixture file from Alice to Bob."""
        path = self.root / name
        path.write_bytes(data)
        return self.net.clients["alice"].send_file("bob", path)

    def assert_received(self, file_id, data):
        """Assert delivery, exact bytes, hash, and temporary cleanup."""
        status = self.net.finish(file_id)
        self.assertEqual(status["state"], "complete", status)
        self.assertEqual(status["bytes_acked"], len(data))
        received = self.net.clients["bob"].get_transfer(file_id)
        self.assertEqual(received["state"], "complete")
        output = Path(received["path"]).read_bytes()
        self.assertEqual(output, data)
        self.assertEqual(
            hashlib.sha256(output).hexdigest(),
            hashlib.sha256(data).hexdigest(),
        )
        self.assertFalse(list((self.root / "bob").rglob("*.part")))

    def test_sizes_text_binary_and_maximum(self):
        """Preserve text, binary, empty, boundary, and maximum files."""
        for index, data in enumerate(
            (
                b"",
                b"x",
                b"a" * 512,
                b"b" * 513,
                "Tiếng Việt\n".encode(),
                bytes(range(256)) * 8,
                b"z" * MAX_FILE_SIZE,
            )
        ):
            with self.subTest(size=len(data)):
                file_id = self.start(data, "sample%d.bin" % index)
                self.assert_received(file_id, data)
                self.net.step(31)

    def test_all_loss_stages_on_both_hops(self):
        """Recover a lost message at each protocol stage and hop."""
        for source in ("alice", "bob", "relay"):
            types = (
                ("FILE_START", "FILE_CHUNK", "FILE_END")
                if source == "alice"
                else (
                    ("FILE_READY", "ACK", "FILE_OK")
                    if source == "bob"
                    else (
                        "FILE_START",
                        "FILE_READY",
                        "FILE_CHUNK",
                        "ACK",
                        "FILE_END",
                        "FILE_OK",
                    )
                )
            )
            for kind in types:
                with self.subTest(source=source, kind=kind):
                    dropped = []

                    def drop(s, m):
                        """Drop the first matching message."""
                        if s == source and m["type"] == kind and not dropped:
                            dropped.append(True)
                            return True
                        return False

                    self.net.drop = drop
                    file_id = self.start(bytes(range(256)) * 7)
                    self.assert_received(file_id, bytes(range(256)) * 7)
                    self.assertTrue(dropped)
                    self.net.step(31)

    def test_reorder_duplicate_and_window(self):
        """Reassemble reordered chunks without duplicate output."""
        file_id = self.start(b"a" * 4096)
        self.net.drain()
        self.net.clients["alice"].tick()
        self.assertEqual(len(self.net.queue), 1)
        self.net.drain()
        self.net.clients["alice"].tick()
        chunks = list(self.net.queue)
        self.assertEqual(len(chunks), 2)
        self.net.queue = deque(reversed(chunks + chunks))
        self.net.drain()
        self.assert_received(file_id, b"a" * 4096)
        self.assertEqual(len(list((self.root / "bob").rglob("source.bin"))), 1)

    def test_cwnd_and_static_rwnd_bound_inflight_when_ack_is_missing(self):
        """Respect byte cwnd and the explicitly static receiver credit."""
        self.net.drop = lambda source, message: message["type"] == "ACK"
        file_id = self.start(b"x" * 8192)
        for _ in range(20):
            self.net.step()
            transfer = self.net.clients["alice"]._transfers[file_id]
            in_flight = self.net.clients["alice"]._in_flight_bytes(transfer)
            self.assertLessEqual(
                in_flight,
                min(transfer.controller.cwnd_bytes, transfer.rwnd_bytes),
            )
            self.assertLessEqual(in_flight, RECEIVER_WINDOW_BYTES)
        self.net.drop = lambda source, message: False
        self.assert_received(file_id, b"x" * 8192)

    def test_static_receiver_credit_is_advertised_and_validated(self):
        """Advertise the configured static byte credit in READY and ACK."""
        path = self.root / "static-credit.bin"
        path.write_bytes(b"x" * (CHUNK_SIZE * 6))
        file_id = self.net.clients["alice"].send_file("bob", path)
        self.net.drain()
        sender = self.net.clients["alice"]._transfers[file_id]
        receiver = self.net.clients["bob"]
        self.assertEqual(sender.rwnd_bytes, RECEIVER_WINDOW_BYTES)
        self.assertEqual(
            receiver.receive_window_bytes,
            CHUNK_SIZE * RECEIVER_WINDOW_CHUNKS,
        )
        self.net.clients["alice"].tick()
        self.net.drain()
        self.assertEqual(sender.rwnd_bytes, RECEIVER_WINDOW_BYTES)
        self.assert_received(file_id, path.read_bytes())

        with self.assertRaises(FileProtocolError):
            validate_message(packet("ACK", file_id, seq=0))
        with self.assertRaises(FileProtocolError):
            validate_message(
                packet(
                    "ACK",
                    file_id,
                    seq=0,
                    rwnd=MAX_RECEIVER_WINDOW_BYTES + 1,
                )
            )

    def test_outgoing_transfers_have_independent_controllers(self):
        """Each simultaneous file owns separate Reno/CUBIC state."""
        first_path = self.root / "first.bin"
        second_path = self.root / "second.bin"
        first_path.write_bytes(b"a" * 1024)
        second_path.write_bytes(b"b" * 1024)
        first_id = self.net.clients["alice"].send_file("bob", first_path)
        second_id = self.net.clients["alice"].send_file("bob", second_path)
        first = self.net.clients["alice"]._transfers[first_id]
        second = self.net.clients["alice"]._transfers[second_id]
        self.assertEqual(first.controller.algorithm, "cubic")
        self.assertEqual(second.controller.algorithm, "cubic")
        self.assertIsNot(first.controller, second.controller)

    def test_cubic_reno_friendly_alpha_uses_rfc_recommended_switch(self):
        """Use alpha=3(1-beta)/(1+beta), then 1 after W_est reaches prior cwnd."""
        controller = CongestionController(
            "cubic",
            config=CongestionConfig(
                mss=CHUNK_SIZE,
                initial_cwnd_segments=10,
                initial_ssthresh_segments=10,
            ),
        )
        controller.on_loss(100, flight_size_bytes=10 * CHUNK_SIZE, now=0.0)
        now = 0.1
        for _ in range(1000):
            if controller.snapshot()["reno_estimate_segments"] >= 10.0:
                break
            controller.on_ack(CHUNK_SIZE, rtt_seconds=0.1, now=now)
            now += 0.1
        else:
            self.fail("Reno-friendly estimate did not reach cwnd_prior")

        before = controller.snapshot()["reno_estimate_segments"]
        cwnd_segments = controller.cwnd_bytes / CHUNK_SIZE
        controller.on_ack(CHUNK_SIZE, rtt_seconds=0.1, now=now)
        after = controller.snapshot()["reno_estimate_segments"]
        self.assertAlmostEqual(after - before, 1.0 / cwnd_segments, places=9)

    def test_duplicate_ack_does_not_increase_cwnd(self):
        """Only an ACK for a currently pending chunk advances cwnd."""
        file_id = self.start(b"a" * 2048)
        self.net.drain()
        sender = self.net.clients["alice"]
        sender.tick()
        self.net.drain()
        transfer = sender._transfers[file_id]
        after_new_ack = transfer.controller.cwnd_bytes
        duplicate = dict(
            packet("ACK", file_id, seq=0, rwnd=RECEIVER_WINDOW_BYTES),
            **{"from": "bob"},
        )
        sender.handle_message(duplicate, self.net.relay_address)
        self.assertEqual(transfer.controller.cwnd_bytes, after_new_ack)

    def test_rto_uses_new_ack_sample_and_karn_skips_retransmitted_sample(self):
        """Smooth a first-send RTT and do not sample an ACK after retry."""
        first_id = self.start(b"first")
        self.net.drain()
        sender = self.net.clients["alice"]
        sender.tick()
        self.net.now = 0.1
        self.net.drain()
        first = sender._transfers[first_id]
        self.assertAlmostEqual(first.srtt, 0.1)
        self.assertAlmostEqual(first.rto, 0.3)
        sender.tick()
        self.net.drain()
        self.assertEqual(sender.get_transfer(first_id)["state"], "complete")

        second_id = self.start(b"lost-ack")
        self.net.drop = lambda source, message: message["type"] == "ACK"
        self.net.drain()
        sender.tick()
        self.net.drain()
        second = sender._transfers[second_id]
        self.assertIsNone(second.srtt)
        self.net.now += second.rto
        sender.tick()
        self.assertEqual(second.retransmissions, 1)
        backed_off_rto = second.rto
        self.net.drop = lambda source, message: False
        self.net.drain()
        self.assertIsNone(second.srtt)
        self.assertEqual(second.rto, backed_off_rto)

    def test_multiple_timeouts_reduce_once_per_recovery_round(self):
        """Several lost chunks in one flight cause one congestion response."""
        file_id = self.start(b"z" * (CHUNK_SIZE * 12))
        self.net.drain()
        sender = self.net.clients["alice"]
        sender.tick()
        self.net.drain()
        sender.tick()
        self.assertEqual(set(sender._transfers[file_id].pending), {1, 2})
        self.net.drop = lambda source, message: (
            source == "relay"
            and message["type"] == "ACK"
            and message["seq"] in {1, 2}
        )
        self.net.drain()
        transfer = sender._transfers[file_id]
        before_events = transfer.controller.snapshot()["event_count"]
        self.net.now += transfer.rto
        sender.tick()
        after_events = transfer.controller.snapshot()["event_count"]
        self.assertEqual(after_events - before_events, 1)
        self.assertEqual(transfer.retransmissions, 2)
        self.net.drop = lambda source, message: False
        self.assert_received(file_id, b"z" * (CHUNK_SIZE * 12))

    def test_reno_and_cubic_same_binary_and_loss_profile(self):
        """Compare algorithms with the same deterministic data and loss profile."""
        data = bytes((index * 37) % 256 for index in range(CHUNK_SIZE * 128 + 73))
        outcomes = {}
        for algorithm in ("reno", "cubic"):
            with self.subTest(algorithm=algorithm), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                dropped = set()

                def same_loss_profile(source, message):
                    key = (source, message["type"], message.get("seq"))
                    should_drop = (
                        source == "alice"
                        and message["type"] == "FILE_CHUNK"
                        and message.get("seq") in {32, 33, 34, 35}
                    ) or (
                        source == "relay"
                        and message["type"] == "ACK"
                        and message.get("seq") == 50
                    )
                    if should_drop and key not in dropped:
                        dropped.add(key)
                        return True
                    return False

                network = Network(
                    root,
                    drop=same_loss_profile,
                    congestion_algorithm=algorithm,
                )
                try:
                    source = root / "profile.bin"
                    source.write_bytes(data)
                    file_id = network.clients["alice"].send_file("bob", source)
                    sender = network.clients["alice"]
                    controller = sender._transfers[file_id].controller
                    loss_responses = []
                    original_on_loss = controller.on_loss

                    def record_loss(recovery_end, **metrics):
                        applied = original_on_loss(recovery_end, **metrics)
                        if applied:
                            loss_responses.append(
                                (
                                    metrics["flight_size_bytes"],
                                    controller.ssthresh_bytes,
                                )
                            )
                        return applied

                    controller.on_loss = record_loss
                    status = network.finish(file_id, limit=30000, delta=0.01)
                    received = network.clients["bob"].get_transfer(file_id)
                    output = Path(received["path"]).read_bytes()
                    self.assertEqual(status["state"], "complete", status)
                    self.assertEqual(output, data)
                    self.assertEqual(
                        hashlib.sha256(output).hexdigest(),
                        hashlib.sha256(data).hexdigest(),
                    )
                    self.assertEqual(len(dropped), 5)
                    self.assertGreaterEqual(status["retransmissions"], 5)
                    self.assertTrue(loss_responses)
                    outcomes[algorithm] = (status, loss_responses)
                finally:
                    network.close()

        reno, reno_losses = outcomes["reno"]
        cubic, cubic_losses = outcomes["cubic"]
        self.assertEqual(reno["bytes_acked"], len(data))
        self.assertEqual(cubic["bytes_acked"], len(data))
        self.assertEqual(reno_losses[0][0], cubic_losses[0][0])
        self.assertAlmostEqual(
            cubic_losses[0][1],
            max(2 * CHUNK_SIZE, cubic_losses[0][0] * 0.7),
        )
        self.assertAlmostEqual(
            reno_losses[0][1],
            max(2 * CHUNK_SIZE, reno_losses[0][0] * 0.5),
        )
        for algorithm, (status, losses) in outcomes.items():
            print(
                "SIMULATED %s bytes=%d duration_s=%.3f throughput_Bps=%.1f "
                "retransmissions=%d cwnd_B=%.1f first_flight_B=%d first_ssthresh_B=%.1f"
                % (
                    algorithm,
                    status["bytes_acked"],
                    status["elapsed_seconds"],
                    status["throughput_bytes_per_second"] or 0.0,
                    status["retransmissions"],
                    status["cwnd_bytes"],
                    losses[0][0],
                    losses[0][1],
                )
            )

    def test_reno_and_cubic_flows_share_a_bounded_virtual_bottleneck(self):
        """Two independent controllers share one byte-limited loss point."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            network = Network(root, shared_capacity_bytes=1024)
            network.clients["alice"].congestion_algorithm = "reno"
            network.clients["eve"].congestion_algorithm = "cubic"
            alice_data = bytes((index * 17) % 256 for index in range(8192))
            eve_data = bytes((index * 29 + 7) % 256 for index in range(8192))
            alice_path = root / "alice-source.bin"
            eve_path = root / "eve-source.bin"
            alice_path.write_bytes(alice_data)
            eve_path.write_bytes(eve_data)
            alice_id = network.clients["alice"].send_file("bob", alice_path)
            eve_id = network.clients["eve"].send_file("bob", eve_path)

            try:
                for _ in range(2000):
                    network.step(0.05)
                    alice_status = network.clients["alice"].get_transfer(alice_id)
                    eve_status = network.clients["eve"].get_transfer(eve_id)
                    if (
                        alice_status["state"] in {"complete", "failed"}
                        and eve_status["state"] in {"complete", "failed"}
                    ):
                        break

                self.assertEqual(alice_status["state"], "complete", alice_status)
                self.assertEqual(eve_status["state"], "complete", eve_status)
                self.assertGreater(network.shared_bottleneck_drops, 0)
                self.assertLessEqual(
                    network.shared_bottleneck_peak,
                    network.shared_capacity_bytes,
                )
                self.assertGreater(
                    alice_status["retransmissions"]
                    + eve_status["retransmissions"],
                    0,
                )
                for file_id, expected in (
                    (alice_id, alice_data),
                    (eve_id, eve_data),
                ):
                    received = network.clients["bob"].get_transfer(file_id)
                    output = Path(received["path"]).read_bytes()
                    self.assertEqual(
                        hashlib.sha256(output).digest(),
                        hashlib.sha256(expected).digest(),
                    )
                print(
                    "SIMULATED_SHARED_BOTTLENECK "
                    f"capacity_B={network.shared_capacity_bytes} "
                    f"drops={network.shared_bottleneck_drops} "
                    f"reno_retrans={alice_status['retransmissions']} "
                    f"cubic_retrans={eve_status['retransmissions']} "
                    f"reno_rate_Bps={alice_status['throughput_bytes_per_second']:.1f} "
                    f"cubic_rate_Bps={eve_status['throughput_bytes_per_second']:.1f}"
                )
            finally:
                network.close()

    def test_duplicate_start_and_end_are_idempotent(self):
        """Handle repeated control messages without rewriting output."""
        file_id = self.start()
        self.net.queue.append(self.net.queue[0])
        self.net.drain()
        self.assert_received(file_id, b"hello")
        before = (
            Path(self.net.clients["bob"].get_transfer(file_id)["path"])
            .stat()
            .st_mtime_ns
        )
        self.net.client_send("alice", packet("FILE_END", file_id))
        self.net.drain()
        after = (
            Path(self.net.clients["bob"].get_transfer(file_id)["path"])
            .stat()
            .st_mtime_ns
        )
        self.assertEqual(before, after)
        self.assertEqual(
            self.net.clients["alice"].get_transfer(file_id)["state"],
            "complete",
        )

    def test_temp_filename_can_be_received(self):
        """Receive a basename matching the default temporary name."""
        file_id = self.start(b"safe", "payload.part")
        self.assertEqual(self.net.finish(file_id)["state"], "complete")
        self.assertEqual(
            Path(
                self.net.clients["bob"].get_transfer(file_id)["path"]
            ).read_bytes(),
            b"safe",
        )

    def test_retry_exhaustion_cleans_receiver(self):
        """Stop after bounded retries and remove partial data."""
        self.net.drop = lambda s, m: m["type"] == "FILE_CHUNK"
        file_id = self.start(b"hello")
        status = self.net.finish(file_id)
        self.assertEqual(status["reason"], "retry_exhausted")
        self.assertEqual(
            self.net.clients["bob"].get_transfer(file_id)["state"], "failed"
        )
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_fake_ack_wrong_address_and_peer_ignored(self):
        """Ignore ACKs from an unexpected address or participant."""
        file_id = self.start()
        self.net.drain()
        sender = self.net.clients["alice"]
        ack = dict(packet("ACK", file_id, seq=0), **{"from": "bob"})
        sender.handle_message(ack, ("127.0.0.1", 1))
        ack["from"] = "eve"
        sender.handle_message(ack, self.net.relay_address)
        self.assertEqual(sender.get_transfer(file_id)["bytes_acked"], 0)
        self.net.relay.handle_message(
            dict(ack, token="token-eve"), self.net.addresses["eve"]
        )
        self.assert_received(file_id, b"hello")

    def test_relay_never_leaks_tokens_or_trusts_from(self):
        """Strip credentials and authenticate sender identity."""
        file_id = self.start()
        target, message, address = self.net.queue[0]
        message["from"], message["secret"] = "eve", "hidden"
        self.net.drain()
        outgoing = [m for s, _, m in self.net.trace if s == "relay"]
        self.assertEqual(outgoing[0]["from"], "alice")
        self.assertTrue(
            all("token" not in m and "secret" not in m for m in outgoing)
        )
        self.assert_received(file_id, b"hello")

    def test_authentication_rejects_wrong_endpoint_and_token(self):
        """Reject invalid tokens and mismatched endpoints."""
        file_id = self.start()
        _, message, address = self.net.queue.popleft()
        self.net.relay.handle_message(message, ("127.0.0.1", 9))
        self.net.relay.handle_message(dict(message, token="wrong"), address)
        self.assertFalse(self.net.relay._routes)
        self.assertIsNone(self.net.clients["bob"].get_transfer(file_id))

    def test_metadata_conflict_and_hash_failure(self):
        """Reject conflicting metadata and corrupted content."""
        file_id = self.start()
        self.net.drain()
        start = next(
            m
            for s, _, m in self.net.trace
            if s == "relay" and m["type"] == "FILE_START"
        )
        receiver = self.net.clients["bob"]
        receiver.handle_message(
            dict(start, sha256="0" * 64), self.net.relay_address
        )
        self.assertEqual(self.net.queue[-1][1]["reason"], "metadata_conflict")
        self.net.queue.clear()

        def transform(s, message):
            """Replace a chunk with equal-length corrupt bytes."""
            if s == "alice" and message["type"] == "FILE_CHUNK":
                message["data"] = "d29ybGQ="
            return message

        self.net.transform = transform
        self.assertEqual(self.net.finish(file_id)["reason"], "hash_mismatch")
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_invalid_inputs(self):
        """Reject unsafe names, metadata, sequences, and datagrams."""
        original = packet(
            "FILE_START",
            str(uuid.uuid4()),
            to="bob",
            name="ok.txt",
            size=1,
            total_chunks=1,
            sha256=hashlib.sha256(b"x").hexdigest(),
        )
        for changes in (
            {"name": "../bad"},
            {"name": "a\\bad"},
            {"name": "CON.txt"},
            {"name": "/tmp/bad"},
            {"name": "bad."},
            {"name": "a\x00"},
            {"name": ".."},
            {"size": True},
            {"size": MAX_FILE_SIZE + 1},
            {"total_chunks": 2},
            {"sha256": "bad"},
            {"file_id": "bad"},
        ):
            with self.subTest(changes=changes), self.assertRaises(
                FileProtocolError
            ):
                validate_message(dict(original, **changes))
        for data in ("***", "", "eA==\n", "a" * 1000):
            with self.assertRaises(FileProtocolError):
                validate_message(
                    packet("FILE_CHUNK", original["file_id"], seq=0, data=data)
                )
        for seq in (-1, True, 10240):
            with self.assertRaises(FileProtocolError):
                validate_message(packet("ACK", original["file_id"], seq=seq))
        for data in (b"{}", b"[1]", b"x", b"x" * 4097, b'[{"v":1}]', b"\xff"):
            with self.assertRaises(FileProtocolError):
                decode_datagram(data)

    def test_chunk_outside_file_rejected(self):
        """Reject a chunk outside the declared file bounds."""
        file_id = self.start()
        self.net.drain()
        receiver = self.net.clients["bob"]
        receiver.handle_message(
            dict(
                packet("FILE_CHUNK", file_id, seq=1, data="eA=="),
                **{"from": "alice"}
            ),
            self.net.relay_address,
        )
        self.assertEqual(
            receiver.get_transfer(file_id)["reason"], "invalid_chunk"
        )
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_receiver_idle_shutdown_and_io_error_cleanup(self):
        """Clean partial files after timeout, I/O error, or shutdown."""
        file_id = self.start()
        self.net.drain()
        self.net.now = 31
        self.net.clients["bob"].tick()
        self.assertEqual(
            self.net.clients["bob"].get_transfer(file_id)["reason"],
            "idle_timeout",
        )
        self.assertFalse(list((self.root / "bob").rglob("*")))
        self.net.queue.clear()
        file_id = self.start()
        self.net.drain()
        with patch(
            "apps.file_transfer.os.link", side_effect=OSError("disk error")
        ):
            self.assertEqual(self.net.finish(file_id)["reason"], "io_error")
        self.assertFalse(list((self.root / "bob").rglob("*")))
        file_id = self.start()
        self.net.drain()
        self.net.clients["bob"].close()
        self.assertEqual(
            self.net.clients["bob"].get_transfer(file_id)["reason"], "shutdown"
        )
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_no_overwrite_existing_directory_or_destination(self):
        """Preserve existing directories and destination files."""
        file_id = self.start()
        destination = self.root / "bob" / file_id
        destination.mkdir(parents=True)
        sentinel = destination / "source.bin"
        sentinel.write_bytes(b"keep")
        self.assertEqual(self.net.finish(file_id)["reason"], "io_error")
        self.assertEqual(sentinel.read_bytes(), b"keep")
        file_id = self.start()
        self.net.drain()
        sentinel = self.root / "bob" / file_id / "source.bin"
        sentinel.write_bytes(b"keep")
        self.assertEqual(self.net.finish(file_id)["reason"], "io_error")
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_capacity_and_oversize(self):
        """Enforce active transfer and source file size limits."""
        for _ in range(4):
            self.start()
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.start()
        self.net.drain()
        self.assertEqual(len(self.net.relay._routes), 4)
        path = self.root / "big.bin"
        path.write_bytes(b"x" * (MAX_FILE_SIZE + 1))
        with self.assertRaisesRegex(ValueError, "file_too_large"):
            self.net.clients["eve"].send_file("bob", path)

    def test_receiver_capacity_and_write_failure(self):
        """Reject excess work and clean up after disk write failure."""
        receiver = self.net.clients["bob"]
        for _ in range(5):
            file_id = str(uuid.uuid4())
            message = packet(
                "FILE_START",
                file_id,
                to="bob",
                name="safe.txt",
                size=1,
                total_chunks=1,
                sha256=hashlib.sha256(b"x").hexdigest(),
                **{"from": "alice"}
            )
            receiver.handle_message(message, self.net.relay_address)
        self.assertIsNone(receiver.get_transfer(file_id))
        self.assertEqual(self.net.queue[-1][1]["reason"], "busy")
        receiver.close()
        self.net.clients["bob"] = FileTransfer(
            "bob",
            lambda m: self.net.client_send("bob", m),
            self.root / "bob",
            self.net.relay_address,
            clock=lambda: self.net.now,
        )
        self.net.queue.clear()
        file_id = self.start()
        self.net.drain()
        receiver = self.net.clients["bob"]
        transfer = receiver._transfers[file_id]
        stream = transfer.stream
        with patch.object(transfer, "stream", wraps=stream) as broken:
            broken.write.side_effect = OSError("disk full")
            self.assertEqual(self.net.finish(file_id)["reason"], "io_error")
        transfer.stream = None
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_disconnect_does_not_block_other_peer(self):
        """Complete another transfer after a recipient disconnects."""
        file_id = self.start()
        self.net.addresses.pop("bob")
        self.assertEqual(
            self.net.finish(file_id)["reason"], "recipient_unavailable"
        )
        path = self.root / "other.bin"
        path.write_bytes(b"other")
        other = self.net.clients["alice"].send_file("eve", path)
        self.assertEqual(self.net.finish(other)["state"], "complete")

    def test_cached_completion_expires(self):
        """Expire terminal status and relay routes after retention."""
        file_id = self.start()
        self.assert_received(file_id, b"hello")
        self.net.step(31)
        self.assertIsNone(self.net.clients["alice"].get_transfer(file_id))
        self.assertIsNone(self.net.clients["bob"].get_transfer(file_id))
        self.assertNotIn(file_id, self.net.relay._routes)

    def test_conflicting_duplicate_chunk_and_early_end(self):
        """Reject conflicting retries and premature completion."""
        file_id = self.start(b"hello")
        self.net.drain()
        receiver = self.net.clients["bob"]
        for data in ("aGVsbG8=", "d29ybGQ="):
            receiver.handle_message(
                dict(
                    packet("FILE_CHUNK", file_id, seq=0, data=data),
                    **{"from": "alice"}
                ),
                self.net.relay_address,
            )
        self.assertEqual(
            receiver.get_transfer(file_id)["reason"], "chunk_conflict"
        )
        self.net.drain()
        file_id = self.start()
        self.net.drain()
        receiver.handle_message(
            dict(packet("FILE_END", file_id), **{"from": "alice"}),
            self.net.relay_address,
        )
        self.assertEqual(
            receiver.get_transfer(file_id)["reason"], "incomplete_file"
        )
        self.assertFalse(list((self.root / "bob").rglob("*")))

    def test_persistent_ok_loss_never_reports_sender_success(self):
        """Fail the sender if every final confirmation is lost."""
        self.net.drop = lambda source, message: message["type"] == "FILE_OK"
        file_id = self.start()
        self.assertEqual(self.net.finish(file_id)["reason"], "retry_exhausted")
        self.assertEqual(
            self.net.clients["bob"].get_transfer(file_id)["state"], "complete"
        )

    def test_publication_cleanup_failure_removes_published_file(self):
        """Remove published output if temporary-file cleanup fails."""
        file_id = self.start()
        self.net.drain()
        original_unlink = Path.unlink
        attempts = []

        def fail_once(path, *args, **kwargs):
            """Fail the first attempt to unlink temporary data."""
            if path.name == "payload.part" and not attempts:
                attempts.append(True)
                raise OSError("temporary cleanup failure")
            return original_unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", fail_once):
            self.assertEqual(self.net.finish(file_id)["reason"], "io_error")
        self.assertFalse(list((self.root / "bob").rglob("*")))


class SocketTests(unittest.TestCase):
    """Exercise production UDP services with real loopback sockets."""

    def test_real_udp_loopback_and_lifecycle(self):
        """Transfer text and binary files and verify shutdown."""
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            relay_service = UdpFileService(("127.0.0.1", 0))
            stack.callback(relay_service.close)
            services = {
                p: UdpFileService(("127.0.0.1", 0)) for p in ("alice", "bob")
            }
            for service in services.values():
                stack.callback(service.close)
            endpoints = {p: s.address for p, s in services.items()}
            print(
                "UDP localhost endpoints: relay=%s peers=%s"
                % (relay_service.address, endpoints)
            )

            def authenticate(token, address):
                """Resolve a session at its registered endpoint."""
                peer = {"alice-token": "alice", "bob-token": "bob"}.get(token)
                return peer if endpoints.get(peer) == address else None

            relay = FileRelay(
                authenticate,
                endpoints.get,
                lambda p, m: relay_service.send(endpoints[p], m),
            )
            relay_service.attach(relay)
            clients = {}
            for peer, service in services.items():

                def send(message, peer=peer, service=service):
                    """Send an authenticated fixture packet."""
                    service.send(
                        relay_service.address,
                        dict(message, token=peer + "-token"),
                    )

                clients[peer] = FileTransfer(
                    peer,
                    send,
                    root / peer,
                    relay_service.address,
                    retry_timeout=0.05,
                )
                service.attach(clients[peer])
            relay_service.start()
            for service in services.values():
                service.start()
            # Malformed datagrams must not terminate the worker.
            services["alice"].socket.sendto(b"not-json", relay_service.address)
            for name, data in (
                ("text.txt", "Xin chào\n".encode()),
                ("binary.bin", bytes(range(256)) * 32),
            ):
                path = root / name
                path.write_bytes(data)
                file_id = clients["alice"].send_file("bob", path)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    status = clients["alice"].get_transfer(file_id)
                    if status["state"] in {"complete", "failed"}:
                        break
                    time.sleep(0.01)
                self.assertEqual(status["state"], "complete", status)
                received = clients["bob"].get_transfer(file_id)
                self.assertEqual(Path(received["path"]).read_bytes(), data)
                stats = clients["alice"].get_transfer(file_id)
                print(
                    "UDP localhost %s: algorithm=%s bytes=%d sha256=%s "
                    "duration_s=%.6f throughput_Bps=%.1f retransmissions=%d "
                    "final_cwnd_B=%.1f srtt_s=%s rto_s=%.6f"
                    % (
                        name,
                        stats["algorithm"],
                        len(data),
                        hashlib.sha256(data).hexdigest(),
                        stats["elapsed_seconds"],
                        stats["throughput_bytes_per_second"] or 0.0,
                        stats["retransmissions"],
                        stats["cwnd_bytes"],
                        stats["rtt_seconds"],
                        stats["rto_seconds"],
                    )
                )
            for service in (relay_service, *services.values()):
                service.close()
                self.assertFalse(service._thread.is_alive())
                self.assertIsNone(service.error)


if __name__ == "__main__":
    unittest.main()
