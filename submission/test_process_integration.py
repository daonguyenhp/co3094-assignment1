"""Two independent peer processes, local StreApRous HTTP, and real UDP."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # optional on CI runners; exercised in the local acceptance run
    sync_playwright = None


ROOT = Path(__file__).resolve().parents[2]
FRAMEWORK = ROOT / "CO3094_streaprous"
KEY_GENERATOR = ROOT / "tools" / "generate_demo_secrets.py"


def _free_ports(sock_type, count):
    probes = [socket.socket(socket.AF_INET, sock_type) for _ in range(count)]
    try:
        for probe in probes:
            probe.bind(("127.0.0.1", 0))
        return [probe.getsockname()[1] for probe in probes]
    finally:
        for probe in probes:
            probe.close()


def _auth():
    value = base64.b64encode(b"demo:local-pass").decode("ascii")
    return {"Authorization": "Basic " + value}


def _request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    fields = dict(headers or {})
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        fields.setdefault("Content-Type", "application/json")
        fields["Content-Length"] = str(len(payload))
    try:
        connection.request(method, path, body=payload, headers=fields)
        response = connection.getresponse()
        raw = response.read()
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = raw
        return response.status, decoded
    finally:
        connection.close()


class ProcessIntegrationTests(unittest.TestCase):
    maxDiff = None

    def test_tracker_two_peer_processes_chat_channel_and_binary_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key_dir = root / "keys"
            key_result = subprocess.run(
                [
                    sys.executable,
                    str(KEY_GENERATOR),
                    "--output-dir",
                    str(key_dir),
                    "--peer",
                    "alice",
                    "--peer",
                    "bob",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(key_result.returncode, 0, key_result.stderr)
            payload_key = (key_dir / "payload.key").read_text(encoding="ascii")
            (
                tracker_port,
                file_port,
                alice_udp,
                bob_udp,
                alice_file_udp,
                bob_file_udp,
            ) = _free_ports(socket.SOCK_DGRAM, 6)
            alice_http, bob_http = _free_ports(socket.SOCK_STREAM, 2)

            environment = os.environ.copy()
            environment.update(
                {
                    "STREAPROUS_PAYLOAD_KEY": payload_key,
                    "STREAPROUS_DEMO_USER": "demo",
                    "STREAPROUS_DEMO_PASSWORD": "local-pass",
                    "PYTHONUNBUFFERED": "1",
                }
            )
            creationflags = (
                subprocess.CREATE_NEW_PROCESS_GROUP
                if os.name == "nt"
                else 0
            )
            processes = []
            logs = []

            def launch(role, *arguments, label):
                log_path = root / (label + ".log")
                log_stream = log_path.open("w", encoding="utf-8")
                logs.append((log_stream, log_path))
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-u",
                        "../tools/run_collaboration.py",
                        role,
                        *map(str, arguments),
                    ],
                    cwd=FRAMEWORK,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=log_stream,
                    stderr=subprocess.STDOUT,
                    creationflags=creationflags,
                )
                processes.append(process)
                return process, log_path

            def stop(process):
                if process.poll() is not None:
                    return
                try:
                    if os.name == "nt":
                        process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.CTRL_C_EVENT))
                    else:
                        process.send_signal(signal.SIGINT)
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)

            def wait_http(port, process, log_path):
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        self.fail(
                            "peer process exited early: "
                            + log_path.read_text(encoding="utf-8")
                        )
                    try:
                        status, body = _request(port, "GET", "/api/info")
                        if status == 200 and body.get("type") == "PEER_INFO":
                            return body
                    except OSError:
                        time.sleep(0.1)
                self.fail(
                    "peer HTTP endpoint did not start: "
                    + log_path.read_text(encoding="utf-8")
                )

            def wait_tracker(process, log_path):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        self.fail(
                            "tracker process exited early: "
                            + log_path.read_text(encoding="utf-8")
                        )
                    if log_path.is_file() and "UDP tracker listening" in log_path.read_text(encoding="utf-8"):
                        return
                    time.sleep(0.05)
                self.fail(
                    "tracker process did not report listening: "
                    + log_path.read_text(encoding="utf-8")
                )

            try:
                tracker, tracker_log = launch(
                    "tracker",
                    "--bind-ip",
                    "127.0.0.1",
                    "--tracker-port",
                    tracker_port,
                    "--file-port",
                    file_port,
                    "--key-dir",
                    key_dir,
                    label="tracker",
                )
                wait_tracker(tracker, tracker_log)
                peer_args = {
                    "alice": (alice_udp, alice_file_udp, alice_http),
                    "bob": (bob_udp, bob_file_udp, bob_http),
                }
                peer_processes = {}
                peer_logs = {}

                def launch_peer(peer_id, label=None):
                    udp_port, file_udp_port, http_port = peer_args[peer_id]
                    process, log_path = launch(
                        "peer",
                        "--peer-id",
                        peer_id,
                        "--bind-ip",
                        "127.0.0.1",
                        "--udp-port",
                        udp_port,
                        "--file-udp-port",
                        file_udp_port,
                        "--ui-host",
                        "127.0.0.1",
                        "--http-port",
                        http_port,
                        "--tracker-host",
                        "127.0.0.1",
                        "--tracker-port",
                        tracker_port,
                        "--file-relay-host",
                        "127.0.0.1",
                        "--file-relay-port",
                        file_port,
                        "--key-dir",
                        key_dir,
                        "--source-dir",
                        root / "uploads" / peer_id,
                        "--download-dir",
                        root / "downloads" / peer_id,
                        label=label or peer_id,
                    )
                    peer_processes[peer_id] = process
                    peer_logs[peer_id] = log_path
                    return process, log_path

                for peer_id in peer_args:
                    launch_peer(peer_id)

                alice_info = wait_http(alice_http, peer_processes["alice"], peer_logs["alice"])
                bob_info = wait_http(bob_http, peer_processes["bob"], peer_logs["bob"])
                self.assertEqual(alice_info["peer_id"], "alice")
                self.assertEqual(bob_info["peer_id"], "bob")

                alice_login_status, alice_login = _request(
                    alice_http,
                    "POST",
                    "/api/login",
                    {"peer_id": "alice"},
                    _auth(),
                )
                bob_login_status, bob_login = _request(
                    bob_http,
                    "POST",
                    "/api/login",
                    {"peer_id": "bob"},
                    _auth(),
                )
                self.assertEqual(alice_login_status, 200, alice_login)
                self.assertEqual(bob_login_status, 200, bob_login)
                alice_session = {"X-Session-Token": alice_login["session_token"]}
                bob_session = {"X-Session-Token": bob_login["session_token"]}

                status, refreshed = _request(
                    alice_http,
                    "POST",
                    "/api/peers/refresh",
                    {},
                    {"X-Session-Token": alice_login["session_token"]},
                )
                self.assertEqual(status, 200, refreshed)
                status, state = _request(
                    alice_http, "GET", "/api/state", headers=alice_session
                )
                self.assertEqual(status, 200, state)
                self.assertEqual(state["peer_id"], "alice")
                self.assertIn(
                    "bob", {peer["peer_id"] for peer in state["peers"]}
                )

                try:
                    status, sent = _request(
                        alice_http,
                        "POST",
                        "/api/chat/send",
                        {"to": "bob", "channel": "general", "text": "process UDP chat"},
                        alice_session,
                    )
                except Exception as error:
                    for stream, _path in logs:
                        stream.flush()
                    details = "\n".join(
                        f"--- {path.name} ---\n{path.read_text(encoding='utf-8')}"
                        for _stream, path in logs
                    )
                    raise AssertionError(f"chat HTTP request failed: {error}\n{details}") from error
                if status != 200:
                    bob_status, bob_state = _request(
                        bob_http,
                        "GET",
                        "/api/state",
                        headers=bob_session,
                    )
                    sent["bob_status"] = bob_status
                    sent["bob_state"] = bob_state
                    for stream, _path in logs:
                        stream.flush()
                    sent["process_logs"] = "\n".join(
                        f"--- {path.name} ---\n{path.read_text(encoding='utf-8')}"
                        for _stream, path in logs
                    )
                self.assertEqual(status, 200, sent)
                self.assertEqual(sent["type"], "CHAT_SENT")
                deadline = time.monotonic() + 5
                bob_state = {}
                while time.monotonic() < deadline:
                    status, bob_state = _request(
                        bob_http, "GET", "/api/state", headers=bob_session
                    )
                    if any(
                        message.get("text") == "process UDP chat"
                        for message in bob_state.get("messages", [])
                    ):
                        break
                    time.sleep(0.1)
                self.assertTrue(
                    any(
                        message.get("text") == "process UDP chat"
                        for message in bob_state.get("messages", [])
                    ),
                    bob_state,
                )

                for port, session in (
                    (alice_http, alice_session),
                    (bob_http, bob_session),
                ):
                    status, joined = _request(
                        port,
                        "POST",
                        "/api/channels/join",
                        {"channel": "lab"},
                        session,
                    )
                    self.assertEqual(status, 200, joined)
                status, broadcast = _request(
                    alice_http,
                    "POST",
                    "/api/chat/broadcast",
                    {"channel": "lab", "text": "process channel UDP"},
                    alice_session,
                )
                self.assertEqual(status, 200, broadcast)
                self.assertEqual(broadcast["delivered"], ["bob"])

                data = bytes((index * 29) % 256 for index in range(32_123))
                expected_hash = hashlib.sha256(data).hexdigest()
                status, upload = _request(
                    alice_http,
                    "POST",
                    "/api/uploads/start",
                    {"name": "process.bin", "size": len(data)},
                    alice_session,
                )
                self.assertEqual(status, 201, upload)
                chunk_bytes = upload["chunk_bytes"]
                for seq, offset in enumerate(range(0, len(data), chunk_bytes)):
                    chunk = data[offset : offset + chunk_bytes]
                    status, _ack = _request(
                        alice_http,
                        "POST",
                        "/api/uploads/chunk",
                        {
                            "upload_id": upload["upload_id"],
                            "seq": seq,
                            "data": base64.b64encode(chunk).decode("ascii"),
                        },
                        alice_session,
                    )
                    self.assertEqual(status, 200)
                status, ready = _request(
                    alice_http,
                    "POST",
                    "/api/uploads/complete",
                    {"upload_id": upload["upload_id"]},
                    alice_session,
                )
                self.assertEqual(status, 200, ready)
                status, queued = _request(
                    alice_http,
                    "POST",
                    "/api/file/send",
                    {"to": "bob", "upload_id": upload["upload_id"]},
                    alice_session,
                )
                self.assertEqual(status, 202, queued)

                deadline = time.monotonic() + 12
                alice_transfers = []
                bob_state = {}
                while time.monotonic() < deadline:
                    status, progress = _request(
                        alice_http,
                        "GET",
                        "/api/file/progress",
                        headers=alice_session,
                    )
                    self.assertEqual(status, 200)
                    alice_transfers = progress["transfers"]
                    status, bob_state = _request(
                        bob_http, "GET", "/api/state", headers=bob_session
                    )
                    received = next(
                        (
                            transfer
                            for transfer in bob_state.get("file_progress", [])
                            if transfer.get("file_id") == queued["file_id"]
                        ),
                        None,
                    )
                    sent_transfer = next(
                        (
                            transfer
                            for transfer in alice_transfers
                            if transfer.get("file_id") == queued["file_id"]
                        ),
                        None,
                    )
                    if (
                        received
                        and received["state"] == "complete"
                        and sent_transfer
                        and sent_transfer["state"] == "complete"
                    ):
                        break
                    time.sleep(0.1)
                self.assertEqual(sent_transfer["state"], "complete", sent_transfer)
                self.assertEqual(received["state"], "complete", received)
                destination = Path(received["path"])
                self.assertEqual(destination.read_bytes(), data)
                self.assertEqual(
                    hashlib.sha256(destination.read_bytes()).hexdigest(),
                    expected_hash,
                )
                print(
                    "PROCESS UDP FILE "
                    f"bytes={len(data)} sha256={expected_hash} "
                    f"retransmissions={sent_transfer['retransmissions']} "
                    f"throughput_Bps={sent_transfer['throughput_bytes_per_second']:.1f}"
                )

                if sync_playwright is not None:
                    with sync_playwright() as playwright:
                        browser = playwright.chromium.launch(headless=True)
                        context = browser.new_context()
                        alice_page = context.new_page()
                        bob_page = context.new_page()
                        page_errors = []
                        alice_page.on(
                            "pageerror", lambda error: page_errors.append(str(error))
                        )
                        bob_page.on(
                            "pageerror", lambda error: page_errors.append(str(error))
                        )
                        try:
                            alice_page.goto(
                                f"http://127.0.0.1:{alice_http}/",
                                wait_until="domcontentloaded",
                            )
                            alice_page.locator("#username").fill("demo")
                            alice_page.locator("#password").fill("local-pass")
                            alice_page.locator("#login-form button").click()
                            alice_page.locator("#app-panel").wait_for(state="visible")
                            alice_page.locator("#refresh").click()
                            alice_page.locator("#peer-list").get_by_text(
                                "bob", exact=False
                            ).wait_for()

                            bob_page.goto(
                                f"http://127.0.0.1:{bob_http}/",
                                wait_until="domcontentloaded",
                            )
                            bob_page.locator("#username").fill("demo")
                            bob_page.locator("#password").fill("local-pass")
                            bob_page.locator("#login-form button").click()
                            bob_page.locator("#app-panel").wait_for(state="visible")

                            alice_page.locator("#recipient").select_option("bob")
                            alice_page.locator("#message").fill("browser direct UDP")
                            alice_page.locator("#send-private").click()
                            alice_page.get_by_text(
                                "Delivered directly to bob.", exact=True
                            ).wait_for()
                            bob_page.get_by_text(
                                "browser direct UDP", exact=True
                            ).wait_for(timeout=5000)

                            alice_page.locator("#new-channel").fill("browser_lab")
                            alice_page.locator("#join-channel").click()
                            alice_page.get_by_text("Joined browser_lab.", exact=True).wait_for()
                            bob_page.locator("#new-channel").fill("browser_lab")
                            bob_page.locator("#join-channel").click()
                            bob_page.get_by_text("Joined browser_lab.", exact=True).wait_for()
                            alice_page.locator("#channel").select_option("browser_lab")
                            alice_page.locator("#message").fill("browser channel UDP")
                            alice_page.locator("#send-channel").click()
                            alice_page.get_by_text(
                                "Delivered to 1 channel peers.", exact=True
                            ).wait_for()
                            bob_page.get_by_text(
                                "browser channel UDP", exact=True
                            ).wait_for(timeout=5000)

                            browser_data = bytes(
                                (index * 13 + 9) % 256 for index in range(48_321)
                            )
                            browser_hash = hashlib.sha256(browser_data).hexdigest()
                            alice_page.locator("#file-peer").select_option("bob")
                            alice_page.locator("#file-input").set_input_files(
                                {
                                    "name": "browser.bin",
                                    "mimeType": "application/octet-stream",
                                    "buffer": browser_data,
                                }
                            )
                            alice_page.locator("#send-file").click()
                            alice_page.wait_for_function(
                                "() => Array.from(document.querySelectorAll('.transfer')).some("
                                + "row => row.textContent.includes('browser.bin') "
                                + "&& row.textContent.includes('complete'))",
                                timeout=20000,
                            )
                            bob_page.wait_for_function(
                                "() => Array.from(document.querySelectorAll('.transfer')).some("
                                + "row => row.textContent.includes('browser.bin') "
                                + "&& row.textContent.includes('complete'))",
                                timeout=20000,
                            )
                            _status, browser_state = _request(
                                bob_http,
                                "GET",
                                "/api/state",
                                headers=bob_session,
                            )
                            browser_transfer = next(
                                transfer
                                for transfer in browser_state["file_progress"]
                                if transfer.get("name") == "browser.bin"
                                and transfer.get("direction") == "receive"
                                and transfer.get("state") == "complete"
                            )
                            browser_destination = Path(browser_transfer["path"])
                            self.assertEqual(browser_destination.read_bytes(), browser_data)
                            self.assertEqual(
                                hashlib.sha256(browser_destination.read_bytes()).hexdigest(),
                                browser_hash,
                            )
                            self.assertEqual(page_errors, [])
                            evidence_path = os.environ.get(
                                "CO3094_BROWSER_EVIDENCE_PATH"
                            )
                            if evidence_path:
                                destination = Path(evidence_path)
                                destination.parent.mkdir(parents=True, exist_ok=True)
                                alice_page.screenshot(
                                    path=str(destination),
                                    full_page=True,
                                )
                            print(
                                "BROWSER_UI PASS: login, peers, direct/channel UDP chat, "
                                "file picker/upload, transfer progress and SHA-256"
                            )
                        finally:
                            context.close()
                            browser.close()

                # A daemon's local session cannot switch its fixed peer identity.
                status, rejected = _request(
                    alice_http,
                    "POST",
                    "/api/login",
                    {"peer_id": "bob"},
                    _auth(),
                )
                self.assertEqual(status, 403)
                self.assertEqual(rejected["reason"], "identity_mismatch")

                stop(peer_processes["bob"])
                bob_stop_log = peer_logs["bob"].read_text(encoding="utf-8")
                self.assertIn("Peer bob stopped.", bob_stop_log)
                status, alice_refresh = _request(
                    alice_http,
                    "POST",
                    "/api/peers/refresh",
                    {},
                    alice_session,
                )
                self.assertEqual(status, 200, alice_refresh)
                status, alice_state = _request(
                    alice_http, "GET", "/api/state", headers=alice_session
                )
                self.assertEqual(status, 200)
                self.assertNotIn(
                    "bob", {peer["peer_id"] for peer in alice_state["peers"]}
                )

                restarted_bob, restarted_log = launch_peer(
                    "bob", label="bob-restarted"
                )
                wait_http(bob_http, restarted_bob, restarted_log)
                status, restarted_login = _request(
                    bob_http,
                    "POST",
                    "/api/login",
                    {"peer_id": "bob"},
                    _auth(),
                )
                self.assertEqual(status, 200, restarted_login)
                bob_session = {
                    "X-Session-Token": restarted_login["session_token"]
                }
                status, alice_refresh = _request(
                    alice_http,
                    "POST",
                    "/api/peers/refresh",
                    {},
                    alice_session,
                )
                self.assertEqual(status, 200, alice_refresh)
                status, reconnected = _request(
                    alice_http,
                    "POST",
                    "/api/chat/send",
                    {"to": "bob", "channel": "general", "text": "after restart"},
                    alice_session,
                )
                self.assertEqual(status, 200, reconnected)
                self.assertEqual(reconnected["type"], "CHAT_SENT")
                deadline = time.monotonic() + 5
                restarted_state = {}
                while time.monotonic() < deadline:
                    status, restarted_state = _request(
                        bob_http,
                        "GET",
                        "/api/state",
                        headers=bob_session,
                    )
                    if any(
                        message.get("text") == "after restart"
                        for message in restarted_state.get("messages", [])
                    ):
                        break
                    time.sleep(0.1)
                self.assertTrue(
                    any(
                        message.get("text") == "after restart"
                        for message in restarted_state.get("messages", [])
                    ),
                    restarted_state,
                )
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        try:
                            if os.name == "nt":
                                process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.CTRL_C_EVENT))
                            else:
                                process.send_signal(signal.SIGINT)
                            process.wait(timeout=5)
                        except (OSError, subprocess.TimeoutExpired):
                            process.terminate()
                            try:
                                process.wait(timeout=3)
                            except subprocess.TimeoutExpired:
                                process.kill()
                                process.wait(timeout=3)
                for stream, _path in logs:
                    stream.close()
                for _stream, log_path in logs:
                    content = log_path.read_text(encoding="utf-8")
                    self.assertNotIn("local-pass", content)
                    self.assertNotIn(payload_key, content)


if __name__ == "__main__":
    unittest.main()
