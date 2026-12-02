"""UDP file relay sessions and local browser transfer routes.

Peer-to-relay bootstrap, keepalive and logout are UDP control messages. The
module contains no kernel HTTP client or inter-machine TCP dependency.
"""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import socket
import threading
import time
import uuid
from typing import Any, Dict, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .file_relay import (
    MAX_DATAGRAM,
    FileRelay,
    UdpFileService,
    decode_datagram,
)
from .file_transfer import FileProtocolError, FileTransfer, valid_peer
from .identity import encode_public_key, sign_message, verify_message
from .registry import (
    PeerRegistry,
    RegistryError,
    validate_endpoint,
    validate_peer_id,
)
from .security import SecurityError
from .upload_staging import UploadError, UploadStager

CONTROL_TYPES = {
    "FILE_BIND",
    "FILE_PING",
    "FILE_UNREGISTER",
    "FILE_BOUND",
    "FILE_BIND_ERROR",
}
SESSION_TTL_SECONDS = 30.0
MAX_FILE_SESSIONS = 20


def decode_file_packet(data):
    """Decode a signed session-control envelope or regular file datagram."""
    if len(data) > MAX_DATAGRAM:
        raise FileProtocolError("message_too_large")
    try:
        message = json.loads(data)
        if (
            isinstance(message, dict)
            and type(message.get("v")) is int
            and message["v"] == 1
            and message.get("type") in CONTROL_TYPES
        ):
            if not isinstance(message.get("peer_id"), str):
                raise ValueError
            if message["type"] in {"FILE_PING", "FILE_UNREGISTER"}:
                token = message.get("token")
                if not isinstance(token, str) or not 1 <= len(token) <= 256:
                    raise ValueError
            return message
        return decode_datagram(data)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise FileProtocolError("invalid_message") from None


class FileSessions:
    """Bind short-lived relay tokens to an authenticated peer endpoint."""

    def __init__(
        self,
        registry: PeerRegistry,
        *,
        clock=time.monotonic,
        ttl_seconds: float = SESSION_TTL_SECONDS,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self.registry = registry
        self.clock = clock
        self.ttl_seconds = float(ttl_seconds)
        self.records: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.RLock()

    def _expire_locked(self, now: float) -> None:
        for token, record in list(self.records.items()):
            peer = self.registry.get_peer(record["peer"])
            if (
                now - record["seen"] >= self.ttl_seconds
                or peer is None
                or peer["ip"] != record["ip"]
            ):
                del self.records[token]

    def issue(self, peer_id: str, address) -> str:
        """Create or refresh one file socket session after signed FILE_BIND."""
        identity = validate_peer_id(peer_id)
        endpoint = validate_endpoint(address)
        with self.lock:
            now = self.clock()
            self._expire_locked(now)
            registered = self.registry.get_peer(identity)
            if registered is None or registered["ip"] != endpoint[0]:
                raise RegistryError("invalid_peer_session")
            existing = next(
                (
                    (token, record)
                    for token, record in self.records.items()
                    if record["peer"] == identity
                ),
                None,
            )
            if existing is not None:
                token, record = existing
                if (record["ip"], record["endpoint_port"]) == endpoint:
                    record["seen"] = now
                    return token
                # A signed FILE_BIND from the same provisioned peer key proves
                # a restarted daemon owns the new file socket. Revoke the old
                # endpoint before issuing a replacement session.
                del self.records[token]
            if len(self.records) >= MAX_FILE_SESSIONS:
                raise RegistryError("busy")
            token = secrets.token_urlsafe(32)
            self.records[token] = {
                "peer": identity,
                "ip": endpoint[0],
                "endpoint_port": endpoint[1],
                "seen": now,
            }
            return token

    def authenticate(self, token: str, address, peer_id: Optional[str] = None):
        """Return the session owner only for its exact UDP source endpoint."""
        try:
            endpoint = validate_endpoint(address)
        except RegistryError:
            return None
        with self.lock:
            self._expire_locked(self.clock())
            record = self.records.get(token)
            if record is None:
                return None
            if (record["ip"], record["endpoint_port"]) != endpoint:
                return None
            if peer_id is not None and record["peer"] != peer_id:
                return None
            record["seen"] = self.clock()
            return record["peer"]

    def revoke(self, token: str, address, peer_id: str) -> bool:
        owner = self.authenticate(token, address, peer_id)
        if owner is None:
            return False
        with self.lock:
            self.records.pop(token, None)
        return True

    def endpoint_for(self, peer_id: str):
        with self.lock:
            self._expire_locked(self.clock())
            record = next(
                (
                    item
                    for item in self.records.values()
                    if item["peer"] == peer_id
                ),
                None,
            )
            if record is None:
                return None
            return record["ip"], record["endpoint_port"]

    def expire(self):
        with self.lock:
            self._expire_locked(self.clock())


class FileRelayApplication:
    """Compose a signed UDP file relay with the live peer registry."""

    decode_datagram = staticmethod(decode_file_packet)

    def __init__(
        self,
        registry: PeerRegistry,
        bind_address,
        peer_public_keys: Mapping[str, Ed25519PublicKey],
        tracker_private_key: Ed25519PrivateKey,
        *,
        security,
    ) -> None:
        if not isinstance(tracker_private_key, Ed25519PrivateKey):
            raise ValueError("invalid_tracker_key")
        self.registry = registry
        self.peer_public_keys = dict(peer_public_keys)
        self.tracker_private_key = tracker_private_key
        self.sessions = FileSessions(registry)
        self.security = security
        self.service = UdpFileService(
            bind_address,
            security=security,
            outbound_context="file-down",
            inbound_context="file-up",
        )
        self.relay = FileRelay(
            self._authenticate,
            self.sessions.endpoint_for,
            self._send,
        )
        self.service.attach(self)

    def _authenticate(self, token, address):
        return self.sessions.authenticate(token, address)

    def _send(self, peer, message):
        endpoint = self.sessions.endpoint_for(peer)
        if endpoint is None:
            return False
        self.service.send(endpoint, message)
        return True

    def _verify_peer(self, message, address) -> Optional[str]:
        peer_id = message.get("peer_id")
        key = self.peer_public_keys.get(peer_id)
        if key is None or not verify_message(message, key):
            return None
        try:
            registered = self.registry.get_peer(peer_id)
            source = validate_endpoint(address)
        except RegistryError:
            return None
        if (
            registered is None
            or registered["ip"] != source[0]
            or registered["public_key"]
            != encode_public_key(self.peer_public_keys[peer_id])
        ):
            return None
        sent_at = message.get("sent_at")
        if (
            type(sent_at) is not int
            or abs(time.time() - sent_at) > 60
        ):
            return None
        return peer_id

    def _signed_control(self, message, address):
        message["sent_at"] = int(time.time())
        self.service.send(
            address,
            sign_message(message, self.tracker_private_key),
        )

    def handle_message(self, message, address):
        """Authenticate peer signatures before binding or relaying file data."""
        kind = message.get("type")
        if kind in {"FILE_BIND", "FILE_PING", "FILE_UNREGISTER"}:
            peer_id = self._verify_peer(message, address)
            if peer_id is None:
                return
            if kind == "FILE_BIND":
                try:
                    token = self.sessions.issue(peer_id, address)
                except (RegistryError, ValueError) as error:
                    self._signed_control(
                        {
                            "v": 1,
                            "type": "FILE_BIND_ERROR",
                            "peer_id": peer_id,
                            "reason": getattr(error, "reason", str(error)),
                        },
                        address,
                    )
                    return
                self._signed_control(
                    {
                        "v": 1,
                        "type": "FILE_BOUND",
                        "peer_id": peer_id,
                        "token": token,
                        "lease_seconds": int(self.sessions.ttl_seconds),
                    },
                    address,
                )
                return
            token = message.get("token")
            if kind == "FILE_PING":
                if self.sessions.authenticate(token, address, peer_id):
                    self._signed_control(
                        {
                            "v": 1,
                            "type": "FILE_BOUND",
                            "peer_id": peer_id,
                            "token": token,
                            "lease_seconds": int(self.sessions.ttl_seconds),
                        },
                        address,
                    )
                return
            self.sessions.revoke(token, address, peer_id)
            return

        peer_id = self._verify_peer(message, address)
        token = message.get("token")
        if (
            peer_id is None
            or not isinstance(token, str)
            or self.sessions.authenticate(token, address, peer_id) is None
        ):
            return
        sanitized = dict(message)
        sanitized.pop("signature", None)
        sanitized.pop("peer_id", None)
        self.relay.handle_message(sanitized, address)

    def tick(self):
        self.sessions.expire()
        self.relay.tick()

    def close(self):
        self.relay.close()
        with self.sessions.lock:
            self.sessions.records.clear()


class FilePeerApplication:
    """Own a peer's signed file UDP socket and reliable transfer state."""

    decode_datagram = staticmethod(decode_file_packet)

    def __init__(
        self,
        peer: str,
        bind_address,
        relay_address,
        private_key: Ed25519PrivateKey,
        tracker_public_key: Ed25519PublicKey,
        download_dir,
        source_dir,
        *,
        security,
        congestion_algorithm: str = "cubic",
    ) -> None:
        self.peer = validate_peer_id(peer)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("invalid_peer_key")
        if not isinstance(tracker_public_key, Ed25519PublicKey):
            raise ValueError("invalid_tracker_key")
        if security is None:
            raise ValueError("payload_encryption_required")
        self.bind_address = (str(bind_address[0]), int(bind_address[1]))
        relay_ip = socket.gethostbyname(str(relay_address[0]))
        self.relay_address = validate_endpoint((relay_ip, int(relay_address[1])))
        self.private_key = private_key
        self.tracker_public_key = tracker_public_key
        self.download_dir = Path(download_dir).resolve()
        self.source_dir = Path(source_dir).resolve()
        self.security = security
        self.congestion_algorithm = congestion_algorithm
        self.service: Optional[UdpFileService] = None
        self.files: Optional[FileTransfer] = None
        self.token: Optional[str] = None
        self.ready = threading.Event()
        self.bind_error: Optional[str] = None
        self.last_control = 0.0

    def start(self):
        """Bind the file socket and obtain an endpoint-bound UDP session."""
        if self.service is not None:
            raise RuntimeError("already_started")
        self.service = UdpFileService(
            self.bind_address,
            security=self.security,
            outbound_context="file-up",
            inbound_context="file-down",
        )
        self.files = FileTransfer(
            self.peer,
            self._send,
            self.download_dir,
            self.relay_address,
            congestion_algorithm=self.congestion_algorithm,
        )
        self.service.attach(self)
        self.service.start()
        self.bind_error = None
        self._send_control("FILE_BIND")
        deadline = time.monotonic() + 6
        while not self.ready.is_set() and time.monotonic() < deadline:
            if self.bind_error is not None:
                reason = self.bind_error
                self.stop()
                raise RuntimeError(reason)
            self.ready.wait(0.05)
        if not self.ready.is_set():
            self.stop()
            raise TimeoutError("file_relay_registration_timeout")
        return self

    def _send_control(self, kind: str):
        if self.service is None:
            return
        message = {
            "v": 1,
            "type": kind,
            "peer_id": self.peer,
            "sent_at": int(time.time()),
            "request_id": str(uuid.uuid4()),
        }
        if kind in {"FILE_PING", "FILE_UNREGISTER"}:
            if self.token is None:
                return
            message["token"] = self.token
        self.service.send(
            self.relay_address,
            sign_message(message, self.private_key),
        )

    def _send(self, message):
        if self.service is None or not self.ready.is_set() or self.token is None:
            raise OSError("file_session_not_ready")
        signed = dict(
            message,
            peer_id=self.peer,
            token=self.token,
            sent_at=int(time.time()),
        )
        self.service.send(
            self.relay_address,
            sign_message(signed, self.private_key),
        )

    def handle_message(self, message, address):
        if address != self.relay_address:
            return
        if message.get("type") == "FILE_BOUND":
            if (
                message.get("peer_id") == self.peer
                and verify_message(message, self.tracker_public_key)
                and type(message.get("sent_at")) is int
                and abs(time.time() - message["sent_at"]) <= 60
                and isinstance(message.get("token"), str)
                and 32 <= len(message["token"]) <= 128
            ):
                self.token = message["token"]
                self.ready.set()
            return
        if message.get("type") == "FILE_BIND_ERROR":
            if (
                message.get("peer_id") == self.peer
                and verify_message(message, self.tracker_public_key)
                and type(message.get("sent_at")) is int
                and abs(time.time() - message["sent_at"]) <= 60
            ):
                self.bind_error = message.get("reason", "file_session_rejected")
            self.ready.clear()
            return
        if self.files is not None:
            self.files.handle_message(message, address)

    def tick(self):
        now = time.monotonic()
        if now - self.last_control >= (5.0 if self.ready.is_set() else 0.5):
            self.last_control = now
            # FILE_BIND is idempotent for this signed identity and socket. It
            # also recovers a token after a relay restart without a TCP call.
            self._send_control("FILE_BIND")
        if self.files is not None:
            self.files.tick()

    def send_file(self, to: str, name: str):
        if not self.ready.is_set() or self.files is None:
            raise RuntimeError("not_ready")
        filename = self._safe_name(name)
        path = (self.source_dir / filename).resolve()
        if not path.is_relative_to(self.source_dir) or not path.is_file():
            raise ValueError("unsafe_source")
        return self.files.send_file(to, path)

    def send_file_path(self, to: str, path, name: str, allowed_root):
        if not self.ready.is_set() or self.files is None:
            raise RuntimeError("not_ready")
        filename = self._safe_name(name)
        root = Path(allowed_root).resolve()
        source = Path(path).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError("unsafe_source")
        return self.files.send_file(to, source, filename=filename)

    @staticmethod
    def _safe_name(name: Any) -> str:
        from .file_transfer import validate_name

        try:
            validate_name(name)
            return name
        except FileProtocolError:
            raise ValueError("invalid_name") from None

    def close(self):
        self.ready.clear()
        if self.files is not None:
            self.files.close()

    def stop(self):
        service = self.service
        if service is not None:
            try:
                self._send_control("FILE_UNREGISTER")
            except (OSError, ValueError):
                pass
            service.close()
            self.service = None
        self.token = None


def mount_file_routes(collaboration, peer: FilePeerApplication, uploads: UploadStager):
    """Mount authenticated local upload, send and progress routes."""
    app = collaboration.app

    def respond(payload, status=200):
        return collaboration.http_response(payload, status)

    def session(headers):
        peer_id = collaboration.session_peer(headers)
        if peer_id != collaboration.peer_id:
            return None
        return peer_id

    @app.route("/api/uploads/start", methods=["POST"])
    def upload_start(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        try:
            data = collaboration.parse_json(body)
            result = uploads.start(
                data.get("name"), data.get("size"), data.get("sha256")
            )
            return respond({"v": 1, "type": "UPLOAD_STARTED", **result}, 201)
        except (UploadError, TypeError, ValueError) as error:
            reason = getattr(error, "reason", str(error))
            return respond({"v": 1, "type": "ERROR", "reason": reason}, 400)

    @app.route("/api/uploads/chunk", methods=["POST"])
    def upload_chunk(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        try:
            data = collaboration.parse_json(body)
            result = uploads.put_chunk(
                data.get("upload_id"), data.get("seq"), data.get("data")
            )
            return respond({"v": 1, "type": "UPLOAD_CHUNK_OK", **result})
        except (UploadError, TypeError, ValueError) as error:
            reason = getattr(error, "reason", str(error))
            status = 404 if reason == "upload_not_found" else 400
            return respond({"v": 1, "type": "ERROR", "reason": reason}, status)

    @app.route("/api/uploads/complete", methods=["POST"])
    def upload_complete(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        try:
            data = collaboration.parse_json(body)
            result = uploads.complete(data.get("upload_id"))
            return respond(
                {
                    "v": 1,
                    "type": "UPLOAD_READY",
                    "upload_id": result["upload_id"],
                    "name": result["name"],
                    "size": result["size"],
                    "sha256": result["sha256"],
                }
            )
        except (UploadError, TypeError, ValueError) as error:
            reason = getattr(error, "reason", str(error))
            status = 404 if reason == "upload_not_found" else 400
            return respond({"v": 1, "type": "ERROR", "reason": reason}, status)

    @app.route("/api/uploads/cancel", methods=["POST"])
    def upload_cancel(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        try:
            data = collaboration.parse_json(body)
            upload_id = data.get("upload_id")
            uploads.release(upload_id)
            return respond({"v": 1, "type": "UPLOAD_CANCELLED"})
        except (UploadError, TypeError, ValueError) as error:
            reason = getattr(error, "reason", str(error))
            return respond({"v": 1, "type": "ERROR", "reason": reason}, 400)

    @app.route("/api/file/send", methods=["POST"])
    def send(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        upload_id = None
        try:
            data = collaboration.parse_json(body)
            upload_id = data.get("upload_id")
            upload = uploads.get_completed(upload_id)
            recipient = validate_peer_id(data.get("to"))
            file_id = peer.send_file_path(
                recipient,
                upload["path"],
                upload["name"],
                uploads.root,
            )
            return respond(
                {
                    "v": 1,
                    "type": "FILE_QUEUED",
                    "file_id": file_id,
                    "to": recipient,
                    "name": upload["name"],
                    "size": upload["size"],
                },
                202,
            )
        except (UploadError, RegistryError, FileProtocolError, OSError, ValueError, RuntimeError) as error:
            reason = getattr(error, "reason", str(error))
            status = 404 if reason == "upload_not_found" else 400
            return respond({"v": 1, "type": "ERROR", "reason": reason}, status)
        finally:
            if upload_id:
                uploads.release(upload_id)

    @app.route("/api/file/progress", methods=["GET"])
    def progress(headers="guest", body="anonymous"):
        if session(headers) is None:
            return respond({"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401)
        transfers = peer.files.list_transfers() if peer.files is not None else []
        return respond(
            {"v": 1, "type": "FILE_PROGRESS", "transfers": transfers}
        )

    return app.routes
