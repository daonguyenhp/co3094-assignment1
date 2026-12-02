"""Local StreApRous routes for one fixed peer identity and browser session."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Mapping
from typing import Any, Dict, Optional

from .channels import validate_channel_name
from .p2p_chat import validate_text
from .registry import RegistryError, validate_peer_id


try:
    from daemon import StreapRous as _StreapRous
except ImportError:  # pragma: no cover - route tests run without raw privileges
    class _StreapRous:
        def __init__(self) -> None:
            self.routes = {}
            self.ip = None
            self.port = None

        def prepare_address(self, ip, port) -> None:
            self.ip = ip
            self.port = port

        def route(self, path, methods=None):
            methods = methods or ["GET"]

            def decorator(func):
                for method in methods:
                    self.routes[(method.upper(), path)] = func
                return func

            return decorator

        def run(self) -> None:
            raise RuntimeError(
                "StreApRous raw HTTP requires the instructor Linux environment"
            )


SESSION_TTL_SECONDS = 30 * 60
MAX_API_BODY_BYTES = 1024 * 1024


class BrowserSessions:
    """Short-lived random sessions, each bound to this daemon's peer ID."""

    def __init__(self, peer_id: str, *, ttl_seconds=SESSION_TTL_SECONDS, clock=time.monotonic):
        self.peer_id = validate_peer_id(peer_id)
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self.ttl_seconds = float(ttl_seconds)
        self.clock = clock
        self._lock = threading.RLock()
        self._sessions: Dict[str, float] = {}

    def create(self) -> Dict[str, Any]:
        with self._lock:
            self._expire_locked()
            if len(self._sessions) >= 32:
                raise RuntimeError("session_limit")
            token = secrets.token_urlsafe(32)
            expires = self.clock() + self.ttl_seconds
            self._sessions[token] = expires
            return {
                "peer_id": self.peer_id,
                "session_token": token,
                "expires_in": int(self.ttl_seconds),
            }

    def _expire_locked(self):
        now = self.clock()
        for token, expires in list(self._sessions.items()):
            if expires <= now:
                del self._sessions[token]

    def authenticate(self, token: Any) -> Optional[str]:
        if not isinstance(token, str) or not token or len(token) > 128:
            return None
        with self._lock:
            self._expire_locked()
            if token not in self._sessions:
                return None
            return self.peer_id

    def revoke(self, token: Any) -> bool:
        if not isinstance(token, str):
            return False
        with self._lock:
            return self._sessions.pop(token, None) is not None

    def clear(self):
        with self._lock:
            self._sessions.clear()


class CollaborationApp:
    """Compose browser routes around one immutable PeerRuntime."""

    def __init__(
        self,
        peer_runtime,
        *,
        file_peer=None,
        uploads=None,
        session_ttl_seconds=SESSION_TTL_SECONDS,
        clock=time.monotonic,
    ) -> None:
        if peer_runtime is None:
            raise ValueError("peer_runtime_required")
        self.runtime = peer_runtime
        self.peer_id = validate_peer_id(peer_runtime.peer_id)
        self.chat = peer_runtime.chat
        self.file_peer = file_peer
        self.uploads = uploads
        self.sessions = BrowserSessions(
            self.peer_id,
            ttl_seconds=session_ttl_seconds,
            clock=clock,
        )
        self.app = _StreapRous()
        self._register_routes()

    @staticmethod
    def parse_json(body: Any) -> Dict[str, Any]:
        if isinstance(body, dict):
            data = body
        elif isinstance(body, (bytes, bytearray)):
            if len(body) > MAX_API_BODY_BYTES:
                raise ValueError("request_too_large")
            try:
                data = json.loads(bytes(body).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ValueError("invalid_json") from None
        elif isinstance(body, str):
            if len(body.encode("utf-8")) > MAX_API_BODY_BYTES:
                raise ValueError("request_too_large")
            try:
                data = json.loads(body) if body else {}
            except json.JSONDecodeError:
                raise ValueError("invalid_json") from None
        elif body in (None, "anonymous"):
            data = {}
        else:
            raise ValueError("invalid_json")
        if not isinstance(data, dict):
            raise ValueError("invalid_json")
        return data

    @staticmethod
    def http_response(payload: Dict[str, Any], status=200, headers=None):
        body = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        response_headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
        }
        if headers:
            response_headers.update(headers)
        return int(status), response_headers, body

    def session_peer(self, headers: Any) -> Optional[str]:
        if not isinstance(headers, Mapping):
            return None
        return self.sessions.authenticate(
            headers.get("x-session-token")
            or headers.get("X-Session-Token")
        )

    @staticmethod
    def _auth_route(handler):
        handler._streaprous_http_basic_auth = True
        return handler

    @staticmethod
    def _status_for_error(reason: str) -> int:
        if reason in {
            "peer_not_discovered",
            "not_registered",
            "channel_not_found",
        }:
            return 404
        if reason in {"delivery_timeout", "delivery_unconfirmed"}:
            return 504
        if reason in {"tracker_timeout", "tracker_unavailable", "udp_transport_unavailable"}:
            return 503
        if reason in {"partial_delivery", "delivery_unavailable"}:
            return 502
        if reason in {"busy", "session_limit"}:
            return 409
        return 400

    def _register_routes(self):
        app = self.app

        @app.route("/api/info", methods=["GET"])
        def info(headers="guest", body="anonymous"):
            return self.http_response(
                {
                    "v": 1,
                    "type": "PEER_INFO",
                    "peer_id": self.peer_id,
                    "protocol": "udp-p2p",
                }
            )

        @app.route("/api/login", methods=["POST"])
        @self._auth_route
        def login(headers="guest", body="anonymous"):
            try:
                data = self.parse_json(body)
                requested_peer = data.get("peer_id")
                if requested_peer is not None and requested_peer != self.peer_id:
                    return self.http_response(
                        {"v": 1, "type": "ERROR", "reason": "identity_mismatch"},
                        403,
                    )
                session = self.sessions.create()
            except (ValueError, RuntimeError) as error:
                reason = str(error)
                status = 409 if reason == "session_limit" else 400
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": reason}, status
                )
            try:
                refreshed = self.runtime.refresh()
                if refreshed.get("type") != "PEER_LIST_RESULT":
                    self.runtime.error = refreshed.get("reason", "tracker_unavailable")
            except (OSError, RuntimeError, TimeoutError, ValueError):
                self.runtime.error = "tracker_unavailable"
            return self.http_response({"v": 1, "type": "LOGIN_OK", **session})

        @app.route("/api/logout", methods=["POST"])
        def logout(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            token = headers.get("x-session-token") or headers.get("X-Session-Token")
            self.sessions.revoke(token)
            return self.http_response(
                {"v": 1, "type": "LOGOUT_OK", "peer_id": self.peer_id}
            )

        @app.route("/protected", methods=["GET"])
        @self._auth_route
        def protected(headers="guest", body="anonymous"):
            return b"<!doctype html><html><body><h1>Authenticated StreApRous route</h1></body></html>"

        @app.route("/api/state", methods=["GET", "POST"])
        def api_state(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            state = self.runtime.state_snapshot()
            state["messages"] = self.chat.pull_inbox(0)["messages"]
            state["file_progress"] = (
                self.file_peer.files.list_transfers()
                if self.file_peer is not None and self.file_peer.files is not None
                else []
            )
            return self.http_response(state)

        @app.route("/api/peers/refresh", methods=["POST"])
        def refresh_peers(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            try:
                result = self.runtime.refresh()
            except (OSError, RuntimeError, TimeoutError, ValueError):
                result = {"v": 1, "type": "ERROR", "reason": "tracker_unavailable"}
            status = 200 if result.get("type") == "PEER_LIST_RESULT" else 503
            return self.http_response(result, status)

        @app.route("/api/channels/join", methods=["POST"])
        def join_channel(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            try:
                data = self.parse_json(body)
                channel = validate_channel_name(data.get("channel"))
                result = self.runtime.join_channel(channel)
            except (RegistryError, ValueError) as error:
                reason = getattr(error, "reason", str(error))
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": reason}, 400
                )
            except (OSError, RuntimeError, TimeoutError):
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "tracker_unavailable"},
                    503,
                )
            status = 200 if result.get("type") == "CHANNEL_JOIN_OK" else 503
            return self.http_response(result, status)

        @app.route("/api/channels/leave", methods=["POST"])
        def leave_channel(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            try:
                data = self.parse_json(body)
                channel = validate_channel_name(data.get("channel"))
                result = self.runtime.leave_channel(channel)
            except (RegistryError, ValueError) as error:
                reason = getattr(error, "reason", str(error))
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": reason}, 400
                )
            except (OSError, RuntimeError, TimeoutError):
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "tracker_unavailable"},
                    503,
                )
            status = 200 if result.get("type") == "CHANNEL_LEAVE_OK" else 404
            return self.http_response(result, status)

        @app.route("/api/chat/send", methods=["POST"])
        def send_chat(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            try:
                data = self.parse_json(body)
                target = validate_peer_id(data.get("to"))
                channel = validate_channel_name(data.get("channel", "general"))
                text = validate_text(data.get("text"))
                result = self.runtime.send_direct(target, text, channel)
            except (RegistryError, ValueError) as error:
                reason = getattr(error, "reason", str(error))
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": reason}, 400
                )
            except (OSError, RuntimeError, TimeoutError):
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "tracker_unavailable"},
                    503,
                )
            status = (
                200
                if result.get("type") == "CHAT_SENT"
                else self._status_for_error(result.get("reason", "delivery_unconfirmed"))
            )
            return self.http_response(result, status)

        @app.route("/api/chat/broadcast", methods=["POST"])
        def broadcast_chat(headers="guest", body="anonymous"):
            if self.session_peer(headers) is None:
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "unauthorized"}, 401
                )
            try:
                data = self.parse_json(body)
                channel = validate_channel_name(data.get("channel", "general"))
                text = validate_text(data.get("text"))
                result = self.runtime.broadcast_channel(channel, text)
            except (RegistryError, ValueError) as error:
                reason = getattr(error, "reason", str(error))
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": reason}, 400
                )
            except (OSError, RuntimeError, TimeoutError):
                return self.http_response(
                    {"v": 1, "type": "ERROR", "reason": "tracker_unavailable"},
                    503,
                )
            status = (
                200
                if result.get("type") == "CHAT_BROADCAST_SENT"
                else self._status_for_error(result.get("reason", "delivery_unconfirmed"))
            )
            return self.http_response(result, status)


def create_collaboration_app(
    ip,
    port,
    *,
    peer_runtime=None,
    file_peer=None,
    uploads=None,
):
    """Start one peer's local StreApRous UI process."""
    collaboration = CollaborationApp(
        peer_runtime,
        file_peer=file_peer,
        uploads=uploads,
    )
    if file_peer is not None and uploads is not None:
        from .file_application import mount_file_routes

        mount_file_routes(collaboration, file_peer, uploads)
    collaboration.app.prepare_address(ip, port)
    collaboration.app.run()
