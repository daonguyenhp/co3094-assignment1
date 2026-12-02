"""One peer's signed UDP discovery and direct-chat runtime."""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from typing import Any, Dict, Mapping, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .channels import ChannelStore
from .identity import (
    IdentityError,
    encode_public_key,
    sign_message,
    verify_message,
)
from .p2p_chat import ChatService, MAX_MESSAGE_SIZE, validate_msg_id
from .registry import RegistryError, validate_peer_id, validate_endpoint

CONTROL_MAX_BYTES = 16 * 1024
MAX_CLOCK_SKEW_SECONDS = 60


def _encode(message: Dict[str, Any]) -> bytes:
    try:
        data = json.dumps(
            message, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid_message") from None
    if len(data) > MAX_MESSAGE_SIZE:
        raise ValueError("message_too_large")
    return data


def _decode(data: bytes) -> Dict[str, Any]:
    if len(data) > CONTROL_MAX_BYTES:
        raise ValueError("message_too_large")
    try:
        message = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid_message") from None
    if (
        not isinstance(message, dict)
        or type(message.get("v")) is not int
        or message["v"] != 1
        or not isinstance(message.get("type"), str)
    ):
        raise ValueError("invalid_message")
    return message


class PeerRuntime:
    """A peer with one fixed identity, tracker lease and direct UDP chat socket."""

    def __init__(
        self,
        peer_id: str,
        bind_address: Tuple[str, int],
        tracker_address: Tuple[str, int],
        private_key: Ed25519PrivateKey,
        peer_public_keys: Mapping[str, Ed25519PublicKey],
        tracker_public_key: Ed25519PublicKey,
        security,
        *,
        heartbeat_seconds: float = 2.0,
        ack_timeout: float = 0.6,
        retry_limit: int = 6,
    ) -> None:
        self.peer_id = validate_peer_id(peer_id)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("invalid_peer_key")
        if not isinstance(tracker_public_key, Ed25519PublicKey):
            raise ValueError("invalid_tracker_key")
        if security is None:
            raise ValueError("payload_encryption_required")
        self.bind_address = (str(bind_address[0]), int(bind_address[1]))
        tracker_ip = socket.gethostbyname(str(tracker_address[0]))
        self.tracker_address = validate_endpoint(
            (tracker_ip, int(tracker_address[1]))
        )
        self.private_key = private_key
        self.peer_public_keys = dict(peer_public_keys)
        self.tracker_public_key = tracker_public_key
        self.security = security
        self.heartbeat_seconds = float(heartbeat_seconds)
        self.ack_timeout = float(ack_timeout)
        self.retry_limit = int(retry_limit)
        if self.heartbeat_seconds <= 0 or self.ack_timeout <= 0 or self.retry_limit < 0:
            raise ValueError("invalid_peer_runtime_config")

        trusted = self.peer_public_keys.get(self.peer_id)
        if trusted is None or encode_public_key(trusted) != encode_public_key(
            private_key.public_key()
        ):
            raise ValueError("peer_key_not_in_allow_list")

        self.channels = ChannelStore()
        self.chat = ChatService(
            peer_id=self.peer_id,
            channels=self.channels,
            forward_fn=self._forward,
            security=self.security,
        )
        self.roster: Dict[str, Dict[str, Any]] = {}
        self.socket: Optional[socket.socket] = None
        self.address: Optional[Tuple[str, int]] = None
        self.error: Optional[str] = None
        self._stop = threading.Event()
        self._reader: Optional[threading.Thread] = None
        self._maintenance: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._pending_control: Dict[str, Dict[str, Any]] = {}
        self._pending_chat: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._registered = threading.Event()

    def start(self):
        """Bind UDP, register with the tracker and start lease maintenance."""
        if self.socket is not None:
            raise RuntimeError("peer_already_started")
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            try:
                udp.ioctl(socket.SIO_UDP_CONNRESET, False)
            except OSError:
                pass
        udp.bind(self.bind_address)
        udp.settimeout(0.2)
        self.socket = udp
        self.address = udp.getsockname()
        self._stop.clear()
        self._reader = threading.Thread(
            target=self._receive_loop, name=f"peer-{self.peer_id}-udp", daemon=True
        )
        self._reader.start()
        try:
            result = self._request("PEER_REGISTER")
            if result.get("type") != "PEER_REGISTER_OK":
                raise RuntimeError(result.get("reason", "registration_failed"))
            self._apply_snapshot(result)
        except Exception:
            self.close()
            raise
        self._registered.set()
        self._maintenance = threading.Thread(
            target=self._maintenance_loop,
            name=f"peer-{self.peer_id}-lease",
            daemon=True,
        )
        self._maintenance.start()
        return self

    def _request(self, message_type: str, **fields) -> Dict[str, Any]:
        if self.socket is None or self._stop.is_set():
            raise RuntimeError("peer_not_running")
        request_id = str(uuid.uuid4())
        request = {
            "v": 1,
            "type": message_type,
            "peer_id": self.peer_id,
            "request_id": request_id,
            "sent_at": int(time.time()),
            **fields,
        }
        wire = _encode(sign_message(request, self.private_key))
        pending = {"event": threading.Event(), "response": None}
        with self._lock:
            self._pending_control[request_id] = pending
        try:
            for _attempt in range(self.retry_limit + 1):
                try:
                    self.socket.sendto(wire, self.tracker_address)
                except ConnectionResetError:
                    pass
                except OSError as exc:
                    if getattr(exc, "winerror", None) != 10054:
                        raise
                if pending["event"].wait(self.ack_timeout):
                    response = pending["response"]
                    if isinstance(response, dict):
                        return response
            raise TimeoutError("tracker_timeout")
        finally:
            with self._lock:
                self._pending_control.pop(request_id, None)

    def refresh(self) -> Dict[str, Any]:
        result = self._request("PEER_LIST")
        if result.get("type") == "PEER_LIST_RESULT":
            self._apply_snapshot(result)
            self.error = None
        return result

    def join_channel(self, channel: str) -> Dict[str, Any]:
        result = self._request("CHANNEL_JOIN", channel=channel)
        if result.get("type") == "CHANNEL_JOIN_OK":
            self._apply_snapshot(result)
        return result

    def leave_channel(self, channel: str) -> Dict[str, Any]:
        result = self._request("CHANNEL_LEAVE", channel=channel)
        if result.get("type") == "CHANNEL_LEAVE_OK":
            self._apply_snapshot(result)
        return result

    def _apply_snapshot(self, result: Dict[str, Any]) -> None:
        peers = result.get("peers")
        if peers is None:
            with self._lock:
                peers = [dict(record) for record in self.roster.values()]
        channels = result.get("channels")
        if not isinstance(peers, list) or not isinstance(channels, list):
            raise RuntimeError("invalid_tracker_snapshot")
        roster: Dict[str, Dict[str, Any]] = {}
        for item in peers:
            if not isinstance(item, dict):
                raise RuntimeError("invalid_tracker_snapshot")
            peer_id = validate_peer_id(item.get("peer_id"))
            key = self.peer_public_keys.get(peer_id)
            if (
                key is None
                or item.get("public_key") != encode_public_key(key)
            ):
                raise RuntimeError("untrusted_roster_key")
            ip, port = validate_endpoint((item.get("ip"), item.get("port")))
            roster[peer_id] = {
                "peer_id": peer_id,
                "ip": ip,
                "port": port,
                "public_key": item["public_key"],
            }
        if self.peer_id not in roster:
            raise RuntimeError("self_missing_from_tracker")

        self.channels.clear()
        for channel_item in channels:
            if not isinstance(channel_item, dict):
                continue
            name = channel_item.get("channel")
            members = channel_item.get("members")
            if not isinstance(name, str) or not isinstance(members, list):
                continue
            try:
                self.channels.ensure_channel(name)
                for member in members:
                    if isinstance(member, dict) and member.get("peer_id") in roster:
                        self.channels.add_member(name, member["peer_id"])
            except RegistryError:
                continue
        self.chat.update_peers(list(roster.values()))
        with self._lock:
            self.roster = roster

    def _maintenance_loop(self):
        while not self._stop.wait(self.heartbeat_seconds):
            try:
                response = self._request("PEER_HEARTBEAT")
                if response.get("type") == "ERROR" and response.get("reason") == "not_registered":
                    response = self._request("PEER_REGISTER")
                    if response.get("type") == "PEER_REGISTER_OK":
                        self._apply_snapshot(response)
                self.refresh()
            except (OSError, RuntimeError, TimeoutError, ValueError):
                self.error = "tracker_unavailable"

    def _receive_loop(self):
        while not self._stop.is_set():
            try:
                data, address = self.socket.recvfrom(CONTROL_MAX_BYTES + 1)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError as exc:
                if getattr(exc, "winerror", None) == 10054:
                    continue
                if not self._stop.is_set():
                    self.error = "udp_socket_error"
                return
            try:
                message = _decode(data)
                if address == self.tracker_address:
                    self._handle_tracker_response(message)
                elif message["type"] == "CHAT_DATA":
                    self._handle_chat_data(message, address)
                elif message["type"] == "CHAT_ACK":
                    self._handle_chat_ack(message, address)
            except (IdentityError, RegistryError, ValueError, TypeError):
                continue
            except Exception:
                self.error = "udp_handler_error"

    def _handle_tracker_response(self, message: Dict[str, Any]) -> None:
        request_id = message.get("request_id")
        if (
            not isinstance(request_id, str)
            or not verify_message(message, self.tracker_public_key)
        ):
            return
        sent_at = message.get("sent_at")
        if (
            type(sent_at) is not int
            or abs(time.time() - sent_at) > MAX_CLOCK_SKEW_SECONDS
        ):
            return
        with self._lock:
            pending = self._pending_control.get(request_id)
            if pending is not None:
                pending["response"] = message
                pending["event"].set()

    def _trusted_peer(self, peer_id: Any, address) -> Optional[Ed25519PublicKey]:
        try:
            identity = validate_peer_id(peer_id)
            endpoint = validate_endpoint(address)
        except RegistryError:
            return None
        with self._lock:
            record = self.roster.get(identity)
        trusted = self.peer_public_keys.get(identity)
        if (
            record is None
            or trusted is None
            or (record["ip"], record["port"]) != endpoint
            or record["public_key"] != encode_public_key(trusted)
        ):
            return None
        return trusted

    def _handle_chat_data(self, message: Dict[str, Any], address) -> None:
        sender = message.get("from")
        public_key = self._trusted_peer(sender, address)
        if public_key is None or not verify_message(message, public_key):
            return
        sent_at = message.get("sent_at")
        msg_id = message.get("msg_id")
        target = message.get("to")
        if (
            target != self.peer_id
            or message.get("kind") not in {"direct", "broadcast"}
            or type(sent_at) is not int
            or abs(time.time() - sent_at) > MAX_CLOCK_SKEW_SECONDS
            or not isinstance(msg_id, str)
            or len(msg_id) > 64
        ):
            return
        result = self.chat.receive_message(
            message.get("payload"),
            expected_from=sender,
            expected_to=target,
            expected_msg_id=msg_id,
            expected_channel=message.get("channel"),
            expected_kind=message.get("kind"),
        )
        ack = {
            "v": 1,
            "type": "CHAT_ACK",
            "from": self.peer_id,
            "to": sender,
            "msg_id": msg_id,
            "result": result.get("type", "ERROR"),
            "reason": result.get("reason"),
            "sent_at": int(time.time()),
        }
        self.socket.sendto(_encode(sign_message(ack, self.private_key)), address)

    def _handle_chat_ack(self, message: Dict[str, Any], address) -> None:
        sender = message.get("from")
        public_key = self._trusted_peer(sender, address)
        if public_key is None or not verify_message(message, public_key):
            return
        if (
            message.get("to") != self.peer_id
            or type(message.get("sent_at")) is not int
            or abs(time.time() - message["sent_at"]) > MAX_CLOCK_SKEW_SECONDS
        ):
            return
        key = (sender, message.get("msg_id"))
        with self._lock:
            pending = self._pending_chat.get(key)
            if pending is not None:
                pending["response"] = message
                pending["event"].set()

    def _forward(self, ip: str, port: int, _path: str, datagram: Dict[str, Any]):
        target = datagram.get("to")
        peer_id = validate_peer_id(target)
        endpoint = validate_endpoint((ip, port))
        with self._lock:
            roster_record = self.roster.get(peer_id)
        if (
            roster_record is None
            or (roster_record["ip"], roster_record["port"]) != endpoint
        ):
            return 409, _encode({"v": 1, "type": "ERROR", "reason": "stale_endpoint"})
        try:
            msg_id = validate_msg_id(datagram.get("msg_id"))
        except RegistryError:
            return 400, _encode({"v": 1, "type": "ERROR", "reason": "invalid_msg_id"})
        signed = sign_message(dict(datagram, sent_at=int(time.time())), self.private_key)
        wire = _encode(signed)
        key = (peer_id, msg_id)
        pending = {"event": threading.Event(), "response": None}
        with self._lock:
            if key in self._pending_chat:
                return 409, _encode({"v": 1, "type": "ERROR", "reason": "message_pending"})
            self._pending_chat[key] = pending
        try:
            for _attempt in range(self.retry_limit + 1):
                self.socket.sendto(wire, endpoint)
                if pending["event"].wait(self.ack_timeout):
                    response = pending["response"]
                    if isinstance(response, dict):
                        return 200, _encode(response)
            return 504, _encode(
                {
                    "v": 1,
                    "type": "ERROR",
                    "reason": "delivery_timeout",
                    "msg_id": msg_id,
                    "to": peer_id,
                }
            )
        finally:
            with self._lock:
                self._pending_chat.pop(key, None)

    def send_direct(self, to_peer_id: str, text: str, channel: str = "general"):
        if to_peer_id not in self.roster:
            result = self.refresh()
            if result.get("type") != "PEER_LIST_RESULT":
                return result
        return self.chat.send_direct(to_peer_id, text, channel)

    def broadcast_channel(self, channel: str, text: str):
        result = self.refresh()
        if result.get("type") != "PEER_LIST_RESULT":
            return result
        members = []
        for member in self.channels.list_members(channel):
            if member["peer_id"] == self.peer_id:
                continue
            endpoint = self.chat.get_connection(member["peer_id"])
            if endpoint is not None:
                members.append(endpoint)
        return self.chat.broadcast_channel(
            channel, text, member_endpoints=members
        )

    def state_snapshot(self) -> Dict[str, Any]:
        state = self.chat.state_snapshot()
        with self._lock:
            state["peers"] = [dict(value) for value in self.roster.values()]
        state["error"] = self.error
        return state

    def close(self):
        if self.socket is None:
            return
        if self._registered.is_set() and not self._stop.is_set():
            try:
                self._request("PEER_UNREGISTER")
            except (OSError, RuntimeError, TimeoutError, ValueError):
                pass
        self._stop.set()
        try:
            self.socket.close()
        except OSError:
            pass
        for thread in (self._reader, self._maintenance):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2)
        self._reader = self._maintenance = None
        self.socket = None
        self._registered.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
