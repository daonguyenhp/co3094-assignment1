"""Direct, acknowledged UDP chat state for one immutable peer process."""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from .channels import ChannelStore, DEFAULT_CHANNEL, validate_channel_name
from .registry import RegistryError, validate_peer_id, validate_endpoint
from .security import SecurityError


PROTOCOL_VERSION = 1
MAX_TEXT_LENGTH = 500
MAX_MESSAGE_SIZE = 16 * 1024
MAX_HISTORY = 500

ForwardFn = Callable[[str, int, str, Dict[str, Any]], Tuple[int, bytes]]


def _error(reason: str, **fields) -> Dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "type": "ERROR", "reason": reason, **fields}


def validate_text(text: Any) -> str:
    if not isinstance(text, str) or not text:
        raise RegistryError("invalid_text")
    if len(text) > MAX_TEXT_LENGTH or len(text.encode("utf-8")) > MAX_MESSAGE_SIZE:
        raise RegistryError("text_too_long")
    return text


def validate_msg_id(msg_id: Any) -> str:
    if not isinstance(msg_id, str) or not msg_id.strip() or len(msg_id) > 64:
        raise RegistryError("invalid_msg_id")
    return msg_id


class LocalInbox:
    """Bounded append-only inbox with duplicate suppression by sender and ID."""

    def __init__(self, max_messages: int = MAX_HISTORY) -> None:
        if max_messages < 1:
            raise ValueError("max_messages must be positive")
        self.max_messages = max_messages
        self._lock = threading.RLock()
        self._messages: List[Dict[str, Any]] = []
        self._seen_ids: Dict[Tuple[str, str], Tuple[Any, ...]] = {}
        self._next_id = 1

    def deliver(self, message: Dict[str, Any]) -> Dict[str, Any]:
        msg_id = validate_msg_id(message.get("msg_id"))
        sender = validate_peer_id(message.get("from"))
        key = (sender, msg_id)
        fingerprint = (
            message.get("to"),
            message.get("channel", DEFAULT_CHANNEL),
            message.get("text"),
            message.get("kind", "direct"),
        )
        with self._lock:
            previous = self._seen_ids.get(key)
            if previous is not None and previous != fingerprint:
                return {
                    "v": PROTOCOL_VERSION,
                    "type": "ERROR",
                    "reason": "conflicting_duplicate",
                    "msg_id": msg_id,
                }
            if previous is not None:
                return {
                    "v": PROTOCOL_VERSION,
                    "type": "CHAT_DUP",
                    "msg_id": msg_id,
                    "duplicate": True,
                }
            record = {
                "id": self._next_id,
                "msg_id": msg_id,
                "from": sender,
                "to": message.get("to"),
                "channel": message.get("channel", DEFAULT_CHANNEL),
                "text": message.get("text"),
                "kind": message.get("kind", "direct"),
                "delivery": message.get("delivery", "received"),
                "received_at": time.time(),
            }
            self._next_id += 1
            self._messages.append(record)
            self._seen_ids[key] = fingerprint
            while len(self._messages) > self.max_messages:
                removed = self._messages.pop(0)
                self._seen_ids.pop((removed["from"], removed["msg_id"]), None)
            return {
                "v": PROTOCOL_VERSION,
                "type": "CHAT_DELIVERED",
                "msg_id": msg_id,
                "id": record["id"],
            }

    def pull(self, after_id: int = 0) -> List[Dict[str, Any]]:
        if type(after_id) is not int or after_id < 0:
            raise RegistryError("invalid_after_id")
        with self._lock:
            return [
                dict(item) for item in self._messages if item["id"] > after_id
            ]

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()
            self._seen_ids.clear()
            self._next_id = 1


class ChatService:
    """Keep chat history and send authenticated envelopes through a UDP callback.

    The callback blocks only its caller until a signed peer ACK or bounded
    timeout. The UDP receive loop belongs to PeerRuntime and never performs a
    blocking send operation.
    """

    def __init__(
        self,
        peer_id: Optional[str] = None,
        channels: Optional[ChannelStore] = None,
        forward_fn: Optional[ForwardFn] = None,
        deliver_path: str = "/udp/chat",
        security=None,
        *,
        inbox: Optional[LocalInbox] = None,
    ) -> None:
        self.peer_id = validate_peer_id(peer_id) if peer_id is not None else None
        self.security = security
        self.channels = channels or ChannelStore()
        self.inbox = inbox or LocalInbox()
        self._forward = forward_fn
        self.deliver_path = deliver_path
        self._lock = threading.RLock()
        self._connections: Dict[str, Dict[str, Any]] = {}
        self.file_progress: List[Dict[str, Any]] = []

    def set_identity(self, peer_id: str) -> str:
        """Bind the initially unset test instance; never replace a live identity."""
        identity = validate_peer_id(peer_id)
        with self._lock:
            if self.peer_id is None:
                self.peer_id = identity
            elif self.peer_id != identity:
                raise RegistryError("identity_immutable")
            return self.peer_id

    def connect_peer(self, peer_id: str, ip: str, port: int) -> Dict[str, Any]:
        identity = validate_peer_id(peer_id)
        if identity == self.peer_id:
            raise RegistryError("cannot_connect_self")
        endpoint = validate_endpoint((ip, port))
        with self._lock:
            self._connections[identity] = {
                "peer_id": identity,
                "ip": endpoint[0],
                "port": endpoint[1],
                "connected_at": time.time(),
            }
        return {
            "v": PROTOCOL_VERSION,
            "type": "PEER_CONNECT_OK",
            "peer_id": identity,
            "ip": endpoint[0],
            "port": endpoint[1],
        }

    def update_peers(self, peers: List[Dict[str, Any]]) -> None:
        """Replace cached destinations with the signed tracker roster."""
        updated = {}
        for peer in peers:
            identity = validate_peer_id(peer.get("peer_id"))
            if identity == self.peer_id:
                continue
            endpoint = validate_endpoint((peer.get("ip"), peer.get("port")))
            updated[identity] = {
                "peer_id": identity,
                "ip": endpoint[0],
                "port": endpoint[1],
                "public_key": peer.get("public_key"),
                "connected_at": time.time(),
            }
        with self._lock:
            self._connections = updated

    def list_connections(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {key: value for key, value in record.items() if key != "connected_at"}
                for _peer, record in sorted(self._connections.items())
            ]

    def get_connection(self, peer_id: str) -> Optional[Dict[str, Any]]:
        identity = validate_peer_id(peer_id)
        with self._lock:
            record = self._connections.get(identity)
            return dict(record) if record else None

    def _send_one(
        self,
        *,
        peer_id: str,
        endpoint: Dict[str, Any],
        kind: str,
        channel: str,
        msg_id: str,
        text: str,
    ) -> Dict[str, Any]:
        if self.peer_id is None:
            return _error("identity_required")
        inner = {
            "v": PROTOCOL_VERSION,
            "type": kind,
            "from": self.peer_id,
            "to": peer_id,
            "channel": channel,
            "msg_id": msg_id,
            "text": text,
        }
        try:
            payload = (
                self.security.seal(inner, "chat:" + peer_id)
                if self.security is not None
                else inner
            )
            datagram = {
                "v": PROTOCOL_VERSION,
                "type": "CHAT_DATA",
                "from": self.peer_id,
                "to": peer_id,
                "kind": "broadcast" if kind == "CHAT_BROADCAST" else "direct",
                "channel": channel,
                "msg_id": msg_id,
                "sent_at": int(time.time()),
                "payload": payload,
            }
            if self._forward is None:
                return _error("udp_transport_unavailable", to=peer_id, msg_id=msg_id)
            status, raw = self._forward(
                endpoint["ip"], endpoint["port"], self.deliver_path, datagram
            )
        except Exception:
            return _error("delivery_unavailable", to=peer_id, msg_id=msg_id)

        remote = _safe_json(raw)
        if (
            status != 200
            or not isinstance(remote, dict)
            or remote.get("type") != "CHAT_ACK"
            or remote.get("result") not in {"CHAT_DELIVERED", "CHAT_DUP"}
            or remote.get("msg_id") != msg_id
            or remote.get("from") != peer_id
            or remote.get("to") != self.peer_id
        ):
            return _error("delivery_unconfirmed", to=peer_id, msg_id=msg_id)
        return {
            "v": PROTOCOL_VERSION,
            "type": "CHAT_SENT",
            "msg_id": msg_id,
            "to": peer_id,
            "channel": channel,
            "delivery": remote["result"],
        }

    def send_direct(
        self,
        to_peer_id: str,
        text: str,
        channel: str = DEFAULT_CHANNEL,
        msg_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.peer_id is None:
            return _error("identity_required")
        try:
            target = validate_peer_id(to_peer_id)
            body = validate_text(text)
            channel_name = validate_channel_name(channel)
            message_id = validate_msg_id(msg_id or str(uuid.uuid4()))
        except RegistryError as error:
            return _error(error.reason)
        connection = self.get_connection(target)
        if connection is None:
            return _error("peer_not_discovered", to=target)
        result = self._send_one(
            peer_id=target,
            endpoint=connection,
            kind="CHAT_DIRECT",
            channel=channel_name,
            msg_id=message_id,
            text=body,
        )
        if result["type"] != "CHAT_SENT":
            return result
        self.inbox.deliver(
            {
                "msg_id": message_id,
                "from": self.peer_id,
                "to": target,
                "channel": channel_name,
                "text": body,
                "kind": "direct",
                "delivery": "sent",
            }
        )
        return result

    def broadcast_channel(
        self,
        channel: str,
        text: str,
        msg_id: Optional[str] = None,
        member_endpoints: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        if self.peer_id is None:
            return _error("identity_required")
        try:
            channel_name = validate_channel_name(channel)
            body = validate_text(text)
            message_id = validate_msg_id(msg_id or str(uuid.uuid4()))
            members = self.channels.list_members(channel_name)
        except RegistryError as error:
            return _error(error.reason)
        if self.peer_id not in {member["peer_id"] for member in members}:
            return _error("not_channel_member", channel=channel_name)

        allowed = {
            member["peer_id"]
            for member in members
            if member["peer_id"] != self.peer_id
        }
        endpoints = member_endpoints
        if endpoints is None:
            endpoints = []
            for member in members:
                if member["peer_id"] == self.peer_id:
                    continue
                connection = self.get_connection(member["peer_id"])
                if connection is not None:
                    endpoints.append(connection)

        delivered = []
        failures = []
        for endpoint in endpoints:
            target = endpoint.get("peer_id")
            try:
                target = validate_peer_id(target)
                if target not in allowed:
                    raise RegistryError("not_channel_member")
                result = self._send_one(
                    peer_id=target,
                    endpoint=endpoint,
                    kind="CHAT_BROADCAST",
                    channel=channel_name,
                    msg_id=message_id,
                    text=body,
                )
            except (RegistryError, TypeError, ValueError):
                result = _error("invalid_peer_endpoint")
            (delivered if result.get("type") == "CHAT_SENT" else failures).append(
                target if isinstance(target, str) else "?"
            )

        if not delivered and not failures:
            return _error("no_recipients", channel=channel_name)
        if not failures:
            self.inbox.deliver(
                {
                    "msg_id": message_id,
                    "from": self.peer_id,
                    "to": None,
                    "channel": channel_name,
                    "text": body,
                    "kind": "broadcast",
                    "delivery": "sent",
                }
            )
            return {
                "v": PROTOCOL_VERSION,
                "type": "CHAT_BROADCAST_SENT",
                "msg_id": message_id,
                "channel": channel_name,
                "delivered": delivered,
                "failures": [],
            }
        return _error(
            "partial_delivery",
            msg_id=message_id,
            channel=channel_name,
            delivered=delivered,
            failures=failures,
        )

    def receive_message(
        self,
        message: Dict[str, Any],
        *,
        expected_from: Optional[str] = None,
        expected_to: Optional[str] = None,
        expected_msg_id: Optional[str] = None,
        expected_channel: Optional[str] = None,
        expected_kind: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Decrypt and validate a message after PeerRuntime verifies signature."""
        if self.security is not None:
            try:
                message = self.security.open(
                    message, "chat:" + str(self.peer_id)
                )
            except SecurityError:
                return _error("invalid_envelope")
        if not isinstance(message, dict):
            return _error("invalid_message")
        kind = message.get("type")
        if kind not in {"CHAT_DIRECT", "CHAT_BROADCAST"}:
            return _error("unsupported_type")
        try:
            sender = validate_peer_id(message.get("from"))
            target = validate_peer_id(message.get("to"))
            text = validate_text(message.get("text"))
            msg_id = validate_msg_id(message.get("msg_id"))
            channel = validate_channel_name(message.get("channel", DEFAULT_CHANNEL))
        except RegistryError as error:
            return _error(error.reason)
        if (
            self.peer_id is None
            or target != self.peer_id
            or (expected_to is not None and expected_to != target)
            or (expected_from is not None and expected_from != sender)
            or (expected_msg_id is not None and expected_msg_id != msg_id)
            or (expected_channel is not None and expected_channel != channel)
            or (
                expected_kind is not None
                and expected_kind
                != ("broadcast" if kind == "CHAT_BROADCAST" else "direct")
            )
        ):
            return _error("identity_mismatch")
        if kind == "CHAT_BROADCAST":
            try:
                members = {
                    member["peer_id"]
                    for member in self.channels.list_members(channel)
                }
            except RegistryError as error:
                return _error(error.reason)
            if sender not in members or self.peer_id not in members:
                return _error("not_channel_member")
        return self.inbox.deliver(
            {
                "msg_id": msg_id,
                "from": sender,
                "to": target if kind == "CHAT_DIRECT" else None,
                "channel": channel,
                "text": text,
                "kind": "broadcast" if kind == "CHAT_BROADCAST" else "direct",
            }
        )

    def pull_inbox(self, after_id: int = 0) -> Dict[str, Any]:
        try:
            messages = self.inbox.pull(after_id)
        except RegistryError as error:
            return _error(error.reason)
        return {
            "v": PROTOCOL_VERSION,
            "type": "INBOX_PULL",
            "after_id": after_id,
            "messages": messages,
            "notifications": len(messages),
        }

    def state_snapshot(self) -> Dict[str, Any]:
        return {
            "v": PROTOCOL_VERSION,
            "type": "PEER_STATE",
            "peer_id": self.peer_id,
            "connections": self.list_connections(),
            "channels": self.channels.list_channels(self.peer_id),
            "file_progress": list(self.file_progress),
        }


def _safe_json(raw: bytes) -> Any:
    try:
        if len(raw) > MAX_MESSAGE_SIZE:
            return None
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return None
