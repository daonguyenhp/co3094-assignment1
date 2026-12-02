"""Signed UDP tracker control protocol and peer/channel state transitions."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, Mapping, Optional, Tuple

from .channels import ChannelStore, DEFAULT_CHANNEL
from .identity import Ed25519PublicKey, encode_public_key, verify_message
from .registry import PeerRegistry, RegistryError, validate_peer_id

PROTOCOL_VERSION = 1
MAX_MESSAGE_SIZE = 16 * 1024
MAX_CLOCK_SKEW_SECONDS = 60
REPLAY_RETENTION_SECONDS = 120
CONTROL_TYPES = {
    "PEER_REGISTER",
    "PEER_LIST",
    "PEER_HEARTBEAT",
    "PEER_UNREGISTER",
    "CHANNEL_JOIN",
    "CHANNEL_LEAVE",
    "CHANNEL_LIST",
}


def _error(reason: str, request_id: Optional[str] = None) -> Dict[str, Any]:
    result = {"v": PROTOCOL_VERSION, "type": "ERROR", "reason": reason}
    if request_id:
        result["request_id"] = request_id
    return result


def _decode_message(data: Any) -> Dict[str, Any]:
    if isinstance(data, dict):
        message = data
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > MAX_MESSAGE_SIZE:
            raise RegistryError("message_too_large")
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RegistryError("invalid_json") from None
    elif isinstance(data, str):
        if len(data.encode("utf-8")) > MAX_MESSAGE_SIZE:
            raise RegistryError("message_too_large")
        try:
            message = json.loads(data)
        except json.JSONDecodeError:
            raise RegistryError("invalid_json") from None
    else:
        raise RegistryError("invalid_message")
    if not isinstance(message, dict):
        raise RegistryError("invalid_message")
    if type(message.get("v")) is not int or message["v"] != PROTOCOL_VERSION:
        raise RegistryError("unsupported_version")
    if message.get("type") not in CONTROL_TYPES:
        raise RegistryError("unsupported_type")
    return message


def encode_control_message(message: Dict[str, Any]) -> bytes:
    """Encode one bounded tracker response."""
    try:
        payload = json.dumps(
            message, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise RegistryError("invalid_message") from None
    if len(payload) > MAX_MESSAGE_SIZE:
        raise RegistryError("message_too_large")
    return payload


class DiscoveryService:
    """Apply signed UDP control requests to one tracker registry."""

    def __init__(
        self,
        registry: Optional[PeerRegistry] = None,
        channels: Optional[ChannelStore] = None,
        peer_public_keys: Optional[Mapping[str, Ed25519PublicKey]] = None,
        *,
        clock=time.time,
    ) -> None:
        self.registry = registry or PeerRegistry()
        self.channels = channels or ChannelStore()
        self.peer_public_keys = dict(peer_public_keys or {})
        self.clock = clock
        self._responses: Dict[
            Tuple[str, str], Tuple[Tuple[str, int], bytes, Dict[str, Any], float]
        ] = {}

    def _prune(self, now: float) -> None:
        for key, record in list(self._responses.items()):
            if record[3] <= now:
                del self._responses[key]

    def cleanup_expired(self) -> list[str]:
        """Expire peer leases and remove their channel membership."""
        expired = self.registry.expire()
        for peer_id in expired:
            for channel in self.channels.list_channels():
                try:
                    self.channels.remove_member(channel["channel"], peer_id)
                except RegistryError:
                    pass
        self._prune(self.clock())
        return expired

    def handle_message(self, data: Any, address: Any) -> Dict[str, Any]:
        """Validate signature/source ownership before changing tracker state."""
        try:
            message = _decode_message(data)
            request_id = message.get("request_id")
            peer_id = validate_peer_id(message.get("peer_id"))
            if (
                not isinstance(request_id, str)
                or not request_id
                or len(request_id) > 64
            ):
                raise RegistryError("invalid_request_id")
            sent_at = message.get("sent_at")
            if (
                type(sent_at) is not int
                or abs(self.clock() - sent_at) > MAX_CLOCK_SKEW_SECONDS
            ):
                raise RegistryError("stale_request")
            public_key = self.peer_public_keys.get(peer_id)
            if public_key is None or not verify_message(message, public_key):
                raise RegistryError("invalid_signature")
            if (
                not isinstance(address, (tuple, list))
                or len(address) < 2
            ):
                raise RegistryError("invalid_peer_endpoint")
            source = (str(address[0]), int(address[1]))
            now = self.clock()
            self.cleanup_expired()
            replay_key = (peer_id, request_id)
            canonical = json.dumps(
                {key: value for key, value in message.items() if key != "signature"},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            cached = self._responses.get(replay_key)
            if cached is not None:
                cached_source, cached_canonical, response, _expiry = cached
                if cached_source != source or cached_canonical != canonical:
                    return _error("replay_rejected", request_id)
                return dict(response)
            response = self._dispatch(message, source, public_key)
            response["request_id"] = request_id
            self._responses[replay_key] = (
                source,
                canonical,
                dict(response),
                now + REPLAY_RETENTION_SECONDS,
            )
            return response
        except (RegistryError, TypeError, ValueError, OverflowError) as error:
            reason = getattr(error, "reason", "invalid_message")
            request_id = (
                data.get("request_id")
                if isinstance(data, dict) and isinstance(data.get("request_id"), str)
                else None
            )
            return _error(reason, request_id)

    def _dispatch(
        self,
        message: Dict[str, Any],
        source: Tuple[str, int],
        public_key: Ed25519PublicKey,
    ) -> Dict[str, Any]:
        peer_id = message["peer_id"]
        key_text = encode_public_key(public_key)
        kind = message["type"]

        if kind == "PEER_REGISTER":
            peer = self.registry.register_peer(peer_id, source, key_text)
            self.channels.add_member(DEFAULT_CHANNEL, peer_id)
            return {
                "v": PROTOCOL_VERSION,
                "type": "PEER_REGISTER_OK",
                "peer_id": peer_id,
                "peers": self.registry.list_peers(),
                "channels": self.channels.list_channels(peer_id),
            }

        self.registry.touch_peer(peer_id, source, key_text)

        if kind == "PEER_LIST":
            return {
                "v": PROTOCOL_VERSION,
                "type": "PEER_LIST_RESULT",
                "peers": self.registry.list_peers(),
                "channels": self.channels.list_channels(peer_id),
            }
        if kind == "PEER_HEARTBEAT":
            return {
                "v": PROTOCOL_VERSION,
                "type": "PEER_HEARTBEAT_OK",
                "peer_id": peer_id,
                "lease_seconds": int(self.registry.lease_seconds),
            }
        if kind == "PEER_UNREGISTER":
            self.registry.unregister_peer(peer_id, source, key_text)
            for channel in self.channels.list_channels():
                try:
                    self.channels.remove_member(channel["channel"], peer_id)
                except RegistryError:
                    pass
            return {
                "v": PROTOCOL_VERSION,
                "type": "PEER_UNREGISTER_OK",
                "peer_id": peer_id,
            }
        if kind == "CHANNEL_JOIN":
            joined = self.channels.add_member(
                message.get("channel"), peer_id
            )
            return {
                "v": PROTOCOL_VERSION,
                "type": "CHANNEL_JOIN_OK",
                "peer_id": peer_id,
                "channel": joined["channel"],
                "members": joined["members"],
                "channels": self.channels.list_channels(peer_id),
            }
        if kind == "CHANNEL_LEAVE":
            result = self.channels.remove_member(
                message.get("channel"), peer_id
            )
            return {
                "v": PROTOCOL_VERSION,
                "type": "CHANNEL_LEAVE_OK",
                "peer_id": peer_id,
                "channel": result["channel"],
                "channels": self.channels.list_channels(peer_id),
            }
        if kind == "CHANNEL_LIST":
            return {
                "v": PROTOCOL_VERSION,
                "type": "CHANNEL_LIST_RESULT",
                "channels": self.channels.list_channels(peer_id),
            }
        return _error("unsupported_type")
