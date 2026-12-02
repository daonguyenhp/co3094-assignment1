#
# Channel membership registry for CO3094 Assignment 1.
# Tracker tracks membership only; live chat is never relayed here.
#

"""Channel listing and membership for hybrid P2P chat."""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional

from .registry import RegistryError, validate_peer_id


MAX_CHANNEL_NAME_LENGTH = 32
DEFAULT_CHANNEL = "general"


def validate_channel_name(channel: Any) -> str:
    if not isinstance(channel, str):
        raise RegistryError("invalid_channel")
    value = channel.strip()
    if not value or value != channel or any(ch.isspace() for ch in channel):
        raise RegistryError("invalid_channel")
    if len(channel) > MAX_CHANNEL_NAME_LENGTH:
        raise RegistryError("invalid_channel")
    return channel


class ChannelStore:
    """Thread-safe channel membership store (no message payloads)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        # channel -> { peer_id -> {peer_id, ip, port, joined_at} }
        self._channels: Dict[str, Dict[str, Dict[str, Any]]] = {
            DEFAULT_CHANNEL: {},
        }

    def ensure_channel(self, channel: str) -> str:
        name = validate_channel_name(channel)
        with self._lock:
            self._channels.setdefault(name, {})
            return name

    def add_member(
        self,
        channel: str,
        peer_id: str,
        ip: Optional[str] = None,
        port: Optional[int] = None,
    ) -> Dict[str, Any]:
        name = self.ensure_channel(channel)
        identity = validate_peer_id(peer_id)
        with self._lock:
            members = self._channels[name]
            record = {
                "peer_id": identity,
                "ip": ip,
                "port": port,
                "joined_at": time.monotonic(),
            }
            members[identity] = record
            return {
                "channel": name,
                "peer_id": identity,
                "members": self._member_list(name),
            }

    def remove_member(self, channel: str, peer_id: str) -> Dict[str, Any]:
        name = validate_channel_name(channel)
        identity = validate_peer_id(peer_id)
        with self._lock:
            members = self._channels.get(name)
            if members is None:
                raise RegistryError("channel_not_found")
            if identity not in members:
                raise RegistryError("not_channel_member")
            del members[identity]
            return {
                "channel": name,
                "peer_id": identity,
                "removed": True,
                "members": self._member_list(name),
            }

    def list_channels(self, peer_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            result = []
            for name in sorted(self._channels.keys()):
                members = self._member_list(name)
                if peer_id is not None and peer_id not in {
                    m["peer_id"] for m in members
                }:
                    continue
                result.append(
                    {
                        "channel": name,
                        "members": members,
                    }
                )
            return result

    def list_members(self, channel: str) -> List[Dict[str, Any]]:
        name = validate_channel_name(channel)
        with self._lock:
            if name not in self._channels:
                raise RegistryError("channel_not_found")
            return self._member_list(name)

    def clear(self) -> None:
        with self._lock:
            self._channels = {DEFAULT_CHANNEL: {}}

    def _member_list(self, channel: str) -> List[Dict[str, Any]]:
        members = []
        for peer_id, record in self._channels.get(channel, {}).items():
            item = {"peer_id": peer_id}
            if record.get("ip"):
                item["ip"] = record["ip"]
            if record.get("port") is not None:
                item["port"] = record["port"]
            members.append(item)
        members.sort(key=lambda item: item["peer_id"])
        return members
