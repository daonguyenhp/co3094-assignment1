"""Thread-safe UDP peer registry with endpoint ownership and expiring leases."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


MAX_PEER_ID_LENGTH = 20
_PEER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,19}$")
MIN_LISTEN_PORT = 1
MAX_LISTEN_PORT = 65535
DEFAULT_LEASE_SECONDS = 15.0
MAX_PEERS = 20


class RegistryError(ValueError):
    """Raised when a registry operation is rejected."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def validate_peer_id(peer_id: Any) -> str:
    if not isinstance(peer_id, str):
        raise RegistryError("invalid_peer_id")
    value = peer_id.strip()
    if (
        not value
        or value != peer_id
        or len(value) > MAX_PEER_ID_LENGTH
        or _PEER_ID_PATTERN.fullmatch(value) is None
    ):
        raise RegistryError("invalid_peer_id")
    return value


def validate_listen_port(listen_port: Any) -> int:
    if (
        type(listen_port) is not int
        or not MIN_LISTEN_PORT <= listen_port <= MAX_LISTEN_PORT
    ):
        raise RegistryError("invalid_listen_port")
    return listen_port


def validate_observed_ip(observed_ip: Any) -> str:
    if not isinstance(observed_ip, str):
        raise RegistryError("invalid_observed_ip")
    try:
        address = ipaddress.ip_address(observed_ip)
    except ValueError:
        raise RegistryError("invalid_observed_ip") from None
    if address.is_unspecified:
        raise RegistryError("invalid_observed_ip")
    return str(address)


def validate_endpoint(endpoint: Any) -> Tuple[str, int]:
    if not isinstance(endpoint, (tuple, list)) or len(endpoint) < 2:
        raise RegistryError("invalid_peer_endpoint")
    ip = validate_observed_ip(endpoint[0])
    port = validate_listen_port(endpoint[1])
    return ip, port


class PeerRegistry:
    """Registry of peer endpoints obtained from the UDP receive source.

    A duplicate ID may refresh its endpoint only when the signing key is
    unchanged.
    """

    def __init__(
        self,
        *,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
        max_peers: int = MAX_PEERS,
        clock=time.monotonic,
    ) -> None:
        if lease_seconds <= 0 or type(max_peers) is not int or max_peers < 1:
            raise ValueError("invalid registry config")
        self._lock = threading.RLock()
        self._peers: Dict[str, Dict[str, Any]] = {}
        self.lease_seconds = float(lease_seconds)
        self.max_peers = max_peers
        self.clock = clock

    def _expire_locked(self, now: float) -> List[str]:
        expired = [
            peer_id
            for peer_id, record in self._peers.items()
            if now - record["last_seen"] >= self.lease_seconds
        ]
        for peer_id in expired:
            del self._peers[peer_id]
        return sorted(expired)

    def expire(self) -> List[str]:
        """Remove stale peers and return their IDs for channel cleanup."""
        with self._lock:
            return self._expire_locked(self.clock())

    def register_peer(
        self,
        identity: Any,
        observed_endpoint: Any,
        public_key: str,
    ) -> Dict[str, Any]:
        """Register a signed peer using the actual UDP source endpoint."""
        peer_id = validate_peer_id(identity)
        ip, port = validate_endpoint(observed_endpoint)
        if not isinstance(public_key, str) or not public_key:
            raise RegistryError("invalid_public_key")

        with self._lock:
            now = self.clock()
            self._expire_locked(now)
            old = self._peers.get(peer_id)
            if old is not None and old["public_key"] != public_key:
                raise RegistryError("peer_id_taken")
            if old is None and len(self._peers) >= self.max_peers:
                raise RegistryError("busy")
            record = {
                "peer_id": peer_id,
                "ip": ip,
                "port": port,
                "public_key": public_key,
                "registered_at": old["registered_at"] if old else now,
                "last_seen": now,
            }
            self._peers[peer_id] = record
            return dict(record)

    def touch_peer(
        self,
        identity: Any,
        observed_endpoint: Any,
        public_key: str,
    ) -> Dict[str, Any]:
        """Renew a lease only for the registered key and observed endpoint."""
        peer_id = validate_peer_id(identity)
        endpoint = validate_endpoint(observed_endpoint)
        with self._lock:
            now = self.clock()
            self._expire_locked(now)
            record = self._peers.get(peer_id)
            if record is None:
                raise RegistryError("not_registered")
            if record["public_key"] != public_key:
                raise RegistryError("ownership_denied")
            if (record["ip"], record["port"]) != endpoint:
                raise RegistryError("invalid_endpoint")
            record["last_seen"] = now
            return dict(record)

    def unregister_peer(
        self,
        identity: Any,
        observed_endpoint: Any,
        public_key: str,
    ) -> Dict[str, Any]:
        """Remove a peer only when its signature and endpoint both match."""
        peer_id = validate_peer_id(identity)
        endpoint = validate_endpoint(observed_endpoint)
        with self._lock:
            self._expire_locked(self.clock())
            record = self._peers.get(peer_id)
            if record is None:
                raise RegistryError("not_registered")
            if record["public_key"] != public_key:
                raise RegistryError("ownership_denied")
            if (record["ip"], record["port"]) != endpoint:
                raise RegistryError("invalid_endpoint")
            del self._peers[peer_id]
            return self._public_record(record)

    @staticmethod
    def _public_record(record: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "peer_id": record["peer_id"],
            "ip": record["ip"],
            "port": record["port"],
            "public_key": record["public_key"],
        }

    def list_peers(self, exclude_identity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return current endpoints and keys without secrets or lease metadata."""
        exclude = validate_peer_id(exclude_identity) if exclude_identity else None
        with self._lock:
            return [
                self._public_record(self._peers[peer_id])
                for peer_id in sorted(self._peers)
                if peer_id != exclude
            ]

    def get_peer(self, identity: Any) -> Optional[Dict[str, Any]]:
        peer_id = validate_peer_id(identity)
        with self._lock:
            record = self._peers.get(peer_id)
            return self._public_record(record) if record else None

    def clear(self) -> None:
        with self._lock:
            self._peers.clear()
