"""UDP tracker service for signed discovery and channel control."""

from __future__ import annotations

import socket
import threading
import time
from typing import Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .discovery_handlers import (
    MAX_MESSAGE_SIZE,
    DiscoveryService,
    encode_control_message,
)
from .identity import sign_message
from .registry import PeerRegistry
from .channels import ChannelStore


class TrackerService:
    """Receive UDP control requests and return tracker-signed responses."""

    def __init__(
        self,
        bind_address,
        tracker_private_key: Ed25519PrivateKey,
        peer_public_keys: Mapping[str, Ed25519PublicKey],
        *,
        registry: Optional[PeerRegistry] = None,
        channels: Optional[ChannelStore] = None,
        clock=time.time,
    ) -> None:
        if not isinstance(tracker_private_key, Ed25519PrivateKey):
            raise ValueError("invalid_tracker_key")
        self.tracker_private_key = tracker_private_key
        self.discovery = DiscoveryService(
            registry=registry,
            channels=channels,
            peer_public_keys=peer_public_keys,
            clock=clock,
        )
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            try:
                self.socket.ioctl(socket.SIO_UDP_CONNRESET, False)
            except OSError:
                pass
        self.socket.bind(bind_address)
        self.socket.settimeout(0.25)
        self.address = self.socket.getsockname()
        self.error = None
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("tracker_already_started")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="co3094-udp-tracker", daemon=True
        )
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            try:
                data, address = self.socket.recvfrom(MAX_MESSAGE_SIZE + 1)
            except socket.timeout:
                self.discovery.cleanup_expired()
                continue
            except ConnectionResetError:
                continue
            except OSError as exc:
                if getattr(exc, "winerror", None) == 10054:
                    continue
                if not self._stop.is_set():
                    self.error = "socket_error"
                return
            try:
                response = self.discovery.handle_message(data, address)
                response["sent_at"] = int(time.time())
                signed = sign_message(response, self.tracker_private_key)
                self.socket.sendto(encode_control_message(signed), address)
            except (OSError, ValueError):
                # Malformed datagrams and transient send failures are isolated
                # to their sender and must not stop the tracker loop.
                continue
            except Exception:
                self.error = "handler_error"
                continue

    def close(self):
        self._stop.set()
        try:
            self.socket.close()
        except OSError:
            pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2)
        self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
