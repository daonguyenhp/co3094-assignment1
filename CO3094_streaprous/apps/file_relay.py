"""Relay authenticated UDP file messages without storing payloads."""

import json
import socket
import threading
import time

from .security import SecurityError
from .file_transfer import (
    IDLE_TIMEOUT,
    MAX_ACTIVE,
    MAX_HISTORY,
    RETENTION,
    FileProtocolError,
    metadata,
    packet,
    valid_peer,
    validate_message,
)

MAX_DATAGRAM = 4096


def decode_datagram(data):
    """Decode a bounded JSON datagram or raise FileProtocolError."""
    if len(data) > MAX_DATAGRAM:
        raise FileProtocolError("message_too_large")
    try:
        message = json.loads(data)
        validate_message(message)
        return message
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise FileProtocolError("invalid_message") from None


def encode_datagram(message):
    """Encode a JSON datagram within the payload limit."""
    data = json.dumps(
        message, ensure_ascii=True, separators=(",", ":")
    ).encode("utf-8")
    if len(data) > MAX_DATAGRAM:
        raise FileProtocolError("message_too_large")
    return data


class FileRelay:
    """Forward messages between authenticated transfer participants.

    authenticate(token, observed_address) returns peer_id or None.
    endpoint_for(peer_id) -> registered UDP address or None.
    send_message(peer_id, dict) returns False on failure, otherwise None
    or a successful result.
    Authentication must check session expiry and the observed endpoint.
    """

    def __init__(
        self, authenticate, endpoint_for, send_message, *, clock=time.monotonic
    ):
        """Configure authentication, endpoint lookup, and delivery."""
        self.authenticate = authenticate
        self.endpoint_for = endpoint_for
        self.send_message = send_message
        self.clock = clock
        self._routes = {}
        self._lock = threading.RLock()

    def _send(self, peer, message):
        try:
            return self.send_message(peer, message) is not False
        except OSError:
            return False

    def _error(self, peer, file_id, reason):
        self._send(
            peer,
            packet("FILE_ERROR", file_id, reason=reason, **{"from": "relay"}),
        )

    def handle_message(self, message, address):
        """Authenticate a datagram and check its direction."""
        try:
            validate_message(message)
        except (FileProtocolError, UnicodeError, TypeError):
            return
        token = message.get("token")
        if not isinstance(token, str) or not token or len(token) > 256:
            return
        peer = self.authenticate(token, address)
        if not valid_peer(peer) or peer == "relay":
            return
        with self._lock:
            self.tick()
            file_id, kind = message["file_id"], message["type"]
            route = self._routes.get(file_id)
            if kind == "FILE_START" and route is None:
                recipient = message["to"]
                if (
                    recipient in {peer, "relay"}
                    or self.endpoint_for(recipient) is None
                ):
                    self._error(peer, file_id, "recipient_unavailable")
                    return
                if len(self._routes) >= MAX_HISTORY or any(
                    sum(
                        not r["done"] and p in (r["sender"], r["receiver"])
                        for r in self._routes.values()
                    )
                    >= MAX_ACTIVE
                    for p in (peer, recipient)
                ):
                    self._error(peer, file_id, "busy")
                    return
                route = dict(
                    sender=peer,
                    receiver=recipient,
                    meta=metadata(message),
                    seen=self.clock(),
                    done=False,
                )
                self._routes[file_id] = route
            if route is None:
                return
            if kind in {"FILE_START", "FILE_CHUNK", "FILE_END"}:
                expected, destination = route["sender"], route["receiver"]
            elif kind in {"FILE_READY", "ACK", "FILE_OK"}:
                expected, destination = route["receiver"], route["sender"]
            elif peer in (route["sender"], route["receiver"]):
                expected = peer
                destination = (
                    route["receiver"]
                    if peer == route["sender"]
                    else route["sender"]
                )
            else:
                return
            if peer != expected:
                return
            if kind == "FILE_START" and (
                message["to"] != destination
                or metadata(message) != route["meta"]
            ):
                self._error(peer, file_id, "metadata_conflict")
                return
            if (
                kind in {"FILE_CHUNK", "ACK"}
                and message["seq"] >= route["meta"]["total_chunks"]
            ):
                self._error(peer, file_id, "invalid_sequence")
                return
            if kind == "FILE_OK" and (message["size"], message["sha256"]) != (
                route["meta"]["size"],
                route["meta"]["sha256"],
            ):
                self._error(peer, file_id, "hash_mismatch")
                return
            if not route["done"]:
                route["seen"] = self.clock()
            if kind in {"FILE_OK", "FILE_ERROR"} and not route["done"]:
                route["done"], route["seen"] = True, self.clock()
            # Exclude credentials and fake IDs from forwarded fields.
            fields = {
                "FILE_START": ("to", "name", "size", "total_chunks", "sha256"),
                "FILE_READY": ("rwnd",),
                "FILE_CHUNK": ("seq", "data"),
                "ACK": ("seq", "rwnd"),
                "FILE_OK": ("size", "sha256"),
                "FILE_ERROR": ("reason",),
            }
            outgoing = packet(
                kind,
                file_id,
                **{key: message[key] for key in fields.get(kind, ())}
            )
            outgoing["from"] = peer
            if self.endpoint_for(destination) is None:
                self._error(peer, file_id, "recipient_unavailable")
            elif not self._send(destination, outgoing):
                self._error(peer, file_id, "send_failed")

    def tick(self):
        """Expire idle routes and notify active participants."""
        with self._lock:
            now = self.clock()
            for file_id, route in list(self._routes.items()):
                if now - route["seen"] >= (
                    RETENTION if route["done"] else IDLE_TIMEOUT
                ):
                    if not route["done"]:
                        for peer in (route["sender"], route["receiver"]):
                            self._error(peer, file_id, "idle_timeout")
                    del self._routes[file_id]

    def close(self):
        """Notify peers of shutdown and discard relay state."""
        with self._lock:
            for file_id, route in self._routes.items():
                if not route["done"]:
                    for peer in (route["sender"], route["receiver"]):
                        self._error(peer, file_id, "shutdown")
            self._routes.clear()


class UdpFileService:
    """Drive UDP reception and timers with one context-managed worker.

    Construct, attach(handler), then start(). Use a FileTransfer or
    FileRelay handler. The service owns a dedicated UDP socket.
    """

    def __init__(
        self,
        bind_address,
        *,
        security=None,
        outbound_context="file-up",
        inbound_context="file-down"
    ):
        """Bind an IPv4 UDP socket without starting the worker."""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.bind(bind_address)
            self.socket.settimeout(0.01)
        except OSError:
            self.socket.close()
            raise
        self.address = self.socket.getsockname()
        self.handler = None
        self._stop = threading.Event()
        self._thread = None
        self.error = None
        self.security = security
        self.outbound_context = outbound_context
        self.inbound_context = inbound_context

    def attach(self, handler):
        """Attach a handler before starting the service."""
        if self._thread is not None:
            raise RuntimeError("already_started")
        self.handler = handler

    def send(self, address, message):
        """Send a JSON datagram and return its byte count."""
        if self.security is not None:
            message = self.security.seal(message, self.outbound_context)
        return self.socket.sendto(encode_datagram(message), address)

    def start(self):
        """Start the worker once and return this service."""
        if (
            self.handler is None
            or self._thread is not None
            or self._stop.is_set()
        ):
            raise RuntimeError("invalid_lifecycle")
        self._thread = threading.Thread(
            target=self._run, name="udp-file", daemon=True
        )
        self._thread.start()
        return self

    def _run(self):
        try:
            while not self._stop.is_set():
                try:
                    data, address = self.socket.recvfrom(MAX_DATAGRAM + 1)
                except (socket.timeout, ConnectionResetError):
                    pass
                else:
                    try:
                        if len(data) > MAX_DATAGRAM:
                            raise FileProtocolError("message_too_large")
                        if self.security is not None:
                            data = encode_datagram(
                                self.security.decode(
                                    data, self.inbound_context
                                )
                            )
                        decode = getattr(
                            self.handler, "decode_datagram", decode_datagram
                        )
                        message = decode(data)
                    except (FileProtocolError, SecurityError):
                        pass
                    else:
                        self.handler.handle_message(message, address)
                self.handler.tick()
        except Exception as error:
            self.error = error
        finally:
            self.handler.close()

    def close(self):
        """Join the worker and close the handler and socket."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        elif self.handler is not None:
            self.handler.close()
        self.socket.close()

    def __enter__(self):
        """Start the service when entering its context."""
        return self.start()

    def __exit__(self, *args):
        """Close the service when leaving its context."""
        self.close()
