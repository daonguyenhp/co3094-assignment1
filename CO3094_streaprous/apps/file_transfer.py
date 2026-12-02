"""Transfer files reliably over UDP through an authenticated relay."""

import base64
import binascii
import errno
import hashlib
import math
import os
import re
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .congestion_control import CongestionConfig, CongestionController

CHUNK_SIZE = 512
RECEIVER_WINDOW_CHUNKS = 4
RECEIVER_WINDOW_BYTES = CHUNK_SIZE * RECEIVER_WINDOW_CHUNKS
MAX_RECEIVER_WINDOW_BYTES = 65535
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_ACTIVE = 4
MAX_HISTORY = 128
IDLE_TIMEOUT = 30.0
RETENTION = 30.0
MIN_RTO = 0.05
MAX_RTO = 2.0
FILE_TYPES = frozenset(
    {
        "FILE_START",
        "FILE_READY",
        "FILE_CHUNK",
        "ACK",
        "FILE_END",
        "FILE_OK",
        "FILE_ERROR",
    }
)
TERMINAL = {"complete", "failed"}


class FileProtocolError(ValueError):
    """Indicate an invalid file-transfer message or unsafe filename."""


def valid_peer(value):
    """Check peer ID length and reject control characters."""
    return (
        isinstance(value, str)
        and 0 < len(value.encode("utf-8")) <= 64
        and not any(ord(c) < 32 for c in value)
    )


def validate_name(name):
    """Raise FileProtocolError for unsafe or nonportable basenames."""
    if (
        not isinstance(name, str)
        or not name
        or len(name.encode("utf-8")) > 255
        or ".." in name
        or name.endswith((".", " "))
        or any(c in '<>:"/\\|?*' or ord(c) < 32 for c in name)
        or name.split(".")[0].upper()
        in {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            *("COM%d" % i for i in range(1, 10)),
            *("LPT%d" % i for i in range(1, 10)),
        }
    ):
        raise FileProtocolError("invalid_name")


def validate_message(message):
    """Validate before allocating transfer state or touching a file."""
    if (
        not isinstance(message, dict)
        or type(message.get("v")) is not int
        or message["v"] != 1
        or message.get("type") not in FILE_TYPES
    ):
        raise FileProtocolError("invalid_message")
    file_id = message.get("file_id")
    try:
        if not isinstance(file_id, str) or str(uuid.UUID(file_id)) != file_id:
            raise ValueError
    except (ValueError, AttributeError):
        raise FileProtocolError("invalid_file_id") from None
    kind = message["type"]
    if kind in {"FILE_START", "FILE_OK"}:
        size = message.get("size")
        digest = message.get("sha256")
        if (
            type(size) is not int
            or not 0 <= size <= MAX_FILE_SIZE
            or not isinstance(digest, str)
            or re.fullmatch("[0-9a-f]{64}", digest) is None
        ):
            raise FileProtocolError("invalid_metadata")
    if kind == "FILE_START":
        validate_name(message.get("name"))
        if (
            not valid_peer(message.get("to"))
            or type(message.get("total_chunks")) is not int
            or message["total_chunks"]
            != math.ceil(message["size"] / CHUNK_SIZE)
        ):
            raise FileProtocolError("invalid_metadata")
    if kind in {"FILE_READY", "ACK"}:
        rwnd = message.get("rwnd")
        if (
            type(rwnd) is not int
            or not CHUNK_SIZE <= rwnd <= MAX_RECEIVER_WINDOW_BYTES
            or rwnd % CHUNK_SIZE
        ):
            raise FileProtocolError("invalid_rwnd")
    if kind in {"FILE_CHUNK", "ACK"}:
        if type(message.get("seq")) is not int or not 0 <= message[
            "seq"
        ] < math.ceil(MAX_FILE_SIZE / CHUNK_SIZE):
            raise FileProtocolError("invalid_sequence")
    if kind == "FILE_CHUNK":
        data = message.get("data")
        try:
            if not isinstance(data, str) or len(data) > 684:
                raise ValueError
            raw = base64.b64decode(data, validate=True)
            if not 0 < len(raw) <= CHUNK_SIZE:
                raise ValueError
        except (ValueError, binascii.Error):
            raise FileProtocolError("invalid_chunk") from None
    if kind == "FILE_ERROR":
        reason = message.get("reason")
        if (
            not isinstance(reason, str)
            or re.fullmatch("[a-z_]{1,64}", reason) is None
        ):
            raise FileProtocolError("invalid_reason")
    return message


def metadata(message):
    """Extract immutable metadata from a validated START message."""
    return {
        key: message[key] for key in ("name", "size", "total_chunks", "sha256")
    }


def packet(kind, file_id, **fields):
    """Build a versioned message with the supplied fields."""
    return dict(v=1, type=kind, file_id=file_id, **fields)


@dataclass
class _PendingChunk:
    """Track an unacknowledged chunk for retry and Karn-safe RTT sampling."""

    sent_at: float
    retries: int = 0


@dataclass
class _Transfer:
    """Store transfer metadata, progress, retries, and file handles."""

    file_id: str
    peer: str
    direction: str
    meta: dict
    state: str
    progress_at: float
    started_at: float = 0.0
    data: bytes = b""
    acked: set = field(default_factory=set)
    pending: dict = field(default_factory=dict)
    next_seq: int = 0
    controller: object = None
    rwnd_bytes: int = 0
    application_limited: bool = False
    srtt: object = None
    rttvar: object = None
    rto: float = 0.5
    recovery_end: int = 0
    retransmissions: int = 0
    control: dict = field(default_factory=dict)
    control_at: float = 0.0
    control_retries: int = 0
    stream: object = None
    directory: object = None
    temporary: object = None
    path: object = None
    reason: object = None
    finished_at: object = None
    bytes_acked: int = 0


class FileTransfer:
    """Manage bounded incoming and outgoing transfers through a relay.

    The send_message callback sends a dict without waiting for a reply.
    Drive handle_message and tick from one UDP worker, such as
    UdpFileService. UI methods are thread-safe.
    """

    def __init__(
        self,
        peer_id,
        send_message,
        download_dir,
        relay_address,
        *,
        retry_timeout=0.5,
        retry_limit=10,
        clock=time.monotonic,
        congestion_algorithm="cubic",
        receive_window_bytes=RECEIVER_WINDOW_BYTES,
    ):
        """Configure identity, relay I/O, downloads, and retries."""
        algorithm = (
            congestion_algorithm.strip().lower()
            if isinstance(congestion_algorithm, str)
            else None
        )
        if (
            not valid_peer(peer_id)
            or peer_id == "relay"
            or retry_timeout <= 0
            or retry_limit < 0
            or algorithm not in CongestionController.SUPPORTED_ALGORITHMS
            or type(receive_window_bytes) is not int
            or not CHUNK_SIZE <= receive_window_bytes <= MAX_RECEIVER_WINDOW_BYTES
            or receive_window_bytes % CHUNK_SIZE
        ):
            raise ValueError("invalid transfer configuration")
        self.peer_id = peer_id
        self.send_message = send_message
        self.download_dir = Path(download_dir).resolve()
        self.relay_address = relay_address
        self.retry_timeout = retry_timeout
        self.retry_limit = retry_limit
        self.clock = clock
        self.congestion_algorithm = algorithm
        # This is a static per-transfer receiver credit, not live buffer state.
        self.receive_window_bytes = receive_window_bytes
        self._transfers = {}
        self._lock = threading.RLock()
        self._closed = False

    def _prune(self, now):
        for file_id, transfer in list(self._transfers.items()):
            if (
                transfer.finished_at is not None
                and now - transfer.finished_at >= RETENTION
            ):
                del self._transfers[file_id]

    def _has_room(self):
        return (
            len(self._transfers) < MAX_HISTORY
            and sum(t.state not in TERMINAL for t in self._transfers.values())
            < MAX_ACTIVE
        )

    def _send(self, message):
        try:
            self.send_message(message)
        except OSError:
            # Retry failed sends as if the datagram were lost.
            pass

    @staticmethod
    def _chunk_size(transfer, seq):
        return min(
            CHUNK_SIZE,
            max(0, transfer.meta["size"] - seq * CHUNK_SIZE),
        )

    def _in_flight_bytes(self, transfer):
        return sum(self._chunk_size(transfer, seq) for seq in transfer.pending)

    @staticmethod
    def _update_rtt(transfer, sample):
        """Update RFC 6298 SRTT/RTO from a non-retransmitted chunk ACK."""
        if sample <= 0:
            return
        if transfer.srtt is None:
            transfer.srtt = sample
            transfer.rttvar = sample / 2.0
        else:
            transfer.rttvar = (
                0.75 * transfer.rttvar
                + 0.25 * abs(transfer.srtt - sample)
            )
            transfer.srtt = 0.875 * transfer.srtt + 0.125 * sample
        transfer.rto = min(
            MAX_RTO,
            max(MIN_RTO, transfer.srtt + 4.0 * transfer.rttvar),
        )

    def _is_application_limited(self, transfer):
        if transfer.controller is None:
            return False
        in_flight = self._in_flight_bytes(transfer)
        has_unsent_data = transfer.next_seq < transfer.meta["total_chunks"]
        receiver_blocked = in_flight >= transfer.rwnd_bytes
        return (
            in_flight < transfer.controller.cwnd_bytes
            and (not has_unsent_data or receiver_blocked)
        )

    def send_file(self, to, path, filename=None):
        """Queue a file snapshot and return its UUID immediately.

        Raise ValueError for an invalid recipient or oversized source,
        Raise RuntimeError if closed or busy, and OSError on source I/O.
        """
        if not valid_peer(to) or to == self.peer_id:
            raise ValueError("invalid_recipient")
        path = Path(path)
        safe_name = filename if filename is not None else path.name
        validate_name(safe_name)
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("not_a_regular_file")
        with self._lock:
            self._prune(self.clock())
            if self._closed:
                raise RuntimeError("closed")
            if not self._has_room():
                raise RuntimeError("busy")
            with path.open("rb") as source:
                data = source.read(MAX_FILE_SIZE + 1)
            if len(data) > MAX_FILE_SIZE:
                raise ValueError("file_too_large")
            file_id = str(uuid.uuid4())
            info = dict(
                name=safe_name,
                size=len(data),
                total_chunks=math.ceil(len(data) / CHUNK_SIZE),
                sha256=hashlib.sha256(data).hexdigest(),
            )
            started_at = self.clock()
            transfer = _Transfer(
                file_id,
                to,
                "send",
                info,
                "starting",
                started_at,
                started_at=started_at,
                data=data,
                controller=CongestionController(
                    self.congestion_algorithm,
                    config=CongestionConfig(mss=CHUNK_SIZE),
                ),
                rto=self.retry_timeout,
            )
            self._transfers[file_id] = transfer
            self._control(
                transfer, packet("FILE_START", file_id, to=to, **info)
            )
            return file_id

    def get_transfer(self, file_id):
        """Return a status snapshot, or None for an unknown ID."""
        with self._lock:
            t = self._transfers.get(file_id)
            if t is None:
                return None
            now = self.clock()
            elapsed = max(
                0.0,
                (t.finished_at if t.finished_at is not None else now)
                - t.started_at,
            )
            status = dict(
                file_id=t.file_id,
                direction=t.direction,
                peer=t.peer,
                name=t.meta["name"],
                total_bytes=t.meta["size"],
                bytes_acked=t.bytes_acked,
                progress=(
                    100.0
                    if t.state == "complete"
                    else (
                        100.0 * t.bytes_acked / t.meta["size"]
                        if t.meta["size"]
                        else 0.0
                    )
                ),
                state=t.state,
                reason=t.reason,
                path=str(t.path) if t.path else None,
                algorithm=(
                    t.controller.algorithm if t.controller is not None else None
                ),
                cwnd_bytes=(
                    t.controller.cwnd_bytes
                    if t.controller is not None
                    else None
                ),
                ssthresh_bytes=(
                    t.controller.ssthresh_bytes
                    if t.controller is not None
                    else None
                ),
                rwnd_bytes=(
                    t.rwnd_bytes
                    if t.direction == "send"
                    else self.receive_window_bytes
                ),
                in_flight_bytes=self._in_flight_bytes(t),
                rtt_seconds=t.srtt,
                rto_seconds=t.rto,
                retransmissions=t.retransmissions,
                elapsed_seconds=elapsed,
                throughput_bytes_per_second=(
                    t.bytes_acked / elapsed if elapsed > 0 else None
                ),
            )
            if t.controller is not None:
                status.update(
                    t.controller.snapshot(
                        rwnd_bytes=t.rwnd_bytes,
                        in_flight_bytes=self._in_flight_bytes(t),
                        rtt_seconds=t.srtt,
                        rto_seconds=t.rto,
                        retransmissions=t.retransmissions,
                        delivered_bytes=t.bytes_acked,
                        elapsed_seconds=elapsed,
                    )
                )
            return status

    def list_transfers(self):
        """Return retained transfer snapshots for UI polling."""
        with self._lock:
            return [self.get_transfer(key) for key in self._transfers]

    def _control(self, t, message):
        t.control, t.control_at, t.control_retries = message, self.clock(), 0
        self._send(message)

    def _fail(self, t, reason, notify=True):
        if t.state in TERMINAL:
            return
        t.state, t.reason, t.finished_at = "failed", reason, self.clock()
        t.data, t.pending = b"", {}
        if t.stream is not None:
            try:
                t.stream.close()
            except OSError:
                pass
            t.stream = None
        if t.directory is not None:
            try:
                if t.temporary is not None:
                    t.temporary.unlink(missing_ok=True)
                if t.path is not None:
                    t.path.unlink(missing_ok=True)
                try:
                    t.directory.rmdir()
                except OSError as error:
                    if error.errno not in {errno.ENOTEMPTY, errno.EEXIST}:
                        raise
            except OSError:
                t.reason = "cleanup_failed"
        if notify:
            self._send(packet("FILE_ERROR", t.file_id, reason=t.reason))

    def _receive_start(self, message):
        file_id, sender = message["file_id"], message["from"]
        existing = self._transfers.get(file_id)
        if existing is not None:
            if (
                existing.direction != "receive"
                or existing.peer != sender
                or existing.meta != metadata(message)
            ):
                self._send(
                    packet("FILE_ERROR", file_id, reason="metadata_conflict")
                )
            elif existing.state == "failed":
                self._send(
                    packet("FILE_ERROR", file_id, reason=existing.reason)
                )
            else:
                self._send(
                    packet(
                        "FILE_READY",
                        file_id,
                        rwnd=self.receive_window_bytes,
                    )
                )
            return
        if message["to"] != self.peer_id or not self._has_room():
            self._send(packet("FILE_ERROR", file_id, reason="busy"))
            return
        started_at = self.clock()
        t = _Transfer(
            file_id,
            sender,
            "receive",
            metadata(message),
            "receiving",
            started_at,
            started_at=started_at,
            rwnd_bytes=self.receive_window_bytes,
            rto=self.retry_timeout,
        )
        self._transfers[file_id] = t
        try:
            self.download_dir.mkdir(parents=True, exist_ok=True)
            directory = self.download_dir / file_id
            # Exclusive creation also rejects pre-existing symlinks.
            directory.mkdir()
            t.directory = directory
            t.temporary = directory / (
                "payload.tmp"
                if t.meta["name"] == "payload.part"
                else "payload.part"
            )
            t.stream = t.temporary.open("x+b")
        except OSError:
            self._fail(t, "io_error")
            return
        self._send(
            packet(
                "FILE_READY",
                file_id,
                rwnd=self.receive_window_bytes,
            )
        )

    def handle_message(self, message, address):
        """Process a peer message from the configured relay only."""
        if address != self.relay_address:
            return
        with self._lock:
            if self._closed:
                return
            try:
                validate_message(message)
                if not valid_peer(message.get("from")):
                    return
            except (FileProtocolError, UnicodeError, TypeError):
                return
            self._prune(self.clock())
            if message["type"] == "FILE_START":
                self._receive_start(message)
                return
            t = self._transfers.get(message["file_id"])
            if t is None or (
                message["from"] != t.peer
                and not (
                    message["type"] == "FILE_ERROR"
                    and message["from"] == "relay"
                )
            ):
                return
            kind = message["type"]
            if t.state == "failed":
                if kind != "FILE_ERROR":
                    self._send(
                        packet("FILE_ERROR", t.file_id, reason=t.reason)
                    )
                return
            if t.state == "complete":
                if t.direction == "receive" and kind == "FILE_END":
                    self._send(
                        packet(
                            "FILE_OK",
                            t.file_id,
                            size=t.meta["size"],
                            sha256=t.meta["sha256"],
                        )
                    )
                return
            if kind == "FILE_ERROR":
                self._fail(t, message["reason"], notify=False)
                return
            if t.direction == "send":
                self._handle_sender(t, message)
            else:
                try:
                    self._handle_receiver(t, message)
                except OSError:
                    self._fail(t, "io_error")

    def _handle_sender(self, t, message):
        kind = message["type"]
        if kind == "FILE_READY" and t.state == "starting":
            t.rwnd_bytes = message["rwnd"]
            t.state, t.progress_at = "sending", self.clock()
        elif kind == "ACK" and t.state == "sending":
            t.rwnd_bytes = message["rwnd"]
            seq = message["seq"]
            if seq in t.pending:
                pending = t.pending.pop(seq)
                now = self.clock()
                chunk_bytes = self._chunk_size(t, seq)
                if pending.retries == 0:
                    self._update_rtt(t, now - pending.sent_at)
                t.controller.on_ack(
                    chunk_bytes,
                    rtt_seconds=t.srtt or self.retry_timeout,
                    application_limited=t.application_limited,
                    now=now,
                )
                t.acked.add(seq)
                t.bytes_acked += chunk_bytes
                t.progress_at = now
        elif kind == "FILE_OK" and t.state == "finishing":
            if (message["size"], message["sha256"]) != (
                t.meta["size"],
                t.meta["sha256"],
            ):
                self._fail(t, "hash_mismatch")
                return
            t.state, t.finished_at, t.data = "complete", self.clock(), b""

    def _handle_receiver(self, t, message):
        kind = message["type"]
        if kind == "FILE_CHUNK":
            seq = message["seq"]
            data = base64.b64decode(message["data"], validate=True)
            expected = min(CHUNK_SIZE, t.meta["size"] - seq * CHUNK_SIZE)
            if seq >= t.meta["total_chunks"] or len(data) != expected:
                self._fail(t, "invalid_chunk")
                return
            t.stream.seek(seq * CHUNK_SIZE)
            if seq in t.acked:
                if t.stream.read(expected) != data:
                    self._fail(t, "chunk_conflict")
                    return
            else:
                if t.stream.write(data) != len(data):
                    raise OSError("short write")
                t.stream.flush()
                t.acked.add(seq)
                t.bytes_acked += len(data)
                t.progress_at = self.clock()
            self._send(
                packet(
                    "ACK",
                    t.file_id,
                    seq=seq,
                    rwnd=self.receive_window_bytes,
                )
            )
        elif kind == "FILE_END":
            if len(t.acked) != t.meta["total_chunks"]:
                self._fail(t, "incomplete_file")
                return
            t.stream.flush()
            t.stream.seek(0)
            if hasattr(hashlib, "file_digest"):
                digest = hashlib.file_digest(t.stream, "sha256").hexdigest()
            else:
                hasher = hashlib.sha256()
                while chunk := t.stream.read(65536):
                    hasher.update(chunk)
                digest = hasher.hexdigest()
            if (
                os.fstat(t.stream.fileno()).st_size != t.meta["size"]
                or digest != t.meta["sha256"]
            ):
                self._fail(t, "hash_mismatch")
                return
            os.fsync(t.stream.fileno())
            t.stream.close()
            t.stream = None
            destination = t.directory / t.meta["name"]
            # Hard links publish atomically without overwriting files.
            os.link(t.temporary, destination)
            t.path = destination
            t.temporary.unlink()
            t.state, t.finished_at = "complete", self.clock()
            self._send(
                packet(
                    "FILE_OK", t.file_id, size=t.meta["size"], sha256=digest
                )
            )

    def tick(self):
        """Advance retries and expire stalled transfers."""
        with self._lock:
            if self._closed:
                return
            now = self.clock()
            self._prune(now)
            for t in list(self._transfers.values()):
                if t.state in TERMINAL:
                    continue
                if now - t.progress_at >= IDLE_TIMEOUT:
                    self._fail(t, "idle_timeout")
                    continue
                if t.state in {"starting", "finishing"}:
                    if now - t.control_at >= self.retry_timeout:
                        if t.control_retries >= self.retry_limit:
                            self._fail(t, "retry_exhausted")
                        else:
                            t.control_retries += 1
                            t.control_at = now
                            self._send(t.control)
                elif t.state == "sending":
                    timed_out = [
                        seq
                        for seq, pending in t.pending.items()
                        if now - pending.sent_at >= t.rto
                    ]
                    if timed_out:
                        new_round = any(seq >= t.recovery_end for seq in timed_out)
                        if new_round:
                            t.recovery_end = max(
                                t.next_seq, max(timed_out) + 1
                            )
                            t.controller.on_loss(
                                t.recovery_end,
                                timeout=True,
                                flight_size_bytes=self._in_flight_bytes(t),
                                now=now,
                            )
                        for seq in timed_out:
                            pending = t.pending[seq]
                            if pending.retries >= self.retry_limit:
                                self._fail(t, "retry_exhausted")
                                break
                            pending.sent_at = now
                            pending.retries += 1
                            t.retransmissions += 1
                            self._send_chunk(t, seq)
                        t.rto = min(
                            MAX_RTO,
                            max(self.retry_timeout, 2.0 * t.rto),
                        )
                    if t.state == "failed":
                        continue
                    in_flight = self._in_flight_bytes(t)
                    while t.next_seq < t.meta["total_chunks"]:
                        seq = t.next_seq
                        chunk_bytes = self._chunk_size(t, seq)
                        budget = t.controller.available_to_send(
                            t.rwnd_bytes, in_flight
                        )
                        if chunk_bytes > budget:
                            break
                        t.next_seq += 1
                        t.pending[seq] = _PendingChunk(sent_at=now)
                        in_flight += chunk_bytes
                        self._send_chunk(t, seq)
                    t.application_limited = self._is_application_limited(t)
                    t.controller.set_application_limited(
                        t.application_limited, now=now
                    )
                    if len(t.acked) == t.meta["total_chunks"]:
                        t.state = "finishing"
                        self._control(t, packet("FILE_END", t.file_id))

    def _send_chunk(self, t, seq):
        data = t.data[seq * CHUNK_SIZE:(seq + 1) * CHUNK_SIZE]
        self._send(
            packet(
                "FILE_CHUNK",
                t.file_id,
                seq=seq,
                data=base64.b64encode(data).decode("ascii"),
            )
        )

    def close(self):
        """Fail active transfers and clean temporary files."""
        with self._lock:
            for t in self._transfers.values():
                self._fail(t, "shutdown")
            self._closed = True
