"""Bounded, path-safe HTTP upload staging for browser-selected files."""

from __future__ import annotations

import base64
import binascii
import hashlib
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Dict, Optional

from .file_transfer import MAX_FILE_SIZE, validate_name


UPLOAD_CHUNK_BYTES = 24 * 1024
MAX_ACTIVE_UPLOADS = 4


class UploadError(ValueError):
    """Raised when an upload stage or one of its chunks is invalid."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class UploadStager:
    """Write ordered browser chunks to random temporary names and verify hash."""

    def __init__(
        self,
        root,
        *,
        max_file_size: int = MAX_FILE_SIZE,
        chunk_bytes: int = UPLOAD_CHUNK_BYTES,
        max_active: int = MAX_ACTIVE_UPLOADS,
        ttl_seconds: float = 300.0,
        clock=time.monotonic,
    ) -> None:
        if (
            type(max_file_size) is not int
            or max_file_size < 0
            or type(chunk_bytes) is not int
            or chunk_bytes < 1
            or type(max_active) is not int
            or max_active < 1
            or ttl_seconds <= 0
        ):
            raise ValueError("invalid_upload_config")
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_file_size = max_file_size
        self.chunk_bytes = chunk_bytes
        self.max_active = max_active
        self.ttl_seconds = float(ttl_seconds)
        self.clock = clock
        self._lock = threading.RLock()
        self._uploads: Dict[str, Dict[str, Any]] = {}

    def _path(self, upload_id: str) -> Path:
        if not isinstance(upload_id, str) or len(upload_id) != 32:
            raise UploadError("invalid_upload_id")
        if any(char not in "0123456789abcdef" for char in upload_id):
            raise UploadError("invalid_upload_id")
        path = (self.root / (upload_id + ".part")).resolve()
        try:
            path.relative_to(self.root)
        except ValueError:
            raise UploadError("invalid_upload_id") from None
        return path

    def _expire_locked(self, now: float) -> None:
        for upload_id, upload in list(self._uploads.items()):
            if now - upload["updated_at"] >= self.ttl_seconds:
                self._remove_locked(upload_id, upload)

    def _remove_locked(self, upload_id: str, upload: Dict[str, Any]) -> None:
        try:
            upload["stream"].close()
        except OSError:
            pass
        try:
            self._path(upload_id).unlink(missing_ok=True)
        except OSError:
            pass
        self._uploads.pop(upload_id, None)

    def start(
        self, name: Any, size: Any, sha256: Optional[str] = None
    ) -> Dict[str, Any]:
        try:
            validate_name(name)
            filename = name
        except ValueError as error:
            raise UploadError(getattr(error, "reason", "invalid_name")) from None
        if (
            type(size) is not int
            or size < 0
            or size > self.max_file_size
            or (
                sha256 is not None
                and (
                    not isinstance(sha256, str)
                    or len(sha256) != 64
                    or any(
                        char not in "0123456789abcdef"
                        for char in sha256.lower()
                    )
                )
            )
        ):
            raise UploadError("invalid_upload_metadata")
        with self._lock:
            self._expire_locked(self.clock())
            if len(self._uploads) >= self.max_active:
                raise UploadError("upload_busy")
            upload_id = secrets.token_hex(16)
            path = self._path(upload_id)
            try:
                stream = path.open("x+b")
            except OSError:
                raise UploadError("upload_storage_error") from None
            self._uploads[upload_id] = {
                "name": filename,
                "size": size,
                "sha256": sha256.lower() if sha256 is not None else None,
                "total_chunks": (
                    (size + self.chunk_bytes - 1) // self.chunk_bytes
                ),
                "chunks": {},
                "stream": stream,
                "updated_at": self.clock(),
            }
            return {
                "upload_id": upload_id,
                "name": filename,
                "size": size,
                "total_chunks": self._uploads[upload_id]["total_chunks"],
                "chunk_bytes": self.chunk_bytes,
            }

    def put_chunk(self, upload_id: str, seq: Any, encoded: Any) -> Dict[str, Any]:
        with self._lock:
            self._expire_locked(self.clock())
            upload = self._uploads.get(upload_id)
            if upload is None:
                raise UploadError("upload_not_found")
            if upload.get("completed"):
                raise UploadError("upload_complete")
            if type(seq) is not int or not 0 <= seq < upload["total_chunks"]:
                raise UploadError("invalid_sequence")
            if not isinstance(encoded, str) or len(encoded) > self.chunk_bytes * 2:
                raise UploadError("invalid_chunk")
            try:
                chunk = base64.b64decode(encoded.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeError):
                raise UploadError("invalid_chunk") from None
            offset = seq * self.chunk_bytes
            expected = min(self.chunk_bytes, upload["size"] - offset)
            if len(chunk) != expected:
                raise UploadError("invalid_chunk_size")
            digest = hashlib.sha256(chunk).digest()
            previous = upload["chunks"].get(seq)
            if previous is not None:
                if previous != digest:
                    raise UploadError("conflicting_duplicate")
                return {
                    "upload_id": upload_id,
                    "seq": seq,
                    "duplicate": True,
                    "received_bytes": sum(
                        min(
                            self.chunk_bytes,
                            upload["size"] - index * self.chunk_bytes,
                        )
                        for index in upload["chunks"]
                    ),
                }
            upload["stream"].seek(offset)
            upload["stream"].write(chunk)
            upload["stream"].flush()
            upload["chunks"][seq] = digest
            upload["updated_at"] = self.clock()
            return {
                "upload_id": upload_id,
                "seq": seq,
                "duplicate": False,
                "received_bytes": sum(
                    min(
                        self.chunk_bytes,
                        upload["size"] - index * self.chunk_bytes,
                    )
                    for index in upload["chunks"]
                ),
            }

    def complete(self, upload_id: str) -> Dict[str, Any]:
        with self._lock:
            upload = self._uploads.get(upload_id)
            if upload is None:
                raise UploadError("upload_not_found")
            if upload.get("completed"):
                return {
                    "upload_id": upload_id,
                    "name": upload["name"],
                    "size": upload["size"],
                    "sha256": upload["sha256"],
                    "path": str(self._path(upload_id)),
                }
            if len(upload["chunks"]) != upload["total_chunks"]:
                raise UploadError("upload_incomplete")
            stream = upload["stream"]
            stream.flush()
            stream.seek(0)
            digest = hashlib.sha256()
            size = 0
            while True:
                block = stream.read(64 * 1024)
                if not block:
                    break
                digest.update(block)
                size += len(block)
            digest_hex = digest.hexdigest()
            if size != upload["size"] or (
                upload["sha256"] is not None
                and digest_hex != upload["sha256"]
            ):
                self._remove_locked(upload_id, upload)
                raise UploadError("upload_integrity_error")
            stream.close()
            upload["updated_at"] = self.clock()
            upload["completed"] = True
            upload["sha256"] = digest_hex
            return {
                "upload_id": upload_id,
                "name": upload["name"],
                "size": size,
                "sha256": digest_hex,
                "path": str(self._path(upload_id)),
            }

    def get_completed(self, upload_id: str) -> Dict[str, Any]:
        with self._lock:
            self._expire_locked(self.clock())
            upload = self._uploads.get(upload_id)
            if upload is None:
                raise UploadError("upload_not_found")
            if not upload.get("completed"):
                raise UploadError("upload_incomplete")
            return {
                "upload_id": upload_id,
                "name": upload["name"],
                "size": upload["size"],
                "sha256": upload["sha256"],
                "path": str(self._path(upload_id)),
            }

    def release(self, upload_id: str) -> None:
        with self._lock:
            upload = self._uploads.get(upload_id)
            if upload is not None:
                self._remove_locked(upload_id, upload)

    def close(self) -> None:
        with self._lock:
            for upload_id, upload in list(self._uploads.items()):
                self._remove_locked(upload_id, upload)
