"""Ed25519 identities and canonical signatures for CO3094 UDP messages.

Peer public keys are provisioned to the tracker out of band. The payload
Fernet key encrypts application data; it does not identify an individual peer.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
from typing import Any, Dict, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


MAX_SIGNATURE_MESSAGE = 16 * 1024
_PEER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,19}$")


class IdentityError(ValueError):
    """Raised when a signing identity or signed message is invalid."""


def canonical_json(message: Mapping[str, Any]) -> bytes:
    """Return the stable byte representation used by every signature."""
    if not isinstance(message, Mapping):
        raise IdentityError("invalid_message")
    unsigned = {key: value for key, value in message.items() if key != "signature"}
    try:
        encoded = json.dumps(
            unsigned,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise IdentityError("invalid_message") from None
    if len(encoded) > MAX_SIGNATURE_MESSAGE:
        raise IdentityError("message_too_large")
    return encoded


def encode_public_key(key: Ed25519PublicKey) -> str:
    """Encode the raw 32-byte Ed25519 public key as unpadded URL-safe base64."""
    if not isinstance(key, Ed25519PublicKey):
        raise IdentityError("invalid_public_key")
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_public_key(value: Any) -> Ed25519PublicKey:
    """Decode an encoded raw Ed25519 public key."""
    if not isinstance(value, str) or not 40 <= len(value) <= 48:
        raise IdentityError("invalid_public_key")
    try:
        padded = value + "=" * (-len(value) % 4)
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        if len(raw) != 32:
            raise ValueError
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError, UnicodeError):
        raise IdentityError("invalid_public_key") from None


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load one unencrypted PEM key file and reject other key types."""
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise IdentityError("invalid_private_key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise IdentityError("invalid_private_key")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    """Load one PEM public key file and reject other key types."""
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError):
        raise IdentityError("invalid_public_key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise IdentityError("invalid_public_key")
    return key


def load_peer_public_keys(path: str | Path) -> Dict[str, Ed25519PublicKey]:
    """Load the tracker's peer-ID to public-key allow-list JSON file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise IdentityError("invalid_peer_key_file") from None
    if not isinstance(data, dict) or not 1 <= len(data) <= 20:
        raise IdentityError("invalid_peer_key_file")
    result: Dict[str, Ed25519PublicKey] = {}
    for peer_id, encoded in data.items():
        if (
            not isinstance(peer_id, str)
            or _PEER_ID_PATTERN.fullmatch(peer_id) is None
        ):
            raise IdentityError("invalid_peer_key_file")
        result[peer_id] = decode_public_key(encoded)
    return result


def sign_message(
    message: Mapping[str, Any], private_key: Ed25519PrivateKey
) -> Dict[str, Any]:
    """Return a copy of a JSON message with an Ed25519 signature."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise IdentityError("invalid_private_key")
    signed = dict(message)
    signed.pop("signature", None)
    try:
        signature = private_key.sign(canonical_json(signed))
    except (TypeError, ValueError):
        raise IdentityError("invalid_message") from None
    signed["signature"] = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return signed


def verify_message(
    message: Any, public_key: Ed25519PublicKey | str | None
) -> bool:
    """Return False for malformed, oversized, or unauthenticated messages."""
    if not isinstance(message, dict):
        return False
    try:
        if isinstance(public_key, str):
            public_key = decode_public_key(public_key)
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        encoded = message.get("signature")
        if not isinstance(encoded, str) or not 80 <= len(encoded) <= 100:
            return False
        padded = encoded + "=" * (-len(encoded) % 4)
        signature = base64.b64decode(
            padded.encode("ascii"), altchars=b"-_", validate=True
        )
        if len(signature) != 64:
            return False
        public_key.verify(signature, canonical_json(message))
        return True
    except (InvalidSignature, IdentityError, ValueError, TypeError, UnicodeError):
        return False


def save_private_key(path: str | Path, key: Ed25519PrivateKey) -> None:
    """Write an unencrypted PEM key with owner-only permissions where supported."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with destination.open("xb") as stream:
        stream.write(data)
    try:
        destination.chmod(0o600)
    except OSError:
        pass


def save_public_key(path: str | Path, key: Ed25519PublicKey) -> None:
    """Write a PEM public key file."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with destination.open("xb") as stream:
        stream.write(data)


def save_peer_public_keys(
    path: str | Path, keys: Mapping[str, Ed25519PublicKey]
) -> None:
    """Write the public peer allow-list used by the tracker."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = {peer_id: encode_public_key(key) for peer_id, key in sorted(keys.items())}
    with destination.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, ensure_ascii=True, sort_keys=True, indent=2)
        stream.write("\n")
