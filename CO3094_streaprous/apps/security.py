"""Authenticate and encrypt group payloads with cryptography Fernet.

Share STREAPROUS_PAYLOAD_KEY out of band with peers and the file relay.
Never log or commit this key. Contexts separate chat recipients and file
directions. Fernet supplies random IVs, authentication, and expiry.
"""

import json
import os

from cryptography.fernet import Fernet, InvalidToken

MAX_ENVELOPE = 16 * 1024
TOKEN_TTL = 60


class SecurityError(ValueError):
    """Reject invalid keys or unauthenticated payloads."""


class PayloadSecurity:
    """Seal JSON messages with one pre-shared group key."""

    def __init__(self, key):
        """Require a Fernet key encoding 32 random bytes."""
        try:
            if not isinstance(key, (str, bytes)) or len(key) != 44:
                raise ValueError
            self._fernet = Fernet(key)
        except (ValueError, TypeError, UnicodeError):
            raise SecurityError("invalid_payload_key") from None

    @classmethod
    def from_env(cls):
        """Load the key without generating a fallback or printing it."""
        key = os.environ.get("STREAPROUS_PAYLOAD_KEY")
        if not key:
            raise SecurityError("missing_payload_key")
        return cls(key)

    def seal(self, message, context):
        """Encrypt a message and its intended transport context."""
        if not isinstance(message, dict) or not isinstance(context, str):
            raise SecurityError("invalid_payload")
        try:
            plain = json.dumps(
                dict(context=context, payload=message),
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode("utf-8")
            if len(plain) > 8192:
                raise ValueError
            token = self._fernet.encrypt(plain).decode("ascii")
            return dict(v=1, type="SECURE_MESSAGE", ciphertext=token)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise SecurityError("invalid_payload") from None

    def open(self, envelope, context):
        """Authenticate payloads and verify their intended context."""
        try:
            if (
                not isinstance(envelope, dict)
                or set(envelope) != {"v", "type", "ciphertext"}
                or type(envelope["v"]) is not int
                or envelope["v"] != 1
                or envelope["type"] != "SECURE_MESSAGE"
                or not isinstance(envelope["ciphertext"], str)
                or len(envelope["ciphertext"]) > MAX_ENVELOPE - 128
            ):
                raise ValueError
            plain = self._fernet.decrypt(
                envelope["ciphertext"].encode("ascii"), ttl=TOKEN_TTL
            )
            data = json.loads(plain)
            if (
                not isinstance(data, dict)
                or data.get("context") != context
                or not isinstance(data.get("payload"), dict)
            ):
                raise ValueError
            return data["payload"]
        except (
            InvalidToken,
            ValueError,
            TypeError,
            UnicodeError,
            RecursionError,
        ):
            raise SecurityError("invalid_envelope") from None

    def decode(self, data, context):
        """Decode bounded wire JSON and reject plaintext envelopes."""
        try:
            if len(data) > MAX_ENVELOPE:
                raise ValueError
            return self.open(json.loads(data), context)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise SecurityError("invalid_envelope") from None
