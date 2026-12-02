"""Ed25519 identity and canonical-message signature tests."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "CO3094_streaprous"))

from apps.identity import (  # noqa: E402
    IdentityError,
    encode_public_key,
    load_peer_public_keys,
    load_private_key,
    load_public_key,
    save_peer_public_keys,
    save_private_key,
    save_public_key,
    sign_message,
    verify_message,
)


class IdentityTests(unittest.TestCase):
    def test_signature_verifies_only_for_matching_identity_and_content(self):
        alice = Ed25519PrivateKey.generate()
        bob = Ed25519PrivateKey.generate()
        message = {"v": 1, "type": "CHAT_DATA", "from": "alice", "text": "hi"}
        signed = sign_message(message, alice)
        self.assertTrue(verify_message(signed, alice.public_key()))
        self.assertFalse(verify_message(signed, bob.public_key()))
        self.assertFalse(verify_message(dict(signed, text="tampered"), alice.public_key()))
        self.assertFalse(verify_message([], alice.public_key()))

    def test_public_keys_load_as_allow_list_and_private_files_are_exclusive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            alice = Ed25519PrivateKey.generate()
            tracker = Ed25519PrivateKey.generate()
            save_private_key(root / "alice.pem", alice)
            save_public_key(root / "tracker.pem", tracker.public_key())
            save_peer_public_keys(root / "peers.json", {"alice": alice.public_key()})
            loaded = load_peer_public_keys(root / "peers.json")
            self.assertEqual(
                encode_public_key(loaded["alice"]),
                encode_public_key(alice.public_key()),
            )
            self.assertIsInstance(load_private_key(root / "alice.pem"), Ed25519PrivateKey)
            self.assertEqual(
                encode_public_key(load_public_key(root / "tracker.pem")),
                encode_public_key(tracker.public_key()),
            )
            with self.assertRaises(FileExistsError):
                save_private_key(root / "alice.pem", alice)

    def test_key_allow_list_rejects_unknown_names_and_bad_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "peers.json"
            path.write_text(json.dumps({"bad peer": "AAAA"}), encoding="utf-8")
            with self.assertRaises(IdentityError):
                load_peer_public_keys(path)
            path.write_text(json.dumps({"alice": "AAAA"}), encoding="utf-8")
            with self.assertRaises(IdentityError):
                load_peer_public_keys(path)


if __name__ == "__main__":
    unittest.main()
