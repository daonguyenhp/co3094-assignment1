#!/usr/bin/env python3
"""Generate local Ed25519 identities and one Fernet demo key.

The output directory is created once and is never overwritten.
Transfer each peer private key and the payload key only through a trusted
out-of-band channel.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "CO3094_streaprous"))

from apps.identity import (  # noqa: E402
    save_peer_public_keys,
    save_private_key,
    save_public_key,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        default=str(ROOT / ".local-secrets"),
        help="New local-only directory; existing directories are never overwritten",
    )
    parser.add_argument(
        "--peer",
        action="append",
        dest="peers",
        required=True,
        help="Peer ID to provision; repeat for each peer",
    )
    args = parser.parse_args()
    peer_ids = args.peers
    if (
        not 2 <= len(peer_ids) <= 20
        or len(set(peer_ids)) != len(peer_ids)
        or any(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,19}", peer) is None
               for peer in peer_ids)
    ):
        parser.error("provide 2-20 unique peer IDs using letters, digits, _ or -")

    output = Path(args.output_dir).resolve()
    try:
        output.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error("output directory already exists; refusing to overwrite keys")
    except OSError as error:
        parser.error(f"cannot create output directory: {error}")
    try:
        output.chmod(0o700)
    except OSError:
        pass

    tracker = Ed25519PrivateKey.generate()
    save_private_key(output / "tracker-private.pem", tracker)
    save_public_key(output / "tracker-public.pem", tracker.public_key())

    public_keys = {}
    for peer_id in peer_ids:
        private_key = Ed25519PrivateKey.generate()
        save_private_key(output / f"{peer_id}-private.pem", private_key)
        public_keys[peer_id] = private_key.public_key()
    save_peer_public_keys(output / "peer-public-keys.json", public_keys)

    key_path = output / "payload.key"
    with key_path.open("xb") as stream:
        stream.write(Fernet.generate_key())
    try:
        key_path.chmod(0o600)
    except OSError:
        pass

    print(f"Created local demo key files under: {output}")
    print(f"Peer IDs: {', '.join(peer_ids)}")
    print("Tracker and peer private keys are separate files.")
    print("Do not commit the output directory or print secret file contents.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
