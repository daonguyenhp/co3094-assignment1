#!/usr/bin/env python3
"""Load local demo keys and prompt for HTTP credentials without echoing them."""

from __future__ import annotations

import getpass
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FRAMEWORK = ROOT / "CO3094_streaprous"
sys.path.insert(0, str(FRAMEWORK))


def _argument_value(arguments, name):
    try:
        return arguments[arguments.index(name) + 1]
    except (ValueError, IndexError):
        return None


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] not in {"tracker", "peer"}:
        raise SystemExit(
            "usage: python tools/run_collaboration.py tracker|peer [launcher options]"
        )
    key_dir = _argument_value(arguments, "--key-dir")
    key_root = Path(key_dir).resolve() if key_dir else ROOT / ".local-secrets"
    key_path = key_root / "payload.key"
    try:
        payload_key = key_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise SystemExit("payload key file is missing or unreadable") from None
    if len(payload_key) != 44:
        raise SystemExit("payload key file has an invalid format")
    os.environ["STREAPROUS_PAYLOAD_KEY"] = payload_key
    if "--key-dir" not in arguments:
        arguments.extend(["--key-dir", str(key_root)])

    if arguments[0] == "peer":
        peer_id = _argument_value(arguments, "--peer-id")
        if not peer_id:
            raise SystemExit("peer mode requires --peer-id")
        username = os.environ.get("STREAPROUS_DEMO_USER") or peer_id
        password = os.environ.get("STREAPROUS_DEMO_PASSWORD")
        if password is None:
            password = getpass.getpass("Local HTTP demo password: ")
        if not password:
            raise SystemExit("demo password must not be empty")
        os.environ["STREAPROUS_DEMO_USER"] = username
        os.environ["STREAPROUS_DEMO_PASSWORD"] = password

    from start_collaboration import main as launch

    os.chdir(FRAMEWORK)
    return launch(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
