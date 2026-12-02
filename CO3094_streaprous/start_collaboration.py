"""Launch the UDP tracker/file relay or one independent StreApRous peer.

The HTTP interface is local to each peer. Inter-machine control, chat and file
traffic use UDP. The tracker has no application-level HTTP client/server role.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import sys

from apps.identity import load_peer_public_keys, load_private_key, load_public_key
from apps.registry import PeerRegistry, validate_peer_id
from apps.security import PayloadSecurity, SecurityError


def _key_dir(parser, path):
    directory = Path(path).resolve()
    if not directory.is_dir():
        parser.error(f"key directory not found: {directory}")
    return directory


def _security(parser):
    try:
        return PayloadSecurity.from_env()
    except SecurityError as error:
        parser.error(str(error))


def _run_tracker(args, parser):
    from apps.channels import ChannelStore
    from apps.file_application import FileRelayApplication
    from apps.tracker import TrackerService

    keys = _key_dir(parser, args.key_dir)
    try:
        peer_keys = load_peer_public_keys(keys / "peer-public-keys.json")
        tracker_key = load_private_key(keys / "tracker-private.pem")
        security = _security(parser)
        registry = PeerRegistry(lease_seconds=args.lease_seconds)
        channels = ChannelStore()
        tracker = TrackerService(
            (args.bind_ip, args.tracker_port),
            tracker_key,
            peer_keys,
            registry=registry,
            channels=channels,
        )
        relay = FileRelayApplication(
            registry,
            (args.bind_ip, args.file_port),
            peer_keys,
            tracker_key,
            security=security,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))

    tracker.start()
    relay.service.start()
    print(f"UDP tracker listening at {tracker.address}", flush=True)
    print(f"UDP file relay listening at {relay.service.address}", flush=True)
    print("Ctrl+C stops the tracker and expires its in-memory peer sessions.")
    try:
        while True:
            if tracker.error is not None or relay.service.error is not None:
                raise RuntimeError("tracker_service_failed")
            import time

            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        relay.service.close()
        tracker.close()
        print("Tracker and file relay stopped.", flush=True)
    return 0


def _run_peer(args, parser):
    from apps.collaboration_app import CollaborationApp
    from apps.file_application import FilePeerApplication, mount_file_routes
    from apps.peer_runtime import PeerRuntime
    from apps.upload_staging import UploadStager

    if not args.peer_id:
        parser.error("peer requires --peer-id")
    if not os.environ.get("STREAPROUS_DEMO_USER"):
        parser.error("set STREAPROUS_DEMO_USER for local HTTP Basic authentication")
    if not os.environ.get("STREAPROUS_DEMO_PASSWORD"):
        parser.error("set STREAPROUS_DEMO_PASSWORD for local HTTP Basic authentication")

    keys = _key_dir(parser, args.key_dir)
    try:
        peer_id = validate_peer_id(args.peer_id)
        private_key = load_private_key(keys / f"{peer_id}-private.pem")
        tracker_public_key = load_public_key(keys / "tracker-public.pem")
        peer_keys = load_peer_public_keys(keys / "peer-public-keys.json")
        security = _security(parser)
        runtime = PeerRuntime(
            peer_id,
            (args.bind_ip, args.udp_port),
            (args.tracker_host, args.tracker_port),
            private_key,
            peer_keys,
            tracker_public_key,
            security,
        )
        peer = FilePeerApplication(
            peer_id,
            (args.bind_ip, args.file_udp_port),
            (args.file_relay_host, args.file_relay_port),
            private_key,
            tracker_public_key,
            args.download_dir,
            args.source_dir,
            security=security,
            congestion_algorithm=args.congestion,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))

    Path(args.source_dir).mkdir(parents=True, exist_ok=True)
    Path(args.download_dir).mkdir(parents=True, exist_ok=True)
    stage = UploadStager(Path(args.source_dir) / ".staging")
    try:
        runtime.start()
        peer.start()
        collaboration = CollaborationApp(
            runtime,
            file_peer=peer,
            uploads=stage,
        )
        mount_file_routes(collaboration, peer, stage)
        collaboration.app.prepare_address(args.ui_host, args.http_port)
        print(f"Peer {peer_id} registered at UDP {runtime.address}")
        print(f"Peer file socket at UDP {peer.service.address}")
        print(f"Local StreApRous UI: http://{args.ui_host}:{args.http_port}/")
        print("Ctrl+C stops the UI, unregisters the peer and closes UDP sockets.")
        collaboration.app.run()
    except KeyboardInterrupt:
        pass
    finally:
        stage.close()
        peer.stop()
        runtime.close()
        print(f"Peer {args.peer_id} stopped.", flush=True)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="role", required=True)

    tracker = subparsers.add_parser("tracker", help="UDP discovery and file relay")
    tracker.add_argument("--bind-ip", default="0.0.0.0")
    tracker.add_argument("--tracker-port", type=int, default=5000)
    tracker.add_argument("--file-port", type=int, default=5001)
    tracker.add_argument("--lease-seconds", type=float, default=15.0)
    tracker.add_argument("--key-dir", default="../.local-secrets")

    peer = subparsers.add_parser("peer", help="one peer with local StreApRous UI")
    peer.add_argument("--peer-id", required=True)
    peer.add_argument("--bind-ip", default="0.0.0.0")
    peer.add_argument("--udp-port", type=int, default=0)
    peer.add_argument("--file-udp-port", type=int, default=0)
    peer.add_argument("--ui-host", default="127.0.0.1")
    peer.add_argument("--http-port", type=int, default=2026)
    peer.add_argument("--tracker-host", required=True)
    peer.add_argument("--tracker-port", type=int, default=5000)
    peer.add_argument("--file-relay-host", required=True)
    peer.add_argument("--file-relay-port", type=int, default=5001)
    peer.add_argument("--key-dir", default="../.local-secrets")
    peer.add_argument("--source-dir", default="../uploads")
    peer.add_argument("--download-dir", default="../downloads")
    peer.add_argument(
        "--congestion",
        choices=("reno", "cubic"),
        default="cubic",
        help="per-transfer UDP congestion controller",
    )
    return parser


def main(argv=None):
    if hasattr(signal, "SIGBREAK"):
        def _handle_sigbreak(_sig, _frame):
            raise KeyboardInterrupt
        try:
            signal.signal(signal.SIGBREAK, _handle_sigbreak)
        except (ValueError, OSError):
            pass

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.role == "tracker":
        return _run_tracker(args, parser)
    return _run_peer(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())
