"""musex CLI: serve/stop/status/approve/reject/pair/unpair/submit.

Admin commands (approve/reject/stop/status) talk to the daemon over its
0600 Unix socket — same-user local trust, i.e. Ken. Job submission is
always a signed envelope, wherever it originates.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, client
from .auth import ClientStore
from .daemon import Daemon, DaemonConfig


def _config(args: argparse.Namespace) -> DaemonConfig:
    return DaemonConfig(
        state_dir=Path(args.state_dir).expanduser(),
        blender_bin=args.blender_bin,
        ffmpeg_bin=args.ffmpeg_bin,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="musex",
                                     description="MuseX local capability daemon")
    parser.add_argument("--version", action="version",
                        version=f"v{__version__}")
    parser.add_argument("--state-dir", default="~/.musex")
    parser.add_argument("--blender-bin", default="blender")
    parser.add_argument("--ffmpeg-bin", default="ffmpeg")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the daemon (foreground; launchd in production)")
    sub.add_parser("stop")
    sub.add_parser("status")
    for name in ("approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("job_id")
    p = sub.add_parser("pair", help="pair a client identity; prints its key once")
    p.add_argument("principal")
    p.add_argument("--key-out", help="also write the key to this file (0600)")
    p = sub.add_parser("pair-pubkey",
                       help="pair an Ed25519 public key (Muse holds the seed)")
    p.add_argument("principal")
    p.add_argument("public_key")
    p = sub.add_parser("unpair")
    p.add_argument("principal")
    p = sub.add_parser("submit", help="submit a signed Blender job")
    p.add_argument("--principal", default="muse-ken")
    p.add_argument("--key-file", required=True)
    p.add_argument("--job-id", required=True)
    p.add_argument("--verb", choices=["preview", "render"], default="preview")
    p.add_argument("--resource", required=True, help="project path the ACL checks")
    p.add_argument("--scene", required=True, help="path to scene.py")
    p.add_argument("--frames", default="1", help="comma-separated frame numbers")
    p.add_argument("--timeout-s", type=float)
    p.add_argument("--outputs", default="frames/,scene_summary.json,log.txt")
    args = parser.parse_args(argv)
    cfg = _config(args)

    if args.cmd == "serve":
        try:
            Daemon(cfg).serve_forever()
        except RuntimeError as e:
            print(f"musex: {e}", file=sys.stderr)
            return 1
        return 0
    if args.cmd == "pair":
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        key = ClientStore(cfg.state_dir / "clients.json").pair(args.principal)
        if args.key_out:
            out = Path(args.key_out).expanduser()
            out.write_text(key + "\n")
            out.chmod(0o600)
        print(f"paired {args.principal}\nkey: {key}")
        return 0
    if args.cmd == "pair-pubkey":
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        ClientStore(cfg.state_dir / "clients.json").pair_pubkey(
            args.principal, args.public_key.strip())
        print(f"paired {args.principal} (ed25519 public key)")
        return 0
    if args.cmd == "unpair":
        removed = ClientStore(cfg.state_dir / "clients.json").unpair(args.principal)
        print(f"{'unpaired' if removed else 'not paired'}: {args.principal}")
        return 0 if removed else 1
    if args.cmd == "submit":
        scene_path = Path(args.scene).expanduser()
        params: dict = {"scene": scene_path.name,
                        "frames": [int(f) for f in args.frames.split(",") if f]}
        if args.timeout_s:
            params["timeout_s"] = args.timeout_s
        job = client.make_job(args.job_id, "blender", args.verb, args.resource,
                              params, {scene_path.name: scene_path.read_bytes()},
                              [o for o in args.outputs.split(",") if o])
        key = Path(args.key_file).expanduser().read_text().strip()
        result = client.submit(cfg.socket_path, args.principal, key, job)
        print(json.dumps(result, indent=2))
        return 0 if result.get("status") in ("done", "parked") else 1
    # stop / status / approve / reject: local admin over the socket
    message: dict = {"type": args.cmd}
    if args.cmd in ("approve", "reject"):
        message["job_id"] = args.job_id
    try:
        result = client.send(cfg.socket_path, message)
    except OSError as e:
        print(f"musex: daemon not reachable ({e})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
