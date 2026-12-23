"""musex CLI: serve/stop/status/approve/reject/policy-accept/pair/unpair/submit
plus remote-approval helpers (approver-keygen/pair-approver/sign-approval).

Admin commands (approve/reject/stop/status/policy-accept) talk to the
daemon over its 0600 Unix socket — same-user local trust, i.e. Ken.
Job submission is always a signed envelope, wherever it originates.
Remote approval is signed by Ken's own approver key; the private seed
is written once by approver-keygen (0600) and never printed.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path

from . import __version__, client, ed25519
from .auth import ClientStore, sign_approval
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
    sub.add_parser("policy-accept",
                   help="pin current policy.yaml + clients.json hashes "
                        "(local admin; required after any edit/pairing)")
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
    p = sub.add_parser(
        "approver-keygen",
        help="generate Ken's approval keypair; private seed to a "
             "0600 file, never printed")
    p.add_argument("--out", required=True,
                   help="private seed file to create (must not exist)")
    p = sub.add_parser(
        "pair-approver",
        help="register an approver public key in clients.json "
             "(local only; then run policy-accept)")
    p.add_argument("approver")
    p.add_argument("public_key")
    p = sub.add_parser(
        "sign-approval",
        help="offline: sign one parked job with the approver seed")
    p.add_argument("--approver", required=True)
    p.add_argument("--key-file", required=True,
                   help="approver private seed file from approver-keygen")
    p.add_argument("--job-id", required=True)
    p.add_argument("--input-hash",
                   help="parked job input_hash (or use --status-file)")
    p.add_argument("--status-file",
                   help="status.json to read the job's input_hash from")
    p.add_argument("--ttl-s", type=int, default=600,
                   help="approval lifetime seconds (max 3600)")
    p.add_argument("--out", help="write approval JSON here instead of stdout")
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
    if args.cmd == "approver-keygen":
        out = Path(args.out).expanduser()
        if out.exists():
            print(f"musex: {out} already exists; refusing to overwrite "
                  "an approval key", file=sys.stderr)
            return 1
        seed = secrets.token_bytes(32)
        out.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(seed.hex() + "\n")
        out.chmod(0o600)
        print(f"approver private seed written to {out} (0600; keep it "
              "on your side, never paste it)")
        print(f"public_key: {ed25519.public_key(seed).hex()}")
        print("next: musex pair-approver <name> <public_key>, then "
              "musex policy-accept")
        return 0
    if args.cmd == "pair-approver":
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            ClientStore(cfg.state_dir / "clients.json").pair_approver(
                args.approver, args.public_key.strip())
        except ValueError as e:
            print(f"musex: {e}", file=sys.stderr)
            return 1
        print(f"paired approver {args.approver} (ed25519 public key)")
        print("clients.json changed: run `musex policy-accept` locally "
              "before jobs/approvals run again")
        return 0
    if args.cmd == "sign-approval":
        input_hash = args.input_hash
        if not input_hash and args.status_file:
            try:
                status = json.loads(
                    Path(args.status_file).expanduser().read_text())
                input_hash = status["jobs"][args.job_id]["input_hash"]
            except (ValueError, OSError, KeyError, TypeError) as e:
                print(f"musex: cannot read input_hash for {args.job_id} "
                      f"from status file: {e}", file=sys.stderr)
                return 1
        if not input_hash:
            print("musex: --input-hash or --status-file is required",
                  file=sys.stderr)
            return 1
        seed_hex = Path(args.key_file).expanduser().read_text().strip()
        try:
            message = sign_approval(seed_hex, args.approver, args.job_id,
                                    input_hash.strip(), ttl_s=args.ttl_s)
        except ValueError as e:
            print(f"musex: {e}", file=sys.stderr)
            return 1
        text = json.dumps(message, indent=2) + "\n"
        if args.out:
            Path(args.out).expanduser().write_text(text)
            print(f"signed approval for {args.job_id} written to {args.out} "
                  f"(expires in {args.ttl_s}s; drop it in ~/.musex/inbox/)")
        else:
            print(text, end="")
        return 0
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
    # stop / status / approve / reject / policy-accept: local admin
    # over the socket. Never file transport.
    message: dict = {"type": args.cmd}
    if args.cmd in ("approve", "reject"):
        message["job_id"] = args.job_id
    try:
        result = client.send(cfg.socket_path, message)
    except OSError as e:
        if args.cmd == "status":
            # Daemon down: show the last heartbeat, clearly stale.
            try:
                heartbeat = json.loads(cfg.status_path.read_text())
            except (ValueError, OSError):
                heartbeat = None
            if heartbeat is not None:
                age = time.time() - float(heartbeat.get("updated_at", 0))
                print(json.dumps({
                    "status": "daemon not reachable",
                    "daemon_reachable": False,
                    "heartbeat_age_s": round(age, 1),
                    "heartbeat": heartbeat,
                }, indent=2))
                return 1
        print(f"musex: daemon not reachable ({e})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    if args.cmd == "policy-accept" and result.get("status") != "ok":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
