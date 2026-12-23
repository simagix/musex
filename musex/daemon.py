"""MuseX daemon: Unix socket, auth → schema → ACL → approval → cage → audit.

Headless, runs as Ken, never root. If the daemon is down, Muse has no
hands — that is the off switch.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import adapters
from .audit import AuditLog
from .auth import Authenticator, ClientStore
from .policy import Policy, PolicyError, canonical
from .schema import SchemaError, validate_job
from .worker import run_worker, stderr_tail

PARKED_TTL_S = 24 * 3600
DEFAULT_TIMEOUT_S = 600


@dataclass
class DaemonConfig:
    state_dir: Path = field(default_factory=lambda: Path.home() / ".musex")
    home: Path = field(default_factory=Path.home)
    blender_bin: str = "blender"
    ffmpeg_bin: str = "ffmpeg"
    parked_ttl_s: float = PARKED_TTL_S

    @property
    def policy_path(self) -> Path:
        return self.state_dir / "policy.yaml"

    @property
    def socket_path(self) -> Path:
        return self.state_dir / "musex.sock"

    @property
    def spool(self) -> Path:
        return self.state_dir / "spool" / "jobs"


class Daemon:
    def __init__(self, config: DaemonConfig):
        self.cfg = config
        self.state_dir = config.state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.spool.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.state_dir / "audit.jsonl")
        self.auth = Authenticator(ClientStore(self.state_dir / "clients.json"))
        self._policy: Optional[Policy] = None
        self._policy_hash: Optional[str] = None
        self._lock = threading.Lock()
        self._server: Optional[socket.socket] = None
        self._stopping = threading.Event()

    # -- policy ------------------------------------------------------------
    def policy(self) -> Policy:
        """Reload on change; malformed policy fails closed (deny all)."""
        try:
            text = self.cfg.policy_path.read_text()
        except OSError:
            text = ""
        digest = hashlib.sha256(text.encode()).hexdigest()
        if digest == self._policy_hash and self._policy is not None:
            return self._policy
        before = self._policy_hash
        self._policy_hash = digest
        if not text.strip():
            self._policy = Policy.deny_all(self.cfg.home, self.state_dir, digest)
            if before is not None:
                self.audit.record("policy_changed", before=before, after=digest,
                                  note="policy empty/missing; deny all")
            return self._policy
        try:
            self._policy = Policy.from_text(text, self.cfg.home, self.state_dir)
            if before is not None and before != digest:
                self.audit.record("policy_changed", before=before, after=digest)
        except PolicyError as e:
            self._policy = Policy.deny_all(self.cfg.home, self.state_dir, digest)
            self.audit.record("policy_malformed", error=str(e),
                              note="failing closed: deny all")
        return self._policy

    # -- job storage ---------------------------------------------------------
    def _job_dir(self, job_id: str) -> Path:
        return self.cfg.spool / job_id

    def _write_record(self, job_dir: Path, record: dict[str, Any]) -> None:
        (job_dir / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True))

    def _read_record(self, job_id: str) -> Optional[dict[str, Any]]:
        path = self._job_dir(job_id) / "record.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text())
        except ValueError:
            return None

    @staticmethod
    def _verify_inputs(job: dict[str, Any], job_dir: Path) -> Optional[str]:
        for inp in job["inputs"]:
            path = job_dir / "inputs" / inp["name"]
            if not path.exists():
                return f"input {inp['name']} missing"
            data = path.read_bytes()
            if len(data) != inp["bytes"]:
                return f"input {inp['name']} size mismatch"
            if hashlib.sha256(data).hexdigest() != inp["sha256"]:
                return f"input {inp['name']} hash mismatch"
        return None

    # -- core flow -----------------------------------------------------------
    def submit(self, envelope: Any) -> dict[str, Any]:
        ok, why = self.auth.verify(envelope)
        if not ok:
            self.audit.record("auth_denied", reason=why,
                              principal=(envelope or {}).get("principal")
                              if isinstance(envelope, dict) else None)
            return {"status": "denied", "reason": f"auth: {why}"}
        principal = envelope["principal"]
        job = envelope["payload"]
        try:
            validate_job(job)
        except SchemaError as e:
            self.audit.record("schema_rejected", principal=principal, error=str(e))
            return {"status": "denied", "reason": f"schema: {e}"}
        job_id, verb = job["job_id"], f"{job['adapter']}.{job['verb']}"
        job_dir = self._job_dir(job_id)
        with self._lock:
            if job_dir.exists():
                self.audit.record("job_id_reused", job_id=job_id, principal=principal)
                return {"status": "denied", "job_id": job_id,
                        "reason": "job_id already used (immutable IDs)"}
            job_dir.mkdir(parents=True)
        self.audit.record("submitted", job_id=job_id, principal=principal, verb=verb,
                          resource=job["resource"],
                          inputs=[{"name": i["name"], "sha256": i["sha256"]}
                                  for i in job["inputs"]])
        # Materialize inputs into the daemon-owned spool; verify hashes.
        (job_dir / "inputs").mkdir()
        (job_dir / "outputs").mkdir()
        for inp in job["inputs"]:
            try:
                data = base64.b64decode(inp["content_b64"], validate=True)
            except ValueError:
                return self._finish(job, job_dir, "failed", "input content_b64 invalid")
            (job_dir / "inputs" / inp["name"]).write_bytes(data)
        err = self._verify_inputs(job, job_dir)
        if err:
            return self._finish(job, job_dir, "failed", err)

        decision = self.policy().decide(principal, verb, job["resource"])
        if not decision.allowed:
            self.audit.record("acl_denied", job_id=job_id, verb=verb,
                              reason=decision.reason)
            return self._finish(job, job_dir, "denied", decision.reason)
        constraints = decision.rule.constraints if decision.rule else {}
        if constraints.get("network"):
            return self._finish(job, job_dir, "denied",
                                "network grants are not supported")
        record = {"job": job, "principal": principal, "verb": verb,
                  "approval": decision.approval, "constraints": constraints,
                  "state": "parked" if decision.approval == "ask" else "approved",
                  "parked_at": time.time() if decision.approval == "ask" else None}
        self._write_record(job_dir, record)
        if decision.approval == "ask":
            self.audit.record("parked", job_id=job_id, verb=verb,
                              resource=job["resource"])
            return {"status": "parked", "job_id": job_id,
                    "reason": "awaiting Ken's approval (musex approve "
                              f"{job_id})"}
        self.audit.record("approved", job_id=job_id, by="policy:auto")
        return self._execute(record, job_dir)

    def approve(self, job_id: str, by: str = "cli") -> dict[str, Any]:
        record = self._read_record(job_id)
        if record is None:
            return {"status": "error", "reason": f"unknown job {job_id}"}
        if record["state"] != "parked":
            return {"status": "error", "job_id": job_id,
                    "reason": f"job is {record['state']}, not parked"}
        if time.time() - (record["parked_at"] or 0) > self.cfg.parked_ttl_s:
            self.audit.record("parked_expired", job_id=job_id)
            record["state"] = "expired"
            self._write_record(self._job_dir(job_id), record)
            return {"status": "denied", "job_id": job_id,
                    "reason": "parked job expired; resubmit"}
        job_dir = self._job_dir(job_id)
        err = self._verify_inputs(record["job"], job_dir)
        if err:
            self.audit.record("approval_refused", job_id=job_id, reason=err)
            return self._finish(record["job"], job_dir, "failed",
                                f"inputs changed since submit: {err}")
        self.audit.record("approved", job_id=job_id, by=by)
        record["state"] = "approved"
        self._write_record(job_dir, record)
        return self._execute(record, job_dir)

    def reject(self, job_id: str, by: str = "cli") -> dict[str, Any]:
        record = self._read_record(job_id)
        if record is None or record["state"] != "parked":
            return {"status": "error", "job_id": job_id, "reason": "not a parked job"}
        record["state"] = "rejected"
        self._write_record(self._job_dir(job_id), record)
        self.audit.record("rejected", job_id=job_id, by=by)
        return {"status": "rejected", "job_id": job_id}

    def _execute(self, record: dict[str, Any], job_dir: Path) -> dict[str, Any]:
        job, job_id = record["job"], record["job"]["job_id"]
        err = self._verify_inputs(job, job_dir)
        if err:
            return self._finish(job, job_dir, "failed", err)
        rule_timeout = record["constraints"].get("timeout_s", DEFAULT_TIMEOUT_S)
        asked = job["params"].get("timeout_s", rule_timeout)
        timeout_s = min(float(asked), float(rule_timeout))
        argv = adapters.build_argv(
            job["adapter"],
            {"blender_bin": self.cfg.blender_bin,
             "ffmpeg_bin": self.cfg.ffmpeg_bin},
            job, job_dir)
        read_paths = [canonical(job["resource"], self.cfg.home),
                      *adapters.cage_read_paths(job["adapter"])]
        self.audit.record("running", job_id=job_id, verb=record["verb"],
                          timeout_s=timeout_s)
        started_at = datetime.now(timezone.utc)
        started_mono = time.monotonic()
        result = run_worker(argv, job_dir, self.state_dir, read_paths, timeout_s,
                            job_id, record["verb"],
                            lambda ev, **kw: self.audit.record(ev, **kw))
        duration_s = time.monotonic() - started_mono
        finished_at = datetime.now(timezone.utc)
        # Daemon-written header: declared log.txt is never empty, even
        # when the worker is silent (ffmpeg with -nostats, live test-3
        # Dec 23, 2026: empty log failed manifest verification).
        header = (
            "musex job log\n"
            f"job_id: {job_id}\n"
            f"verb: {record['verb']}\n"
            f"adapter: {job['adapter']}\n"
            f"status: {result.status}\n"
            f"exit_code: {result.exit_code}\n"
            f"cage: {result.cage}\n"
            f"timeout_s: {timeout_s}\n"
            f"started_at: {started_at.isoformat()}\n"
            f"finished_at: {finished_at.isoformat()}\n"
            f"duration_s: {duration_s:.3f}\n"
        )
        outputs_dir = job_dir / "outputs"
        outputs_dir.mkdir(parents=True, exist_ok=True)
        (outputs_dir / "log.txt").write_text(
            header
            + "\n[stdout]\n" + (result.stdout or "(no stdout)\n")
            + "\n[stderr]\n" + (result.stderr or "(no stderr)\n"))
        tail = stderr_tail(result.stderr)
        fail_extra: dict[str, Any] = {"exit_code": result.exit_code,
                                      "cage": result.cage}
        if tail:
            fail_extra["stderr_tail"] = tail
        if result.status != "done":
            return self._finish(job, job_dir, result.status,
                                f"worker exit {result.exit_code}",
                                **fail_extra)
        # Output manifest verification: zero-output success is impossible.
        manifest, missing = [], []
        for out in job["outputs"]:
            path = job_dir / "outputs" / out.rstrip("/")
            if path.is_dir():
                files = [p for p in path.rglob("*") if p.is_file()]
                if not files:
                    missing.append(out)
                for p in files:
                    manifest.append(self._manifest_entry(job_dir, p))
            elif path.is_file() and path.stat().st_size > 0:
                manifest.append(self._manifest_entry(job_dir, path))
            else:
                missing.append(out)
        if missing or not manifest:
            return self._finish(job, job_dir, "failed",
                                f"declared outputs missing/empty: {missing or job['outputs']}",
                                **fail_extra)
        max_bytes = record["constraints"].get("max_output_bytes")
        total = sum(m["bytes"] for m in manifest)
        if max_bytes and total > max_bytes:
            return self._finish(job, job_dir, "failed",
                                f"output {total} bytes exceeds cap {max_bytes}",
                                **fail_extra)
        return self._finish(job, job_dir, "done", "ok",
                            exit_code=result.exit_code, cage=result.cage,
                            manifest=manifest)

    @staticmethod
    def _manifest_entry(job_dir: Path, path: Path) -> dict[str, Any]:
        data = path.read_bytes()
        return {"path": str(path.relative_to(job_dir / "outputs")),
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def _finish(self, job: dict[str, Any], job_dir: Path, status: str,
                reason: str, **extra: Any) -> dict[str, Any]:
        record = self._read_record(job["job_id"]) or {"job": job}
        record["state"] = status
        self._write_record(job_dir, record)
        self.audit.record(status, job_id=job["job_id"], reason=reason,
                          **{k: v for k, v in extra.items() if k != "manifest"})
        return {"status": status, "job_id": job["job_id"], "reason": reason, **extra}

    # -- socket server ---------------------------------------------------------
    def handle(self, message: Any) -> dict[str, Any]:
        if not isinstance(message, dict) or "type" not in message:
            return {"status": "error", "reason": "message must have a type"}
        kind = message["type"]
        if kind == "submit":
            return self.submit(message.get("envelope"))
        if kind == "approve":
            return self.approve(str(message.get("job_id", "")), by="cli")
        if kind == "reject":
            return self.reject(str(message.get("job_id", "")), by="cli")
        if kind == "status":
            parked = [p.parent.name for p in self.cfg.spool.glob("*/record.json")
                      if (self._read_record(p.parent.name) or {}).get("state") == "parked"]
            return {"status": "ok", "pid": os.getpid(), "parked": parked,
                    "policy_rules": len(self.policy().rules)}
        if kind == "stop":
            self._stopping.set()
            return {"status": "stopping"}
        return {"status": "error", "reason": f"unknown message type {kind!r}"}

    def serve_forever(self) -> None:
        lock_path = self.state_dir / "daemon.lock"
        # flock, not existence: the kernel releases it when the holder
        # dies (launchctl kickstart -k, crash, reboot), so a stale lock
        # file can never block restart. A live second daemon still fails.
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            raise RuntimeError(
                f"another MuseX daemon holds {lock_path}; refusing to "
                "start a second one.")
        os.ftruncate(lock_fd, 0)
        os.write(lock_fd, str(os.getpid()).encode())
        sock_path = self.cfg.socket_path
        if sock_path.exists():
            sock_path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        sock_path.chmod(0o600)
        server.listen(16)
        server.settimeout(0.5)
        self._server = server
        self.audit.record("daemon_started", pid=os.getpid())
        threading.Thread(target=self._inbox_loop, daemon=True).start()
        try:
            while not self._stopping.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._serve_conn, args=(conn,),
                                 daemon=True).start()
        finally:
            server.close()
            sock_path.unlink(missing_ok=True)
            os.close(lock_fd)  # releases flock; lock file stays, harmless
            self.audit.record("daemon_stopped", pid=os.getpid())

    # -- file-drop transport -------------------------------------------------
    # Muse (cloud) cannot reach the local socket; it writes a signed
    # envelope JSON into ~/.musex/inbox/ through the paired-device file
    # channel and reads the result from ~/.musex/outbox/. Same envelope,
    # same auth, same ACL as socket submit. Admin verbs (approve/stop)
    # are NEVER accepted from files — Ken's approval stays local CLI.
    def _inbox_loop(self) -> None:
        inbox = self.state_dir / "inbox"
        outbox = self.state_dir / "outbox"
        processed = self.state_dir / "processed"
        for d in (inbox, outbox, processed):
            d.mkdir(parents=True, exist_ok=True)
        while not self._stopping.is_set():
            try:
                for path in sorted(inbox.glob("*.json")):
                    if time.time() - path.stat().st_mtime < 1.0:
                        continue  # may still be mid-write
                    self._process_inbox_file(path, outbox, processed)
            except Exception as e:  # transport must never kill the daemon
                self.audit.record("inbox_error", reason=str(e))
            self._stopping.wait(1.0)

    def _process_inbox_file(self, path: Path, outbox: Path,
                            processed: Path) -> None:
        try:
            message = json.loads(path.read_text())
        except (ValueError, OSError) as e:
            result = {"status": "error", "reason": f"inbox file unreadable: {e}"}
            job_id = path.stem
        else:
            if isinstance(message, dict) and message.get("type") == "submit":
                result = self.submit(message.get("envelope"))
            else:
                result = {"status": "error",
                          "reason": "file transport accepts submit only"}
            job_id = str(result.get("job_id") or path.stem)
        tmp = outbox / f".{job_id}.tmp"
        tmp.write_text(json.dumps(result, indent=2))
        tmp.replace(outbox / f"{job_id}.json")
        self.audit.record("inbox_processed", job_id=job_id,
                          status=result.get("status"))
        path.replace(processed / path.name)

    def _serve_conn(self, conn: socket.socket) -> None:
        with conn:
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            try:
                message = json.loads(data.decode() or "{}")
                response = self.handle(message)
            except (ValueError, UnicodeDecodeError) as e:
                response = {"status": "error", "reason": f"bad JSON: {e}"}
            conn.sendall((json.dumps(response) + "\n").encode())

    def stop(self) -> None:
        self._stopping.set()
