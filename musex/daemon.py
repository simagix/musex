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
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import adapters
from .audit import AuditLog
from .auth import (APPROVAL_FIELDS, APPROVAL_MAX_TTL_S, Authenticator,
                   ClientStore, job_input_hash,
                   verify_approval_signature)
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
    def clients_path(self) -> Path:
        return self.state_dir / "clients.json"

    @property
    def pins_path(self) -> Path:
        return self.state_dir / "policy-pins.json"

    @property
    def socket_path(self) -> Path:
        return self.state_dir / "musex.sock"

    @property
    def spool(self) -> Path:
        return self.state_dir / "spool" / "jobs"

    @property
    def status_path(self) -> Path:
        return self.state_dir / "status.json"

    @property
    def approval_nonces_path(self) -> Path:
        return self.state_dir / "approval-nonces.json"


class Daemon:
    def __init__(self, config: DaemonConfig):
        self.cfg = config
        self.state_dir = config.state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.spool.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.state_dir / "audit.jsonl")
        self.auth = Authenticator(ClientStore(config.clients_path))
        self._policy: Optional[Policy] = None
        self._policy_hash: Optional[str] = None
        self._lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._started_at = time.time()
        self._server: Optional[socket.socket] = None
        self._stopping = threading.Event()
        self._load_job_states()

    # -- status heartbeat ----------------------------------------------------
    # ~/.musex/status.json is the readable heartbeat: daemon state,
    # pin state, and per-job queued/parked/running/terminal state
    # with elapsed time and last event. Written atomically (tmp +
    # replace) on every transition and once a second while serving,
    # so the file channel never reads a torn half-write. It carries
    # no secrets — job ids, verbs, hashes, timings only.
    @staticmethod
    def _iso(ts: Optional[float]) -> Optional[str]:
        if ts is None:
            return None
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()

    def _load_job_states(self) -> None:
        for path in self.cfg.spool.glob("*/record.json"):
            try:
                record = json.loads(path.read_text())
            except (ValueError, OSError):
                continue
            if isinstance(record, dict) and isinstance(record.get("job"), dict):
                self._track(record, write=False)

    def _track(self, record: dict[str, Any], event: Optional[str] = None,
               write: bool = True) -> None:
        job = record.get("job") or {}
        job_id = job.get("job_id")
        if not isinstance(job_id, str):
            return
        now = time.time()
        with self._state_lock:
            prev = self._jobs.get(job_id, {})
            state = record.get("state", prev.get("state", "queued"))
            # "approved" is the brief claim before execution: queued.
            display = "queued" if state == "approved" else state
            entry = {
                "job_id": job_id,
                "state": display,
                "verb": record.get("verb", prev.get("verb")),
                "principal": record.get("principal", prev.get("principal")),
                "resource": job.get("resource", prev.get("resource")),
                "input_hash": record.get("input_hash")
                or prev.get("input_hash")
                or (job_input_hash(job) if job else None),
                "submitted_at": record.get("submitted_at",
                                           prev.get("submitted_at")),
                "parked_at": record.get("parked_at", prev.get("parked_at")),
                "started_at": record.get("started_at", prev.get("started_at")),
                "finished_at": record.get("finished_at",
                                          prev.get("finished_at")),
                "last_event": event or record.get("last_event")
                or prev.get("last_event") or display,
                "last_event_at": now if event else prev.get("last_event_at", now),
            }
            self._jobs[job_id] = entry
        if write:
            self._write_status()

    def _job_snapshot(self, entry: dict[str, Any],
                      now: float) -> dict[str, Any]:
        state = entry["state"]
        if state == "running" and entry.get("started_at"):
            elapsed = now - entry["started_at"]
        elif state == "parked" and entry.get("parked_at"):
            elapsed = now - entry["parked_at"]
        elif entry.get("finished_at") and entry.get("submitted_at"):
            elapsed = entry["finished_at"] - entry["submitted_at"]
        elif entry.get("submitted_at"):
            elapsed = now - entry["submitted_at"]
        else:
            elapsed = 0.0
        return {
            **entry,
            "elapsed_s": round(max(elapsed, 0.0), 3),
            "submitted_at_iso": self._iso(entry.get("submitted_at")),
            "parked_at_iso": self._iso(entry.get("parked_at")),
            "started_at_iso": self._iso(entry.get("started_at")),
            "finished_at_iso": self._iso(entry.get("finished_at")),
            "last_event_at_iso": self._iso(entry.get("last_event_at")),
        }

    def status_snapshot(self) -> dict[str, Any]:
        now = time.time()
        with self._state_lock:
            jobs = {job_id: self._job_snapshot(entry, now)
                    for job_id, entry in sorted(self._jobs.items())}
        pin = self.pin_state()
        return {
            "version": 1,
            "daemon": "running" if not self._stopping.is_set() else "stopping",
            "pid": os.getpid(),
            "started_at": self._started_at,
            "started_at_iso": self._iso(self._started_at),
            "updated_at": now,
            "updated_at_iso": self._iso(now),
            "pin": pin,
            "policy_rules": len(self.policy().rules)
            if pin["state"] == "ok" else 0,
            "approvers": sorted(self.auth.store.approvers()),
            "parked": [j for j, e in jobs.items() if e["state"] == "parked"],
            "running": [j for j, e in jobs.items() if e["state"] == "running"],
            "queued": [j for j, e in jobs.items() if e["state"] == "queued"],
            "jobs": jobs,
        }

    def _write_status(self) -> None:
        try:
            snapshot = self.status_snapshot()
            tmp = self.cfg.status_path.with_name(
                f".status.json.tmp-{os.getpid()}-{threading.get_ident()}")
            tmp.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
            tmp.chmod(0o644)
            tmp.replace(self.cfg.status_path)
        except OSError:
            pass  # heartbeat must never break job execution

    def _heartbeat_loop(self) -> None:
        while not self._stopping.wait(1.0):
            self._write_status()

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

    # -- policy/clients hash pinning (v0.3.0) --------------------------------
    # The courier channel that carries signed envelopes can also write
    # files on the Mac, so "Muse cannot edit the rulebook" was design
    # intent, not enforcement. Pinning closes the silent-edit path:
    # the daemon records sha256(policy.yaml) and sha256(clients.json)
    # in policy-pins.json, written ONLY by the local socket-admin
    # command `musex policy-accept` (never file transport). Any
    # mismatch, missing pin, malformed pin, or a pin file left
    # writable (accept writes it 0400) fails closed: no job submits
    # or executes until Ken accepts locally. Honest limit: an
    # attacker with arbitrary same-user file write can replace the
    # pin file too — but a replaced pin is writable by default and
    # rejected as untrusted, and every accept/block is audited.
    _PIN_FILES = ("policy.yaml", "clients.json")

    def _current_hashes(self) -> dict[str, Optional[str]]:
        hashes: dict[str, Optional[str]] = {}
        for name in self._PIN_FILES:
            try:
                hashes[name] = hashlib.sha256(
                    (self.state_dir / name).read_bytes()).hexdigest()
            except OSError:
                hashes[name] = None
        return hashes

    def pin_state(self) -> dict[str, Any]:
        current = self._current_hashes()
        files = {name: ("missing" if current[name] is None else "unpinned")
                 for name in self._PIN_FILES}
        pins_path = self.cfg.pins_path
        if not pins_path.exists():
            return {"state": "missing", "files": files,
                    "reason": "no policy pin recorded; run "
                              "`musex policy-accept` locally"}
        try:
            mode = pins_path.stat().st_mode
        except OSError as e:
            return {"state": "untrusted", "files": files,
                    "reason": f"policy pin unreadable: {e}"}
        if mode & 0o222:
            return {"state": "untrusted", "files": files,
                    "reason": "policy pin file is writable (accept writes "
                              "it 0400); refusing to trust it — run "
                              "`musex policy-accept` locally"}
        try:
            pin = json.loads(pins_path.read_text())
            pinned = pin["files"]
            if pin.get("version") != 1 or not isinstance(pinned, dict) \
                    or set(pinned) != set(self._PIN_FILES) \
                    or not all(isinstance(v, str) and len(v) == 64
                               for v in pinned.values()):
                raise ValueError("pin structure invalid")
        except (ValueError, OSError, KeyError, TypeError) as e:
            return {"state": "malformed", "files": files,
                    "reason": f"policy pin malformed ({e}); run "
                              "`musex policy-accept` locally"}
        for name in self._PIN_FILES:
            if current[name] is None:
                files[name] = "missing"
            elif current[name] == pinned[name]:
                files[name] = "ok"
            else:
                files[name] = "mismatch"
        bad = [n for n, s in files.items() if s != "ok"]
        if bad:
            return {"state": "mismatch", "files": files,
                    "accepted_at": pin.get("accepted_at"),
                    "reason": "policy pin mismatch ("
                              + ", ".join(f"{n}: {files[n]}" for n in bad)
                              + "); jobs refused until Ken runs "
                              "`musex policy-accept` locally"}
        return {"state": "ok", "files": files,
                "accepted_at": pin.get("accepted_at"), "reason": "pinned"}

    def _pin_gate(self, action: str, job_id: Optional[str] = None,
                  principal: Optional[str] = None) -> Optional[dict[str, Any]]:
        """None if pinned-ok; else a denied result (fail closed)."""
        state = self.pin_state()
        if state["state"] == "ok":
            return None
        self.audit.record("pin_blocked", action=action, job_id=job_id,
                          principal=principal, pin_state=state["state"],
                          files=state["files"], reason=state["reason"])
        result: dict[str, Any] = {"status": "denied",
                                  "reason": state["reason"], "pin": state}
        if job_id:
            result["job_id"] = job_id
        return result

    def policy_accept(self, by: str = "cli") -> dict[str, Any]:
        """Record current policy/clients hashes as the pin.

        Local socket-admin only (handle() routes it; file transport
        accepts submit only). Refuses to pin a malformed policy or
        clients file — fix the file first, then accept.
        """
        before = self.pin_state()
        try:
            policy_text = self.cfg.policy_path.read_text()
        except OSError as e:
            return self._accept_refused(f"policy.yaml unreadable: {e}")
        try:
            Policy.from_text(policy_text, self.cfg.home, self.state_dir)
        except PolicyError as e:
            return self._accept_refused(f"policy.yaml malformed: {e}")
        try:
            clients = json.loads(self.cfg.clients_path.read_text())
        except (ValueError, OSError) as e:
            return self._accept_refused(f"clients.json unreadable: {e}")
        if not isinstance(clients, dict) or not clients:
            return self._accept_refused("clients.json must be a non-empty mapping")
        hashes = self._current_hashes()
        if any(v is None for v in hashes.values()):
            return self._accept_refused("policy.yaml/clients.json missing")
        pin = {"version": 1, "algorithm": "sha256", "files": hashes,
               "accepted_at": datetime.now(timezone.utc).isoformat(),
               "accepted_by": by}
        tmp = self.cfg.pins_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(pin, indent=2, sort_keys=True) + "\n")
        tmp.chmod(0o400)
        tmp.replace(self.cfg.pins_path)
        self.cfg.pins_path.chmod(0o400)
        # Force policy reload under the newly accepted bytes.
        self._policy, self._policy_hash = None, None
        self.audit.record("policy_accepted", by=by, files=hashes,
                          previous_state=before["state"])
        return {"status": "ok", "pin": self.pin_state()}

    def _accept_refused(self, reason: str) -> dict[str, Any]:
        self.audit.record("policy_accept_refused", reason=reason)
        return {"status": "error", "reason": reason, "pin": self.pin_state()}

    # -- job storage ---------------------------------------------------------
    def _job_dir(self, job_id: str) -> Path:
        return self.cfg.spool / job_id

    def _write_record(self, job_dir: Path, record: dict[str, Any],
                      event: Optional[str] = None) -> None:
        (job_dir / "record.json").write_text(
            json.dumps(record, indent=2, sort_keys=True))
        self._track(record, event=event)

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
        # Pin gate first: a tampered clients.json must never get to
        # authenticate anyone, and a tampered policy never decides.
        blocked = self._pin_gate(
            "submit",
            principal=(envelope or {}).get("principal")
            if isinstance(envelope, dict) else None)
        if blocked:
            return blocked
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
        now = time.time()
        record = {"job": job, "principal": principal, "verb": verb,
                  "approval": decision.approval, "constraints": constraints,
                  "input_hash": job_input_hash(job),
                  "submitted_at": now,
                  "state": "parked" if decision.approval == "ask" else "approved",
                  "parked_at": now if decision.approval == "ask" else None,
                  "started_at": None, "finished_at": None,
                  "last_event": "parked" if decision.approval == "ask"
                  else "queued"}
        self._write_record(job_dir, record, event=record["last_event"])
        if decision.approval == "ask":
            self.audit.record("parked", job_id=job_id, verb=verb,
                              resource=job["resource"],
                              input_hash=record["input_hash"])
            return {"status": "parked", "job_id": job_id,
                    "input_hash": record["input_hash"],
                    "reason": "awaiting Ken's approval (musex approve "
                              f"{job_id}, or a signed remote approval)"}
        self.audit.record("approved", job_id=job_id, by="policy:auto")
        return self._execute(record, job_dir)

    def _parked_record_or_error(self, job_id: str):
        """(record, None) if parked and unexpired, else (None, result)."""
        record = self._read_record(job_id)
        if record is None:
            return None, {"status": "error", "job_id": job_id,
                          "reason": f"unknown job {job_id}"}
        if record.get("state") != "parked":
            return None, {"status": "error", "job_id": job_id,
                          "reason": f"job is {record.get('state')}, not parked"}
        if time.time() - (record.get("parked_at") or 0) > self.cfg.parked_ttl_s:
            self.audit.record("parked_expired", job_id=job_id)
            record["state"] = "expired"
            record["finished_at"] = time.time()
            record["last_event"] = "expired"
            self._write_record(self._job_dir(job_id), record, event="expired")
            return None, {"status": "denied", "job_id": job_id,
                          "reason": "parked job expired; resubmit"}
        return record, None

    def _claim_parked(self, record: dict[str, Any], by: str,
                      **audit_fields: Any) -> Optional[dict[str, Any]]:
        """Claim a parked job for execution. Caller holds _state_lock.

        Returns an error/final result, or None when claimed (record
        now approved/queued). Pin and input-hash checks run here so
        local and remote approval share them exactly.
        """
        job_id = record["job"]["job_id"]
        blocked = self._pin_gate("approve", job_id=job_id)
        if blocked:
            return blocked  # stays parked; accept, then approve again
        job_dir = self._job_dir(job_id)
        err = self._verify_inputs(record["job"], job_dir)
        if err:
            self.audit.record("approval_refused", job_id=job_id, reason=err)
            return self._finish(record["job"], job_dir, "failed",
                                f"inputs changed since submit: {err}")
        self.audit.record("approved", job_id=job_id, by=by, **audit_fields)
        record["state"] = "approved"
        record["approved_by"] = by
        record["approved_at"] = time.time()
        record["last_event"] = "queued"
        self._write_record(job_dir, record, event="queued")
        return None

    def approve(self, job_id: str, by: str = "cli") -> dict[str, Any]:
        """Local socket-admin approval — unchanged, Ken at his Mac."""
        with self._state_lock:
            record, error = self._parked_record_or_error(job_id)
            if error:
                return error
            claimed = self._claim_parked(record, by=by)
            if claimed:
                return claimed
        return self._execute(record, self._job_dir(job_id))

    # -- remote approval (Ken-held key) --------------------------------------
    # A parked `ask` job may be approved from anywhere by an approval
    # envelope signed with Ken's own Ed25519 key. The approver public
    # key lives in clients.json with role=approver (pin-protected:
    # pairing one takes effect only after local policy-accept), is
    # distinct from every submitter identity/key, and cannot submit
    # jobs. Muse can carry the envelope through the inbox but cannot
    # forge it — approving its own job would need Ken's seed.
    # Approval binds job_id + input_hash, expires within an hour,
    # and its nonce is single-use across daemon restarts.
    def _approval_rejected(self, reason: str, approval: Any) -> dict[str, Any]:
        job_id = approval.get("job_id") if isinstance(approval, dict) else None
        approver = approval.get("approver") if isinstance(approval, dict) else None
        self.audit.record("approval_rejected", job_id=job_id,
                          approver=approver, reason=reason)
        result: dict[str, Any] = {"status": "denied", "reason": reason}
        if isinstance(job_id, str):
            result["job_id"] = job_id
        return result

    def _load_approval_nonces(self) -> Optional[dict[str, Any]]:
        path = self.cfg.approval_nonces_path
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text())
        except (ValueError, OSError):
            return None
        return data if isinstance(data, dict) else None

    def _consume_approval_nonce(self, approver: str, nonce: str,
                                job_id: str, expires_at: int) -> Optional[str]:
        """Persist nonce as used; error string if replay/store bad.

        Caller holds _state_lock. Prunes expired entries on write.
        """
        store = self._load_approval_nonces()
        if store is None:
            return "approval nonce store malformed; refusing approval"
        now = int(time.time())
        store = {k: v for k, v in store.items()
                 if isinstance(v, dict) and v.get("expires_at", 0) > now}
        key = hashlib.sha256(f"{approver}\0{nonce}".encode()).hexdigest()
        if key in store:
            return "approval nonce already used (replay)"
        store[key] = {"approver": approver, "job_id": job_id,
                      "expires_at": expires_at, "used_at": now}
        path = self.cfg.approval_nonces_path
        tmp = path.with_name(f".approval-nonces.tmp-{os.getpid()}")
        tmp.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n")
        tmp.chmod(0o600)
        tmp.replace(path)
        path.chmod(0o600)
        return None

    def remote_approve(self, approval: Any) -> dict[str, Any]:
        # Pin first: a tampered clients.json must never get to name
        # an approver, exactly as it must never authenticate a job.
        job_hint = approval.get("job_id") if isinstance(approval, dict) else None
        blocked = self._pin_gate(
            "remote-approve",
            job_id=job_hint if isinstance(job_hint, str) else None)
        if blocked:
            self.audit.record("approval_rejected", job_id=job_hint,
                              reason=blocked["reason"])
            return blocked
        if not isinstance(approval, dict) \
                or set(approval) != APPROVAL_FIELDS:
            return self._approval_rejected(
                "approval fields must be " + "/".join(sorted(APPROVAL_FIELDS)),
                approval)
        if approval["type"] != "approval" or approval["version"] != 1:
            return self._approval_rejected("approval type/version invalid",
                                           approval)
        approver, job_id = approval["approver"], approval["job_id"]
        if not isinstance(approver, str) or not approver \
                or not isinstance(job_id, str) or not job_id:
            return self._approval_rejected("approver/job_id invalid", approval)
        if not isinstance(approval["input_hash"], str) \
                or not re.fullmatch(r"[0-9a-f]{64}", approval["input_hash"]):
            return self._approval_rejected("input_hash invalid", approval)
        if not isinstance(approval["nonce"], str) \
                or not re.fullmatch(r"[0-9a-f]{32,64}", approval["nonce"]):
            return self._approval_rejected("nonce invalid", approval)
        if not isinstance(approval["signature"], str) \
                or not re.fullmatch(r"[0-9a-f]{128}", approval["signature"]):
            return self._approval_rejected("signature invalid", approval)
        issued, expires = approval["issued_at"], approval["expires_at"]
        if not isinstance(issued, int) or isinstance(issued, bool) \
                or not isinstance(expires, int) \
                or isinstance(expires, bool):
            return self._approval_rejected("approval timestamps invalid",
                                           approval)
        now = int(time.time())
        if expires <= now:
            return self._approval_rejected("approval expired", approval)
        if issued > now + 300:
            return self._approval_rejected(
                "approval issued_at in the future", approval)
        if not (0 < expires - issued <= APPROVAL_MAX_TTL_S):
            return self._approval_rejected(
                f"approval ttl must be 1..{APPROVAL_MAX_TTL_S}s", approval)
        approvers = self.auth.store.approvers()
        public_key = approvers.get(approver)
        if public_key is None:
            return self._approval_rejected(
                f"unknown approver {approver!r}", approval)
        if not verify_approval_signature(public_key, approval):
            return self._approval_rejected("bad approval signature", approval)
        with self._state_lock:
            record, error = self._parked_record_or_error(job_id)
            if error:
                return self._approval_rejected(error["reason"], approval)
            if approver == record.get("principal"):
                return self._approval_rejected(
                    "approver must differ from submitter", approval)
            submitter = self.auth.store.load().get(record.get("principal"))
            if isinstance(submitter, dict) \
                    and submitter.get("public_key") == public_key:
                return self._approval_rejected(
                    "approver key must differ from submitter key", approval)
            expected = record.get("input_hash") \
                or job_input_hash(record["job"])
            if approval["input_hash"] != expected:
                return self._approval_rejected(
                    "input_hash does not match parked job", approval)
            nonce_error = self._consume_approval_nonce(
                approver, approval["nonce"], job_id, expires)
            if nonce_error:
                return self._approval_rejected(nonce_error, approval)
            claimed = self._claim_parked(
                record, by=f"remote:{approver}", approver=approver,
                input_hash=expected, approval_expires_at=expires)
            if claimed:
                return claimed
        return self._execute(record, self._job_dir(job_id))

    def reject(self, job_id: str, by: str = "cli") -> dict[str, Any]:
        with self._state_lock:
            record = self._read_record(job_id)
            if record is None or record.get("state") != "parked":
                return {"status": "error", "job_id": job_id,
                        "reason": "not a parked job"}
            record["state"] = "rejected"
            record["finished_at"] = time.time()
            record["last_event"] = "rejected"
            self._write_record(self._job_dir(job_id), record,
                               event="rejected")
        self.audit.record("rejected", job_id=job_id, by=by)
        return {"status": "rejected", "job_id": job_id}

    def _execute(self, record: dict[str, Any], job_dir: Path) -> dict[str, Any]:
        job, job_id = record["job"], record["job"]["job_id"]
        blocked = self._pin_gate("execute", job_id=job_id)
        if blocked:
            return self._finish(job, job_dir, "denied", blocked["reason"],
                                pin=blocked["pin"])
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
        record["state"] = "running"
        record["started_at"] = time.time()
        record["last_event"] = "running"
        self._write_record(job_dir, record, event="running")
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
        record.setdefault("submitted_at", time.time())
        record.setdefault("input_hash", job_input_hash(job))
        record["state"] = status
        record["finished_at"] = time.time()
        record["last_event"] = status
        self._write_record(job_dir, record, event=status)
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
        if kind == "approval":
            # Signed remote approval; authenticated by Ken's key,
            # not by socket trust. Same path as file transport.
            return self.remote_approve(message.get("approval"))
        if kind == "reject":
            return self.reject(str(message.get("job_id", "")), by="cli")
        if kind == "policy-accept":
            return self.policy_accept(by="cli")
        if kind == "status":
            self._write_status()
            heartbeat = self.status_snapshot()
            return {"status": "ok", "pid": os.getpid(),
                    "parked": heartbeat["parked"],
                    "running": heartbeat["running"],
                    "queued": heartbeat["queued"],
                    "pin": heartbeat["pin"],
                    "policy_rules": heartbeat["policy_rules"],
                    "approvers": heartbeat["approvers"],
                    "heartbeat": heartbeat}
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
        self.audit.record("daemon_started", pid=os.getpid(),
                          pin_state=self.pin_state()["state"])
        self._write_status()
        threading.Thread(target=self._inbox_loop, daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()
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
            self._write_status()
            sock_path.unlink(missing_ok=True)
            os.close(lock_fd)  # releases flock; lock file stays, harmless
            self.audit.record("daemon_stopped", pid=os.getpid())

    # -- file-drop transport -------------------------------------------------
    # Muse (cloud) cannot reach the local socket; it writes a signed
    # envelope JSON into ~/.musex/inbox/ through the paired-device file
    # channel and reads the result from ~/.musex/outbox/. Same envelope,
    # same auth, same ACL as socket submit. Admin verbs (approve/
    # reject/stop/status/policy-accept) are NEVER accepted from
    # files. The one exception is `approval`: a remote-approval
    # envelope signed by Ken's own approver key, verified
    # end-to-end — the courier carries it, Ken authored it.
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
            elif isinstance(message, dict) \
                    and message.get("type") == "approval":
                result = self.remote_approve(message.get("approval"))
            else:
                result = {"status": "error",
                          "reason": "file transport accepts submit and "
                                    "signed approval only"}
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
