"""Client authentication: HMAC-SHA256 signed envelopes (spec §5).

Phase 1 choice: symmetric paired key instead of the spec's keypair sketch.
Rationale: stdlib-only (no Ed25519 in hashlib), one Mac + one client, and
the daemon already must protect clients.json at 0600. The envelope format
is unchanged if asymmetric signing replaces HMAC later.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

from . import ed25519
from typing import Any

TIMESTAMP_WINDOW_S = 300
APPROVAL_MAX_TTL_S = 3600
APPROVAL_FIELDS = {"type", "version", "approver", "job_id", "input_hash",
                   "issued_at", "expires_at", "nonce", "signature"}


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def new_key() -> str:
    return secrets.token_hex(32)


def sign(key_hex: str, principal: str, payload: dict[str, Any],
         timestamp: int | None = None, nonce: str | None = None) -> dict[str, Any]:
    envelope = {
        "principal": principal,
        "timestamp": int(time.time()) if timestamp is None else timestamp,
        "nonce": secrets.token_hex(16) if nonce is None else nonce,
        "payload": payload,
    }
    sig = hmac.new(bytes.fromhex(key_hex), canonical_json(envelope),
                   hashlib.sha256).hexdigest()
    return {**envelope, "signature": sig}


def sign_ed25519(seed_hex: str, principal: str, payload: dict[str, Any],
                 timestamp: int | None = None,
                 nonce: str | None = None) -> dict[str, Any]:
    """Envelope signed with Muse's private seed; daemon holds only the
    public key. No shared secret crosses chat or the file channel."""
    envelope = {
        "principal": principal,
        "timestamp": int(time.time()) if timestamp is None else timestamp,
        "nonce": secrets.token_hex(16) if nonce is None else nonce,
        "payload": payload,
    }
    sig = ed25519.sign(bytes.fromhex(seed_hex), canonical_json(envelope))
    return {**envelope, "signature": sig.hex()}


def job_input_hash(job: dict[str, Any]) -> str:
    """Hash binding an approval to the exact parked job.

    Input contents are represented by their declared sha256/byte
    counts (the daemon re-verifies the spooled bytes before running),
    and verb/resource/params/outputs are included so an approval for
    one job cannot be transplanted onto a different job that happens
    to share an input file.
    """
    material = {
        "job_id": job.get("job_id"),
        "adapter": job.get("adapter"),
        "verb": job.get("verb"),
        "resource": job.get("resource"),
        "params": job.get("params"),
        "inputs": [{"name": i.get("name"), "sha256": i.get("sha256"),
                    "bytes": i.get("bytes")}
                   for i in job.get("inputs", [])],
        "outputs": job.get("outputs"),
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def sign_approval(seed_hex: str, approver: str, job_id: str,
                  input_hash: str, ttl_s: int = 600,
                  issued_at: int | None = None,
                  nonce: str | None = None) -> dict[str, Any]:
    """Offline helper: Ken signs one parked job with his own key.

    The result is a file-transport message; Muse may carry it, but
    cannot forge it — the seed never leaves Ken's side.
    """
    if not (0 < int(ttl_s) <= APPROVAL_MAX_TTL_S):
        raise ValueError(f"approval ttl must be 1..{APPROVAL_MAX_TTL_S}s")
    issued = int(time.time()) if issued_at is None else int(issued_at)
    approval = {
        "type": "approval",
        "version": 1,
        "approver": approver,
        "job_id": job_id,
        "input_hash": input_hash,
        "issued_at": issued,
        "expires_at": issued + int(ttl_s),
        "nonce": secrets.token_hex(16) if nonce is None else nonce,
    }
    sig = ed25519.sign(bytes.fromhex(seed_hex), canonical_json(approval))
    return {"type": "approval",
            "approval": {**approval, "signature": sig.hex()}}


def verify_approval_signature(public_key_hex: str,
                              approval: dict[str, Any]) -> bool:
    body = {k: approval[k] for k in APPROVAL_FIELDS - {"signature"}}
    try:
        return ed25519.verify(bytes.fromhex(public_key_hex),
                              canonical_json(body),
                              bytes.fromhex(str(approval["signature"])))
    except (ValueError, KeyError, TypeError):
        return False


class ClientStore:
    """Paired clients: {principal: key_hex} in a 0600 JSON file."""

    def __init__(self, path: Path):
        self.path = path

    def load(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text())
        except (ValueError, OSError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict[str, str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        tmp.chmod(0o600)
        tmp.replace(self.path)
        self.path.chmod(0o600)

    @staticmethod
    def _check_pubkey(public_key_hex: str) -> str:
        pub = bytes.fromhex(public_key_hex)  # validate hex
        if len(pub) != 32:
            raise ValueError("ed25519 public key must be 32 bytes")
        return pub.hex()

    def pair_pubkey(self, principal: str, public_key_hex: str) -> None:
        public_key_hex = self._check_pubkey(public_key_hex)
        data = self.load()
        existing = data.get(principal)
        if isinstance(existing, dict) and existing.get("role") == "approver":
            raise ValueError(
                f"{principal!r} is an approver; refusing to turn it "
                "into a submitter")
        data[principal] = {"alg": "ed25519", "public_key": public_key_hex}
        self._save(data)

    def pair_approver(self, approver: str, public_key_hex: str) -> None:
        """Register Ken's approval key in pin-protected clients.json.

        Role separation is the point: an approver entry can sign
        approvals and nothing else — submit auth rejects it, and the
        submitter's key can never approve its own job. Local CLI
        only; takes effect after `musex policy-accept` re-pins
        clients.json.
        """
        public_key_hex = self._check_pubkey(public_key_hex)
        data = self.load()
        existing = data.get(approver)
        if existing is not None and not (
                isinstance(existing, dict)
                and existing.get("role") == "approver"):
            raise ValueError(
                f"{approver!r} is a submitter; approver must be a "
                "distinct identity")
        for name, entry in data.items():
            if name != approver and isinstance(entry, dict) \
                    and entry.get("public_key") == public_key_hex:
                raise ValueError(
                    "approver public key already registered to "
                    f"{name!r}; approval key must be distinct from "
                    "every submitter key")
        data[approver] = {"alg": "ed25519", "public_key": public_key_hex,
                          "role": "approver"}
        self._save(data)

    def approvers(self) -> dict[str, str]:
        return {name: entry["public_key"]
                for name, entry in self.load().items()
                if isinstance(entry, dict)
                and entry.get("role") == "approver"
                and entry.get("alg") == "ed25519"
                and isinstance(entry.get("public_key"), str)}

    def pair(self, principal: str) -> str:
        data = self.load()
        existing = data.get(principal)
        if isinstance(existing, dict) and existing.get("role") == "approver":
            raise ValueError(
                f"{principal!r} is an approver; refusing to turn it "
                "into a submitter")
        key = new_key()
        data[principal] = key
        self._save(data)
        return key

    def unpair(self, principal: str) -> bool:
        data = self.load()
        if principal not in data:
            return False
        del data[principal]
        self._save(data)
        return True


class Authenticator:
    def __init__(self, store: ClientStore):
        self.store = store
        self._seen_nonces: set[tuple[str, str]] = set()

    def verify(self, envelope: Any, now: int | None = None) -> tuple[bool, str]:
        if not isinstance(envelope, dict):
            return False, "envelope must be an object"
        if set(envelope) != {"principal", "timestamp", "nonce", "payload", "signature"}:
            return False, "envelope fields must be principal/timestamp/nonce/payload/signature"
        principal = envelope["principal"]
        entry = self.store.load().get(principal)
        if entry is None:
            return False, f"unpaired principal {principal!r}"
        if isinstance(entry, dict) and entry.get("role") == "approver":
            return False, "approver identity cannot submit jobs"
        body = {k: envelope[k] for k in ("principal", "timestamp", "nonce", "payload")}
        if isinstance(entry, dict) and entry.get("alg") == "ed25519":
            try:
                ok = ed25519.verify(bytes.fromhex(entry["public_key"]),
                                    canonical_json(body),
                                    bytes.fromhex(str(envelope["signature"])))
            except ValueError:
                ok = False
            if not ok:
                return False, "bad signature"
        elif isinstance(entry, str):
            try:
                key = bytes.fromhex(entry)
            except ValueError:
                return False, "paired key malformed"
            expected = hmac.new(key, canonical_json(body),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, str(envelope["signature"])):
                return False, "bad signature"
        else:
            return False, "paired entry malformed"
        ts = envelope["timestamp"]
        if not isinstance(ts, int) or abs((now or int(time.time())) - ts) > TIMESTAMP_WINDOW_S:
            return False, "timestamp outside window"
        nonce_key = (principal, str(envelope["nonce"]))
        if nonce_key in self._seen_nonces:
            return False, "replayed nonce"
        self._seen_nonces.add(nonce_key)
        return True, "ok"
