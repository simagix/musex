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

    def pair_pubkey(self, principal: str, public_key_hex: str) -> None:
        bytes.fromhex(public_key_hex)  # validate hex
        if len(bytes.fromhex(public_key_hex)) != 32:
            raise ValueError("ed25519 public key must be 32 bytes")
        data = self.load()
        data[principal] = {"alg": "ed25519", "public_key": public_key_hex}
        self._save(data)

    def pair(self, principal: str) -> str:
        data = self.load()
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
        else:
            expected = hmac.new(bytes.fromhex(entry), canonical_json(body),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, str(envelope["signature"])):
                return False, "bad signature"
        ts = envelope["timestamp"]
        if not isinstance(ts, int) or abs((now or int(time.time())) - ts) > TIMESTAMP_WINDOW_S:
            return False, "timestamp outside window"
        nonce_key = (principal, str(envelope["nonce"]))
        if nonce_key in self._seen_nonces:
            return False, "replayed nonce"
        self._seen_nonces.add(nonce_key)
        return True, "ok"
