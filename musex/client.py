"""Client helpers: build jobs, sign envelopes, talk to the daemon socket."""
from __future__ import annotations

import base64
import hashlib
import json
import socket
from pathlib import Path
from typing import Any

from .auth import sign


def make_job(job_id: str, adapter: str, verb: str, resource: str,
             params: dict[str, Any], input_files: dict[str, bytes],
             outputs: list[str]) -> dict[str, Any]:
    inputs = [{
        "name": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "content_b64": base64.b64encode(data).decode(),
    } for name, data in sorted(input_files.items())]
    return {"musex": 1, "job_id": job_id, "adapter": adapter, "verb": verb,
            "resource": resource, "params": params, "inputs": inputs,
            "outputs": outputs}


def send(socket_path: Path, message: dict[str, Any]) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(str(socket_path))
        sock.sendall((json.dumps(message) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode())


def submit(socket_path: Path, principal: str, key_hex: str,
           job: dict[str, Any]) -> dict[str, Any]:
    return send(socket_path, {"type": "submit",
                              "envelope": sign(key_hex, principal, job)})
