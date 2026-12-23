"""Job schema validation (spec §3): unknown adapter/verb/field = reject.

Per-verb param schemas live in the adapter registry (adapters.py);
this module validates the envelope shape, then delegates params.
"""
from __future__ import annotations

import re
from typing import Any

from .adapters import REGISTRY, ParamError

JOB_FIELDS = {"musex", "job_id", "adapter", "verb", "resource", "params",
              "inputs", "outputs"}
INPUT_FIELDS = {"name", "sha256", "bytes", "content_b64"}
JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SchemaError(ValueError):
    pass


def validate_job(job: Any) -> dict[str, Any]:
    if not isinstance(job, dict):
        raise SchemaError("job must be an object")
    unknown = set(job) - JOB_FIELDS
    if unknown:
        raise SchemaError(f"unknown job fields: {sorted(unknown)}")
    missing = JOB_FIELDS - set(job)
    if missing:
        raise SchemaError(f"missing job fields: {sorted(missing)}")
    if job["musex"] != 1:
        raise SchemaError("musex schema version must be 1")
    if not isinstance(job["job_id"], str) or not JOB_ID_RE.match(job["job_id"]):
        raise SchemaError("job_id must match [A-Za-z0-9][A-Za-z0-9._-]*")
    adapter, verb = job["adapter"], job["verb"]
    if adapter not in REGISTRY:
        raise SchemaError(f"unknown adapter {adapter!r}")
    if verb not in REGISTRY[adapter].verbs:
        raise SchemaError(f"unknown verb {adapter}.{verb}")
    verb_spec = REGISTRY[adapter].verbs[verb]
    if not isinstance(job["resource"], str) or not job["resource"]:
        raise SchemaError("resource must be a non-empty path string")

    params = job["params"]
    if not isinstance(params, dict):
        raise SchemaError("params must be an object")
    unknown_p = set(params) - verb_spec.params
    if unknown_p:
        raise SchemaError(f"unknown params for {adapter}.{verb}: {sorted(unknown_p)}")

    inputs = job["inputs"]
    if not isinstance(inputs, list) or not inputs:
        raise SchemaError("inputs must be a non-empty list")
    names = set()
    for inp in inputs:
        if not isinstance(inp, dict) or set(inp) != INPUT_FIELDS:
            raise SchemaError(f"input fields must be {sorted(INPUT_FIELDS)}")
        name = inp["name"]
        if not isinstance(name, str) or "/" in name or "\\" in name \
                or name in ("", ".", ".."):
            raise SchemaError("input name must be a plain file name")
        if name in names:
            raise SchemaError(f"duplicate input {name!r}")
        names.add(name)
        if not isinstance(inp["sha256"], str) or not SHA256_RE.match(inp["sha256"]):
            raise SchemaError("input sha256 must be 64 lowercase hex chars")
        if not isinstance(inp["bytes"], int) or isinstance(inp["bytes"], bool) \
                or inp["bytes"] < 0:
            raise SchemaError("input bytes must be a non-negative int")
        if not isinstance(inp["content_b64"], str):
            raise SchemaError("input content_b64 must be a string")

    outputs = job["outputs"]
    if not isinstance(outputs, list) or not outputs \
            or not all(isinstance(o, str) for o in outputs):
        raise SchemaError("outputs must be a non-empty list of relative paths")
    for out in outputs:
        parts = out.rstrip("/").split("/")
        if out.startswith("/") or ".." in parts or "" in parts or "\\" in out:
            raise SchemaError(f"output path must be relative and clean: {out!r}")

    try:
        verb_spec.validate(params, names, outputs)
    except ParamError as e:
        raise SchemaError(str(e)) from e
    return job
