"""Adapters: fixed verb sets, argv arrays only (spec §8).

Phase 1 ships the Blender adapter. scene.py is arbitrary Python running
as Ken inside the worker cage — code execution, stated plainly.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any


def blender_argv(blender_bin: str, job: dict[str, Any], job_dir: Path) -> list[str]:
    params = job["params"]
    scene = job_dir / "inputs" / params.get("scene", "scene.py")
    frames = ",".join(str(f) for f in params.get("frames", [1]))
    return [
        blender_bin,
        "-b",                              # background / headless
        "--python", str(scene),
        "--python-exit-code", "1",         # crashed scene must report failed
        "--",                              # args for the scene script
        "--musex-verb", job["verb"],
        "--musex-frames", frames,
        "--musex-output-dir", str(job_dir / "outputs"),
    ]


def build_argv(adapter: str, blender_bin: str, job: dict[str, Any],
               job_dir: Path) -> list[str]:
    if adapter == "blender":
        return blender_argv(blender_bin, job, job_dir)
    raise ValueError(f"unknown adapter {adapter!r}")  # schema rejects earlier
