"""Adapter registry: generalized per-app rules (spec §8, v0.2.0).

Each adapter declares, in one place:
  - binary_config: which DaemonConfig field names its executable
    (Ken/daemon configuration, never client-supplied)
  - verbs: the counted verb set, each with its exact param schema
  - validate_params: per-verb parameter validation
  - build_argv: daemon-owned command construction
  - cage_read_paths: explicit extra directories the worker cage may
    read so the adapter's binary can load (e.g. Homebrew dylibs).
    Declared in code Ken reviews, never client-supplied, never
    read-all; validated narrow at import (see validate_cage_read_paths)

Muse supplies intent + parameters only. The daemon builds argv from a
fixed template; no client string ever becomes a flag. There is no
shell adapter, ever, and no raw-argv/raw-flags escape hatch in any
adapter — ffmpeg flags are a language of their own (filters can read
files and fetch URLs), so `video.compress` accepts a preset name,
never flags.

Blender, stated plainly: scene.py is arbitrary Python running as Ken
inside the worker cage — code execution in a glass room.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

PLAIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ParamError(ValueError):
    pass


def _plain_name(value: Any, field: str) -> str:
    if (not isinstance(value, str) or not PLAIN_NAME_RE.match(value)
            or value in (".", "..") or "/" in value or "\\" in value):
        raise ParamError(f"params.{field} must be a plain file name")
    return value


def _timeout(params: dict[str, Any]) -> None:
    timeout = params.get("timeout_s")
    if timeout is not None and (not isinstance(timeout, (int, float))
                                or isinstance(timeout, bool) or timeout <= 0):
        raise ParamError("params.timeout_s must be positive")


# -- Blender ---------------------------------------------------------------
def _validate_blender(params: dict[str, Any], input_names: set[str],
                      outputs: list[str]) -> None:
    scene = _plain_name(params.get("scene", "scene.py"), "scene")
    if scene not in input_names:
        raise ParamError(f"scene {scene!r} is not among inputs")
    frames = params.get("frames", [1])
    if (not isinstance(frames, list) or not frames
            or not all(isinstance(f, int) and not isinstance(f, bool)
                       and f > 0 for f in frames)):
        raise ParamError("params.frames must be a non-empty list of positive ints")
    _timeout(params)


def _blender_argv(binary: str, job: dict[str, Any], job_dir: Path) -> list[str]:
    params = job["params"]
    scene = job_dir / "inputs" / params.get("scene", "scene.py")
    frames = ",".join(str(f) for f in params.get("frames", [1]))
    return [
        binary,
        "-b",                              # background / headless
        "--python", str(scene),
        "--python-exit-code", "1",         # crashed scene must report failed
        "--",                              # args for the scene script
        "--musex-verb", job["verb"],
        "--musex-frames", frames,
        "--musex-output-dir", str(job_dir / "outputs"),
    ]


# -- Video (ffmpeg) ----------------------------------------------------------
# Presets are daemon-owned argv templates. Adding a preset is a code
# change Ken reviews, not a parameter Muse invents.
VIDEO_PRESETS: dict[str, list[str]] = {
    # YouTube master: keep resolution, high quality, faststart.
    "youtube-1440p": [
        "-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p",
        "-crf", "18", "-preset", "slow",
        "-c:a", "aac", "-b:a", "160k",
        "-movflags", "+faststart",
    ],
    "youtube-720p": [
        "-vf", "scale=-2:720",
        "-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p",
        "-crf", "20", "-preset", "medium",
        "-c:a", "aac", "-b:a", "128k",
        "-movflags", "+faststart",
    ],
    "draft": [
        "-vf", "scale=-2:720",
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-crf", "28", "-preset", "veryfast",
        "-c:a", "aac", "-b:a", "96k",
        "-movflags", "+faststart",
    ],
}
VIDEO_INPUT_EXTS = {".mp4", ".mov", ".mkv", ".webm", ".m4v"}


def _validate_video(params: dict[str, Any], input_names: set[str],
                    outputs: list[str]) -> None:
    preset = params.get("preset")
    if preset not in VIDEO_PRESETS:
        raise ParamError(
            f"params.preset must be one of {sorted(VIDEO_PRESETS)}")
    inp = _plain_name(params.get("input"), "input")
    if Path(inp).suffix.lower() not in VIDEO_INPUT_EXTS:
        raise ParamError(
            f"params.input extension must be one of {sorted(VIDEO_INPUT_EXTS)}")
    if inp not in input_names:
        raise ParamError(f"input {inp!r} is not among inputs (spool only)")
    out = _plain_name(params.get("output"), "output")
    if Path(out).suffix.lower() != ".mp4":
        raise ParamError("params.output must end in .mp4")
    if out == inp:
        raise ParamError("params.output must differ from params.input")
    if out not in outputs:
        raise ParamError(f"output {out!r} must be declared in outputs")
    _timeout(params)


def _video_argv(binary: str, job: dict[str, Any], job_dir: Path) -> list[str]:
    params = job["params"]
    return [
        binary,
        "-nostdin", "-hide_banner", "-loglevel", "warning",
        "-protocol_whitelist", "file",     # no URL inputs, ever
        "-i", str(job_dir / "inputs" / params["input"]),
        "-map", "0:v:0", "-map", "0:a?",   # first video, audio if present
        "-map_metadata", "-1",
        *VIDEO_PRESETS[params["preset"]],
        "-y", str(job_dir / "outputs" / params["output"]),
    ]


# -- Cage read paths -----------------------------------------------------------
# A self-contained binary (Blender.app) needs no extra reads: its
# libraries live in the bundle. A Homebrew binary does not: ffmpeg at
# /usr/local/bin/ffmpeg symlinks into the Cellar and its dylibs resolve
# through /usr/local/lib and /usr/local/opt (verified live Dec 23, 2026:
# exit 71 in the cage without them). The adapter declares exactly those
# prefixes — both Homebrew roots — and nothing else.
HOMEBREW_CAGE_READ_PATHS = (
    "/usr/local/lib",
    "/usr/local/opt",
    "/usr/local/Cellar",
    "/opt/homebrew/lib",
    "/opt/homebrew/opt",
    "/opt/homebrew/Cellar",
)

_FORBIDDEN_CAGE_ROOTS = {"Users", "home", "root", "private", "Volumes"}


def validate_cage_read_paths(paths: Any) -> tuple[str, ...]:
    """Narrow-or-reject: absolute, at least two components deep, no
    wildcards/quotes/dotdot, never user-data roots. A declared path is
    a reviewed code change, so anything broad is a bug, not a config."""
    if not isinstance(paths, (tuple, list)):
        raise ValueError("cage_read_paths must be a tuple of paths")
    seen: set[str] = set()
    for raw in paths:
        if not isinstance(raw, str) or not raw.startswith("/"):
            raise ValueError(f"cage read path must be absolute: {raw!r}")
        if any(c in raw for c in '*?[]\\"\n\r') or "~" in raw:
            raise ValueError(f"cage read path has forbidden characters: {raw!r}")
        parts = Path(raw).parts  # ('/', 'usr', 'local', 'lib')
        if len(parts) < 3 or ".." in parts:
            raise ValueError(f"cage read path too broad: {raw!r}")
        if parts[1] in _FORBIDDEN_CAGE_ROOTS:
            raise ValueError(f"cage read path under user data root: {raw!r}")
        norm = str(Path(raw))
        if norm in seen:
            raise ValueError(f"duplicate cage read path: {raw!r}")
        seen.add(norm)
    return tuple(str(Path(p)) for p in paths)


# -- Registry ----------------------------------------------------------------
@dataclass(frozen=True)
class VerbSpec:
    params: frozenset[str]
    validate: Callable[[dict[str, Any], set[str], list[str]], None]
    build_argv: Callable[[str, dict[str, Any], Path], list[str]]


@dataclass(frozen=True)
class AdapterSpec:
    binary_config: str  # DaemonConfig field naming the executable
    verbs: dict[str, VerbSpec]
    cage_read_paths: tuple[str, ...] = ()


REGISTRY: dict[str, AdapterSpec] = {
    "blender": AdapterSpec(
        binary_config="blender_bin",
        verbs={
            "preview": VerbSpec(frozenset({"scene", "frames", "timeout_s"}),
                                _validate_blender, _blender_argv),
            "render": VerbSpec(frozenset({"scene", "frames", "timeout_s"}),
                               _validate_blender, _blender_argv),
        },
    ),
    "video": AdapterSpec(
        binary_config="ffmpeg_bin",
        cage_read_paths=HOMEBREW_CAGE_READ_PATHS,
        verbs={
            "compress": VerbSpec(
                frozenset({"preset", "input", "output", "timeout_s"}),
                _validate_video, _video_argv),
        },
    ),
}


for _spec in REGISTRY.values():
    validate_cage_read_paths(_spec.cage_read_paths)


def cage_read_paths(adapter: str) -> list[Path]:
    return [Path(p) for p in REGISTRY[adapter].cage_read_paths]


def known_verb(verb: str) -> bool:
    adapter, _, name = verb.partition(".")
    return adapter in REGISTRY and name in REGISTRY[adapter].verbs


def build_argv(adapter: str, binaries: dict[str, str], job: dict[str, Any],
               job_dir: Path) -> list[str]:
    spec = REGISTRY[adapter]  # schema rejects unknown earlier
    return spec.verbs[job["verb"]].build_argv(
        binaries[spec.binary_config], job, job_dir)
