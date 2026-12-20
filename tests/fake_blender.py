#!/usr/bin/env python3
"""Fake Blender for tests: honors --python/--python-exit-code shape,
writes frame artifacts + scene_summary.json + env.json to the output dir.

Scene content markers drive failure modes:
  MUSEX_CRASH     -> exit 3 (crashed scene)
  MUSEX_SLEEP     -> sleep 30s (timeout test)
  MUSEX_NO_OUTPUT -> exit 0, write nothing (zero-output test)
"""
import json
import os
import sys
import time
from pathlib import Path


def main() -> int:
    argv = sys.argv[1:]
    scene = Path(argv[argv.index("--python") + 1])
    assert "--python-exit-code" in argv, "daemon must pass --python-exit-code"
    tail = argv[argv.index("--") + 1:]
    verb = tail[tail.index("--musex-verb") + 1]
    frames = [int(f) for f in tail[tail.index("--musex-frames") + 1].split(",")]
    out = Path(tail[tail.index("--musex-output-dir") + 1])
    content = scene.read_text()
    if "MUSEX_CRASH" in content:
        print("fake blender: scene crashed", file=sys.stderr)
        return 3
    if "MUSEX_SLEEP" in content:
        time.sleep(30)
    if "MUSEX_NO_OUTPUT" in content:
        return 0
    (out / "frames").mkdir(parents=True, exist_ok=True)
    for frame in frames:
        (out / "frames" / f"frame_{frame:04d}.png").write_bytes(
            f"FAKEPNG verb={verb} frame={frame}\n".encode())
    (out / "scene_summary.json").write_text(json.dumps(
        {"verb": verb, "frames": frames, "objects": ["Buding", "Tangy"]}))
    (out / "env.json").write_text(json.dumps(dict(os.environ)))
    print(f"fake blender: {verb} frames={frames} done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
