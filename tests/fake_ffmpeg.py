#!/usr/bin/env python3
"""Fake ffmpeg for tests: honors the daemon's fixed template shape,
records argv to argv.json beside the output, writes a fake mp4.

Input content markers drive failure modes:
  MUSEX_CRASH  -> exit 1 (ffmpeg failure)
  MUSEX_SILENT -> success with no stdout/stderr (ffmpeg -nostats)
"""
import json
import sys
from pathlib import Path


def main() -> int:
    argv = sys.argv[1:]
    assert "-protocol_whitelist" in argv, "daemon must restrict protocols"
    assert argv[argv.index("-protocol_whitelist") + 1] == "file"
    inp = Path(argv[argv.index("-i") + 1])
    out = Path(argv[-1])
    if b"MUSEX_CRASH" in inp.read_bytes():
        print("fake ffmpeg: invalid data", file=sys.stderr)
        return 1
    data = inp.read_bytes()
    out.write_bytes(b"FAKEMP4 " + data)
    (out.parent / "argv.json").write_text(json.dumps(argv))
    if b"MUSEX_SILENT" not in data:
        print(f"fake ffmpeg: {inp.name} -> {out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
