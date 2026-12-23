"""Worker cage (spec §7): subprocess, scrubbed env, timeout with
process-group kill, Seatbelt profile on macOS with honest fallback.

Params are never shell text: argv arrays only, shell=False always.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


STDERR_TAIL_LIMIT = 2000  # chars; failure evidence, not a log dump


def stderr_tail(stderr: str, limit: int = STDERR_TAIL_LIMIT) -> str:
    """Bounded tail of worker stderr for outbox/audit failure records.
    Without it a cage dyld failure is just "exit 71" (Dec 23, 2026)."""
    text = (stderr or "").strip()
    if len(text) <= limit:
        return text
    return "[truncated] ..." + text[-(limit - 16):]


@dataclass
class WorkerResult:
    status: str  # done | failed | timeout | killed
    exit_code: int | None
    stdout: str
    stderr: str
    cage: str  # "seatbelt" | "unavailable-fallback"


def seatbelt_profile(job_dir: Path, state_dir: Path, read_paths: list[Path]) -> str:
    """macOS Seatbelt (sandbox-exec) profile: system.sb baseline (without
    it, Python/Blender abort on startup — verified on Ken's Mac mini
    Dec 20, 2026, probe B), restricted reads, write only inside the job
    dir, no network, state dir (policy/keys/audit) denied. Containment verified: write-outside, read-state, and network all
    refused. Rule order matters (last match wins): the job spool lives
    inside the state dir, so job-dir read/write is re-allowed AFTER the
    state-dir deny — the worker reaches its own job, nothing else in
    state (policy/keys/audit stay denied). iokit + file-issue-extension
    are Metal's requirements: without them Blender 5.3.1 segfaults in
    MTLTexture (verified on Ken's Mac mini Dec 20, 2026, probe F —
    minimal grant set, no cache-write or read-all needed)."""
    job_dir = job_dir.resolve(strict=False)
    state_dir = state_dir.resolve(strict=False)

    def sb(path: Path) -> str:  # profile-string escaping, no injection
        return str(path).replace("\\", "\\\\").replace('"', '\\"')

    seen: set[str] = set()
    read_lines = []
    for p in read_paths:
        resolved = str(p.resolve(strict=False))
        if resolved not in seen:
            seen.add(resolved)
            read_lines.append(f'  (subpath "{sb(Path(resolved))}")')
    reads = "\n".join(read_lines)
    return f"""(version 1)
(import "system.sb")
(allow process-exec)
(allow process-fork)
(allow signal (target self))
(allow sysctl-read)
(allow mach-lookup)
(allow ipc-posix-shm)
(allow file-map-executable)
(allow file-read-metadata)
(allow iokit-open)
(allow iokit-get-properties)
(allow file-issue-extension)
(allow file-read*
  (subpath "/usr")
  (subpath "/System")
  (subpath "/Library")
  (subpath "/bin")
  (subpath "/sbin")
  (subpath "/etc")
  (subpath "/private/etc")
  (subpath "/dev")
  (subpath "/private/var/db/dyld")
  (subpath "/var/db/dyld")
  (subpath "/Applications")
  (subpath "{sb(job_dir)}")
{reads})
(allow file-write* (subpath "/dev"))
(deny file-read* (subpath "{sb(state_dir)}"))
(deny file-write* (subpath "{sb(state_dir)}"))
(allow file-read* (subpath "{sb(job_dir)}"))
(allow file-write* (subpath "{sb(job_dir)}"))
(deny network*)
"""


def scrubbed_env(job_dir: Path, job_id: str, verb: str) -> dict[str, str]:
    """No credentials, tokens, or .env values ever reach a worker.
    HOME/TMPDIR/cache vars all point inside the job dir: macOS system
    shims (xcrun behind /usr/bin/python3) write cache files, and in
    the cage those writes must land in the one writable place or the
    shim spams stderr (macOS CI, Dec 23, 2026)."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(job_dir),
        "TMPDIR": str(job_dir / "tmp"),
        "XDG_CACHE_HOME": str(job_dir / "cache"),
        "CLANG_MODULE_CACHE_PATH": str(job_dir / "cache" / "clang"),
        "LANG": "en_US.UTF-8",
        "MUSEX_JOB_ID": job_id,
        "MUSEX_VERB": verb,
        "MUSEX_JOB_DIR": str(job_dir),
    }


def run_worker(argv: list[str], job_dir: Path, state_dir: Path,
               read_paths: list[Path], timeout_s: float,
               job_id: str, verb: str, log) -> WorkerResult:
    job_dir = job_dir.resolve(strict=False)
    (job_dir / "tmp").mkdir(parents=True, exist_ok=True)
    (job_dir / "cache" / "clang").mkdir(parents=True, exist_ok=True)
    # The executable itself (Blender.app, or the fake in tests) must be
    # readable/executable inside the cage; its directory joins read_paths.
    exe = Path(argv[0])
    if exe.is_absolute():
        read_paths = [*read_paths, exe.resolve(strict=False).parent]
    sandbox_exec = shutil.which("sandbox-exec") if sys.platform == "darwin" else None
    if sandbox_exec:
        profile_path = job_dir / "seatbelt.sb"
        profile_path.write_text(seatbelt_profile(job_dir, state_dir, read_paths))
        full_argv = [sandbox_exec, "-f", str(profile_path), *argv]
        cage = "seatbelt"
    else:
        # Honest fallback: ACL + scrubbed env + timeout still apply, but
        # there is no OS cage on this platform. Logged, never silent.
        log("cage_unavailable", job_id=job_id, platform=sys.platform,
            note="sandbox-exec unavailable; worker runs without OS cage")
        full_argv = argv
        cage = "unavailable-fallback"
    try:
        proc = subprocess.Popen(
            full_argv, cwd=str(job_dir), env=scrubbed_env(job_dir, job_id, verb),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            shell=False, start_new_session=True,
        )
    except OSError as e:
        return WorkerResult("failed", None, "", f"spawn failed: {e}", cage)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        status = "done" if proc.returncode == 0 else "failed"
        return WorkerResult(status, proc.returncode, stdout, stderr, cage)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        stdout, stderr = proc.communicate()
        return WorkerResult("timeout", proc.returncode, stdout, stderr, cage)
