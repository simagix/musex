# Changelog

## 0.2.0 — 2026-12-21 (staging; live Mac test pending Ken home)

- Adapter registry (`musex/adapters.py`): each adapter declares its
  executable config, counted verbs, per-verb param schema, validation,
  and daemon-owned argv construction in one place. Schema and policy
  both validate against the registry; unknown adapter/verb/param and
  unknown policy verbs are rejected.
- Blender rules explicit in that shape: `scene.py` spool input,
  daemon-fixed command, frames from params, cage job folder, no network.
- New `video.compress` verb (ffmpeg): preset names only
  (`youtube-1440p`, `youtube-720p`, `draft`), spool input only, plain
  output name declared in outputs, `-protocol_whitelist file`, no raw
  flags/argv from the client ever. Approval auto in the example policy,
  scoped to `~/VideoJobs/**`. Binary via `--ffmpeg-bin` daemon config.
- Cage read paths are adapter-declared: `video` declares the Homebrew
  prefixes (`/usr/local/{lib,opt,Cellar}`, `/opt/homebrew/{lib,opt,Cellar}`)
  so ffmpeg's dylibs load inside Seatbelt (live failure Dec 23, 2026:
  exit 71 without them); `blender` declares none (self-contained .app).
  Paths are validated narrow at import — absolute, two-plus components,
  no wildcards, never user-data roots. No read-all, ever.
- Worker failures carry a bounded `stderr_tail` (2000 chars) in the
  result/outbox and the audit record, so a cage failure shows its
  dyld message instead of a bare exit code.
- Declared `log.txt` is never empty: the daemon writes a header
  (job/verb/adapter/status/exit/cage/timeout/start/finish/duration)
  before worker stdout/stderr, so a silent worker (ffmpeg `-nostats`,
  live test-3 Dec 23, 2026) cannot fail manifest verification with a
  zero-byte log.
- 43 tests (fake Blender + fake ffmpeg), stdlib only.

## 0.1.0 — 2026-12-20

- Phase 1 daemon live on the Mac mini: headless local broker, launchd
  LaunchAgent, fail-closed.
- Blender adapter: `blender.preview` (auto) and `blender.render` (ask),
  scoped to `~/BlenderJobs/**`, Seatbelt-caged workers, no network.
- Default-deny ACL in Ken-owned `~/.musex/policy.yaml` (auto / ask / absent =
  denied); no shell verb, ever.
- Signed job envelopes: Ed25519 (`muse-cloud`) for cloud submission, HMAC for
  local CLI clients; file-drop transport via `~/.musex/inbox|outbox`, admin
  verbs refused from files.
- Approval park for render jobs, verified output manifests, audit log.
- `VERSION` file and `python3 -m musex --version`.
