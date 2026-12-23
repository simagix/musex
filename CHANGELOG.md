# Changelog

## 0.3.0 — 2026-12-23 (staging; VERSION held at 0.3.0 per Ken)

- macOS CI fix: worker env cache vars (`XDG_CACHE_HOME`,
  `CLANG_MODULE_CACHE_PATH`, alongside HOME/TMPDIR) point inside the
  job dir so the xcrun shim behind `/usr/bin/python3` writes its
  cache in the cage instead of spamming a silent worker's stderr;
  silent-worker test asserts header/non-empty log/stderr section,
  not exact platform silence.
- Repo hygiene: GitHub Actions CI (ubuntu + macos × Python
  3.10/3.12/3.13, full unittest suite), README links to the film,
  Short, and blog, `.gitignore` excludes local probes/scratch
  envelopes/seeds. Live-proven Dec 23: pin gate, Ken-held remote
  approval of a parked render, status heartbeat.

- Remote approval with a Ken-held key: approver Ed25519 public keys
  live in pin-protected `clients.json` with `role: approver`
  (distinct from every submitter identity/key; approvers cannot
  submit). A parked `ask` job can be approved from anywhere by a
  signed approval envelope through the inbox binding job_id +
  input_hash, expiring within an hour, nonce single-use across
  restarts. Replay/expired/wrong-hash/wrong-key/unknown-approver
  are rejected and audited; local socket `musex approve` unchanged.
  CLI: `approver-keygen` (seed to 0600 file, never printed),
  `pair-approver` (local; then `policy-accept`), `sign-approval`
  (offline; `--status-file` reads the parked input_hash).
- Status heartbeat: daemon writes `~/.musex/status.json` atomically
  on every transition and once a second while serving — pin state,
  approvers, parked/running/queued lists, per-job state, elapsed,
  last event, input_hash. `musex status` includes the heartbeat and
  shows the last one (marked stale) when the daemon is down.
- 58 tests (fake Blender + fake ffmpeg), stdlib only.

- Policy/clients hash pinning: daemon pins sha256 of `policy.yaml`
  and `clients.json` in `~/.musex/policy-pins.json` (mode 0400),
  written only by local socket-admin `musex policy-accept` — never
  file transport. Missing/mismatched/malformed/writable pin fails
  closed: submit and approve/execute refuse with a clear reason,
  status shows pin state, blocks and accepts are audited. Accept
  refuses to pin a malformed policy/clients file. Editing the
  rulebook or pairing/unpairing a client now takes effect only
  after Ken accepts locally.
- `SECURITY.md`: honest threat model — execution discipline, not
  file access; courier trust; known limits stated plainly.

## 0.2.0 — 2026-12-23 (live-proven on Ken's Mac; committed private)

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
