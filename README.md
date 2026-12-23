# MuseX

A local capability daemon: Muse (the agent) holds no OS permissions;
MuseX holds them, and only opens the doors on Ken's list.

> Codex has Astra. I built MuseX.

**Watch / read:** [film — "MuseX: Mac Access Broker for Muse"](https://youtu.be/GJTPYD9fqGw)
· [Short — "My AI has no hands. So I built it a doorman."](https://youtube.com/shorts/qQhaVrVl_-w)
· [blog — "Codex Has Astra. I Built MuseX."](https://www.simagix.com/2026/12/codex-has-astra-i-built-musex.html)

Muse sends typed, signed requests — `blender.preview`, `blender.render`,
`video.compress` —
never shell commands. The daemon checks each request against Ken's
rulebook (`~/.musex/policy.yaml`, default deny), parks anything marked
`ask` until Ken approves that one job, runs approved work in a caged
worker subprocess, verifies the output manifest, and writes every step
to an append-only audit log.

## ⚠️ Honest security paragraph

**The Blender adapter is code execution.** `scene.py` is arbitrary
Python running as Ken inside its cage. The cage scopes damage to the
job directory; it does not make arbitrary Python safe. Anyone who can
submit a signed request can run code as Ken within ACL+cage limits.
Approval is a checkpoint against accidents and over-eagerness — it is
**not** authentication against an attacker who already owns the Mac
session; nothing at this layer is. The daemon is a high-value target
because it holds OS rights and runs always; its defenses are
default-deny ACL, authenticated clients, a 0600 Unix socket (never a
LAN port), no network for workers, scrubbed worker environments, an
audit log, and a kill switch (`musex stop`). There is no shell verb,
ever, by design.

## Status

v0.1.0 live on Ken's Mac mini since Dec 20, 2026 (daemon + Blender).
v0.2.0 (adapter registry + `video.compress`) live-proven Dec 23, 2026.
v0.3.0 adds policy/clients hash pinning, Ken-held remote approval,
status heartbeat, and [`SECURITY.md`](SECURITY.md) (VERSION held at
0.3.0 while loose ends close). Repo private while security
questions are tightened. Spec:
[`musex-daemon-spec.md`](musex-daemon-spec.md).

## Layout

```
musex/            Python stdlib-only implementation (no pip deps)
  daemon.py       Unix-socket daemon: pin gate → auth → schema → ACL → approval → cage → audit
  policy.py       ACL engine (default deny, deny beats allow, canonical paths)
  yamlmini.py     minimal YAML subset parser for policy.yaml
  auth.py         Ed25519/HMAC signed envelopes, nonce+timestamp replay guard
  ed25519.py      pure-Python RFC 8032 signing (stdlib only)
  schema.py       strict job schema; unknown adapter/verb/field rejected
  worker.py       subprocess cage: Seatbelt profile (macOS), timeout+kill, scrubbed env
  adapters.py     adapter registry: per-app rules, daemon-owned argv
  audit.py        append-only JSONL audit log
  client.py       job builder + socket client
  cli.py          musex serve/stop/status/approve/reject/policy-accept/pair/unpair/submit
                  + approver-keygen/pair-approver/sign-approval
tests/            unittest acceptance suite + fake Blender/ffmpeg
examples/         example policy.yaml
```

## Run the tests

```sh
cd ~/workspace/musex
python3 -m unittest discover -s tests -v
```

58 tests, stdlib only, fake Blender/ffmpeg — no real binaries needed. On Linux
the Seatbelt cage is unavailable; the daemon logs `cage_unavailable`
per job and runs with ACL + scrubbed env + timeout only. On macOS it
generates a Seatbelt profile per job and runs the worker under
`sandbox-exec` (write only in the job dir, no network, state dir denied).

## Try it locally (staging)

```sh
mkdir -p /tmp/musex-demo/state
cp examples/policy.yaml /tmp/musex-demo/state/policy.yaml   # adjust paths
python3 -m musex --state-dir /tmp/musex-demo/state pair muse-ken --key-out /tmp/musex-demo/client.key
python3 -m musex --state-dir /tmp/musex-demo/state --blender-bin /path/to/blender serve &
python3 -m musex --state-dir /tmp/musex-demo/state policy-accept   # pin policy+clients (v0.3.0)
python3 -m musex --state-dir /tmp/musex-demo/state submit \
  --key-file /tmp/musex-demo/client.key --job-id film-preview-1 \
  --verb preview --resource ~/BlenderJobs/film1 --scene scene.py --frames 1,240
# renders park:
python3 -m musex --state-dir /tmp/musex-demo/state status
python3 -m musex --state-dir /tmp/musex-demo/state approve film-render-1
python3 -m musex --state-dir /tmp/musex-demo/state stop
```

## Mac install (as executed Dec 20, 2026)

1. Copy this tree to the Mac (e.g. `~/github.com/simagix/musex`),
   Ken reviews the diff first.
2. `mkdir -p ~/.musex && cp examples/policy.yaml ~/.musex/policy.yaml`,
   edit paths; `musex pair muse-ken` and hand the key to Muse's side.
3. Grant TCC permissions (Full Disk Access etc.) to the daemon's
   process identity — note Python interpreter identity is mushy for
   TCC; revisit packaging (app bundle / compiled binary) before this
   step matters.
4. launchd LaunchAgent sketch (`~/Library/LaunchAgents/com.simagix.musex.plist`):
   `ProgramArguments = [/usr/bin/python3, -m, musex, serve]`,
   `WorkingDirectory = ~/github.com/simagix/musex`, `RunAtLoad = true`,
   `KeepAlive = false` (a crashed daemon stays down until Ken looks —
   fail closed), stdout/stderr to `~/.musex/daemon.log`.
   Load with `launchctl bootstrap gui/$(id -u) …` — Ken's click.
5. Run one real film through daemon jobs alongside the watcher
   (spec §12 migration), then retire the watcher.

## Phase 1 defaults for spec §9 open decisions

1. **Approval channel:** local CLI (`musex approve <job-id>`) plus
   Ken-held signed remote approval through the inbox. An app tap
   wrapping the same signature is the recommended end state.
2. **Transport:** local Unix socket + file-drop inbox/outbox through the
   paired-device file channel. Envelopes are authenticated end-to-end
   (Ed25519), so the transport itself is never trusted. Admin verbs are
   refused from files; the one file-carried exception is a remote
   approval signed by Ken's approver key (below).
3. **Language:** Python, stdlib only. Revisit at publish time for TCC
   identity (app bundle / Go / Swift).
4. **Repo rename/publish:** `simagix/musex`, Apache 2.0 — still Ken's
   clicks, whenever he decides.

## Design choices / deviations from spec

- **Ed25519 signing** (pure-Python RFC 8032 in `musex/ed25519.py`,
  stdlib only): Muse holds the private seed, the daemon stores only the
  public key — no shared secret crosses chat or the file channel, and
  revocation is `musex unpair muse-cloud`. HMAC pairing remains for
  local CLI clients. `clients.json` is 0600.
- **policy.yaml kept**, via a small YAML-subset parser (`yamlmini.py`)
  supporting exactly the spec's format; anything outside the subset is
  a parse error and the daemon fails closed.
- **Inputs travel in the envelope** (base64 + sha256) and are
  materialized into the daemon-owned spool; re-hashed before execution
  and again at approval, so changed inputs are refused.
- **Admin commands** (approve/reject/stop/status/policy-accept) use
  the 0600 socket as same-user local trust — i.e. Ken at his own
  machine. Job submission always requires a signed envelope.
- **Policy/clients hash pinning** (v0.3.0): sha256 of `policy.yaml`
  and `clients.json` pinned in `policy-pins.json` (0400), written
  only by local `musex policy-accept`. Mismatch/missing/writable pin
  fails closed until Ken accepts. See [`SECURITY.md`](SECURITY.md)
  for the honest threat model and known limits.
- **Remote approval** (v0.3.0, Ken-held key): `musex approver-keygen
  --out <seed file>` (0600, never printed), `musex pair-approver ken
  <public_key>`, `musex policy-accept`. A parked job's `input_hash`
  appears in the parked result and `~/.musex/status.json`; Ken signs
  offline with `musex sign-approval --approver ken --key-file <seed>
  --job-id <id> --status-file ~/.musex/status.json --out approval.json`
  and the envelope travels through `~/.musex/inbox/`. Approvers are
  distinct from submitters and cannot submit; approvals expire
  within an hour and nonces are single-use across restarts.
- **Status heartbeat:** `~/.musex/status.json` (atomic, 1s while
  serving) with pin state and per-job queued/parked/running state,
  elapsed, and last event; `musex status` includes it.
- **Network grants** in a rule are rejected (no rule grants network;
  the cage denies it regardless).
- **ffmpeg is preset-only** (v0.2.0): `video.compress` takes a preset
  name, spool input, and plain output name. Raw flags/argv from the
  client are schema-rejected — ffmpeg filter syntax is code-adjacent
  and never crosses the envelope. The video adapter declares narrow
  cage read paths (Homebrew `lib`/`opt`/`Cellar` prefixes) so ffmpeg's
  dylibs load inside Seatbelt; declared paths are validated at import
  and never widen to read-all. Worker failures return a bounded
  `stderr_tail` in the result and audit log.
