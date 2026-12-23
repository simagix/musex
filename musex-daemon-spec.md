# MuseX Daemon — Specification v0.1 (for Ken's approval)

*Dec 20, 2026. Status: Phase 1 (daemon core + Blender parity) built
and tested in staging at `~/workspace/musex/` after Ken approved
starting Dec 20 (Seiko video + blog published, gate cleared).
27/27 acceptance tests pass against a fake Blender. NOT installed on
Ken's Mac, NOT published; Mac install steps are sketched in README.md
and remain Ken's clicks.*
Supersedes the "manual watcher, launchd only by decision" stance in
`musex-vision.md` (Dec 19): Ken's decision Dec 20 is a headless daemon
holding the OS rights, governed by an explicit ACL, default deny.
"Codex has Astra; I built MuseX."*

## 1. What MuseX is

MuseX is a **local capability daemon** on Ken's Mac mini. It is the
only process that holds OS permissions (TCC: Full Disk Access,
Automation, Accessibility as needed). Muse — the agent — holds none.
Muse sends typed requests; the daemon checks them against Ken's
rulebook (the ACL), runs approved work in caged worker subprocesses,
and returns results and artifacts.

One sentence: **the daemon has the keys to the house, but it only
opens the doors on Ken's list, and it writes down every time it does.**

### Goals

- Replace the file-drop watcher with a proper request/response daemon,
  keeping the proven job loop: propose → preview → inspect → approve
  → execute → verify.
- Default deny. Installing MuseX grants OS rights; the ACL starts
  nearly empty, so rights without rules are inert.
- Semantic ACL: principal × adapter × verb × resource × approval
  class × constraints. No shell verb, ever.
- Every request auditable months later from the log alone.
- Ken's interaction surface is small: edit the rulebook rarely, tap
  approve on parked jobs, hit the kill switch if ever needed.

### Non-goals

- Not a general terminal, not remote shell, not an agent framework.
  Muse is the agent; MuseX is its local hands.
- Not a publishing/sending/spending tool. Upload, post, email,
  purchase are never adapter verbs; they stay Ken's clicks.
- Not multi-user, not multi-machine (v1). One Mac, one Ken, one Muse.
- No self-modification: MuseX cannot edit its own policy file, its
  own code, or its own approval records through any adapter.

## 2. Architecture

```
Muse (cloud agent)
   │  signed request envelope (typed verb + params + input hashes)
   ▼
Transport (pluggable — see §9, open decision)
   │
   ▼
┌─────────────────────────────────────────────────────┐
│ MuseX daemon (launchd LaunchAgent, runs as Ken)    │
│                                                     │
│  1. Authenticate client (paired key, §5)            │
│  2. Validate schema (unknown field/verb = reject)   │
│  3. ACL check (policy.yaml, default deny, §4)       │
│  4. Approval gate (auto / ask / parked, §6)         │
│  5. Spawn worker: Seatbelt cage, no network,        │
│     scrubbed env, timeout + process-group kill (§7) │
│  6. Verify outputs vs declared manifest             │
│  7. Append audit record; return result + artifacts  │
│                                                     │
│  Adapters: blender · assemble · tts · files ·       │
│            vscode · checks   (added one at a time)  │
└─────────────────────────────────────────────────────┘
```

The daemon is headless: no window, no menu bar requirement in v1
(a status/kill CLI covers it; menu bar is a later nicety).
It runs in Ken's user session via launchd, **never as root**.
If the daemon is not running, Muse has no hands — that is the
off switch, and `musex stop` must always work.

## 3. Requests and jobs

Every unit of work is a **job** with an immutable ID. Re-running
means a new ID (`-v2`, `-v3`); history is never rewritten.

```json
{
  "musex": 1,
  "job_id": "lesson12-v2-preview-03",
  "adapter": "blender",
  "verb": "preview",
  "params": { "frames": [1, 240, 720], "timeout_s": 600 },
  "inputs": [
    { "name": "scene.py", "sha256": "…", "bytes": 48213 }
  ],
  "outputs": ["frames/", "scene_summary.json", "log.txt"]
}
```

Rules:

- **Versioned schema.** Unknown adapter, verb, or field → reject,
  never ignore. This is what keeps the verb set counted.
- **Inputs hashed at submit; re-hashed before execution.** What was
  previewed/approved is byte-identical to what runs, or it refuses.
- **Job lifecycle:** `submitted → denied | parked → approved →
  running → done | failed | killed | timeout`. Every transition is
  an audit record. A job that produced nothing is `failed`, never
  `done` — output manifest is verified against declared outputs.
- **Atomic submit, single-writer.** One daemon instance (lock file);
  a second refuses to start. Stale lock is reported, not stolen.
- **Artifacts** (frames, mp4, diffs, reports) are returned by
  reference with size + hash; large blobs move through a spool
  directory the daemon owns, never through paths Muse chooses.

## 4. The ACL — Ken's rulebook

One file: `~/.musex/policy.yaml`. **Ken owns it.** It is outside
every adapter's allowlist, and a test proves a job attempting to
write it fails. But the courier file channel can write files on the
Mac, so ownership alone is intent, not enforcement. Since v0.3.0
the daemon therefore **hash-pins** `policy.yaml` and
`clients.json`: sha256 of both recorded in
`~/.musex/policy-pins.json` (mode 0400), written only by the local
socket-admin command `musex policy-accept` — never file transport.
Missing pin, mismatch, malformed pin, or a writable pin file fails
closed: no job submits or executes, status shows pin state, blocks
and accepts are audited. Accept refuses to pin a malformed
policy/clients file. Editing the rulebook or pairing/unpairing a
client takes effect only after Ken accepts locally;
`chmod 400 ~/.musex/policy.yaml` is a recommended cheap layer.
Honest limit: arbitrary same-user file write can replace the pin
too — a replaced pin is writable by default and rejected as
untrusted, and every accept is audited, but MuseX does not defend
against an attacker who already has Ken's session (see
`SECURITY.md`). A malformed policy also fails closed (deny all),
never open.

```yaml
version: 1
default: deny

rules:
  # Cheap, reversible: run while daemon is up
  - verb: blender.preview
    path: ~/BlenderJobs/**
    approval: auto
    constraints: { timeout_s: 600, network: false }

  # Expensive/final: park until Ken approves
  - verb: blender.render
    path: ~/BlenderJobs/**
    approval: ask
    constraints: { timeout_s: 7200, network: false }

  - verb: files.read
    path: ~/github.com/simagix/**
    approval: auto
    deny: ["**/.env", "**/.ssh/**", "**/*.pem", "**/.git/config"]

  - verb: files.write
    path: ~/github.com/simagix/**
    approval: ask            # unified diff shown before approval
    deny: ["**/.env", "**/.ssh/**", "**/*.pem", "**/.git/**"]

  - verb: checks.run-tests
    path: ~/github.com/simagix/musex
    approval: auto
    constraints: { timeout_s: 900, network: false }
```

Semantics:

- **First matching deny wins; no match = deny.** Deny patterns inside
  an allowed tree always override the allow.
- **Three approval classes only:** `auto`, `ask`, and absent (= deny).
  No permission matrix to manage.
- **Constraints are part of the rule**, not the request: timeout cap,
  network on/off, max output size. A request may ask for less, never
  more than the rule allows.
- **Paths are canonicalized** (symlinks resolved) before matching, so
  `~/BlenderJobs/../.ssh` does not sneak through. `~` expansion is
  the daemon's, against Ken's home, never the client's string.
- **Policy changes are audited** with before/after hash, so a loosened
  rule is visible in the log with a timestamp — and, since v0.3.0,
  inert until Ken runs `musex policy-accept` locally.

Day-to-day handling: Ken writes ~10 rules once. Adding a capability
later = adding one rule, deliberately. That is the entire ACL UX.

## 5. Client authentication

Today's file-drop has a known hole: anyone who can write the inbox
can submit jobs. The daemon closes it.

- At install, MuseX generates a keypair for the daemon and pairs
  **one** client identity (`muse-ken`) via a one-time pairing code
  Ken confirms on the Mac.
- Every request envelope is signed by the client key; unsigned,
  wrongly signed, or replayed (nonce + timestamp window) requests
  are denied and logged.
- The local API listens on a Unix socket (`~/.musex/musex.sock`,
  mode 0600) — **not** a LAN port. Remote reach (Muse is not on the
  Mac) goes through the transport decision in §9; whatever it is,
  it terminates at the same authenticated envelope check.
- Revocation is one command: `musex unpair muse-ken`. After that,
  Muse has no hands until Ken re-pairs.

## 6. Approvals

An `ask` job is **parked**: validated, ACL-matched, inputs hashed,
but not executed. Ken sees a plain-language summary — verb, path,
what will change (diff / frames / cost in time), input hashes —
and approves or rejects that one job. Approval is:

- **Per-job and single-use.** It authorizes exactly the hashed
  inputs that were previewed. Changed inputs = new job = new ask.
- **Expiring.** Parked jobs die after a TTL (default 24 h) rather
  than executing stale intent.
- **Recorded.** Who approved, when, through which channel, in the
  audit log.

Channels: local `musex approve <job-id>` (socket admin), and
remote approval signed by Ken's own Ed25519 approver key
(implemented v0.3.0). Approver public keys live in pin-protected
`clients.json` with `role: approver` — distinct from every
submitter identity/key, unable to submit jobs, paired locally and
effective only after `policy-accept`. The approval envelope
(`{type: approval, version, approver, job_id, input_hash,
issued_at, expires_at, nonce, signature}`) travels through the
inbox; the courier carries it, Ken authored it, Muse cannot forge
it. `input_hash` binds verb/resource/params/inputs/outputs;
expiry is at most one hour; nonces are single-use across restarts
(persisted in `~/.musex/approval-nonces.json`). Replay, expiry,
wrong hash/key, and unknown approver are rejected and audited,
and the pin gate runs before any approver is named. A Muse app
tap wrapping the same signature remains the recommended end
state. Approval is a checkpoint against accidents and
over-eagerness; it is **not** authentication against an attacker
who already owns the Mac, and the README says so plainly.

**Status heartbeat:** the daemon writes `~/.musex/status.json`
atomically on every job transition and once a second while
serving — pin state, approver names, parked/running/queued lists,
and per-job state/elapsed/last-event/input_hash. Muse reads
progress from the heartbeat instead of polling the outbox;
`musex status` includes it and shows the last heartbeat (stale)
when the daemon is down. No percent-complete inside a worker.

## 7. Worker cage

The daemon is trusted; workers are not. Some verbs are code
execution in disguise (`scene.py` is arbitrary Python; tests are
repo code), so every worker runs:

- As a subprocess under a **Seatbelt profile** scoped to the job's
  directory plus the adapter's declared read paths. Declared paths
  are explicit per adapter in reviewed code (e.g. video declares the
  Homebrew `lib`/`opt`/`Cellar` prefixes so ffmpeg's dylibs load;
  blender declares none), validated narrow at import — absolute,
  two-plus components, no wildcards, never user-data roots, never
  read-all, never client-supplied. Writes outside fail at the OS
  level, whatever the script attempts.
- **No network** unless the ACL rule explicitly grants it (no v1
  rule does).
- **Scrubbed environment:** no credentials, tokens, or `.env` values
  in env, params, or logs. Secrets never enter jobs.
- **Timeout with process-group kill.** Ctrl-C on the daemon, or
  `musex stop`, kills running workers; status records `killed`,
  not `done`.
- **Honest exit codes.** The `--python-exit-code 1` lesson,
  generalized: a crashed worker reports `failed` with its exit code
  and a bounded `stderr_tail` (2000 chars) in the result and audit
  record. Zero-output success is impossible (§3 manifest check).

Belt and suspenders: the ACL decides *whether* a verb may run; the
cage limits *what it can touch* if it misbehaves.

## 8. Adapters

An adapter is a fixed verb set with validated params, an allowlisted
slice of the machine, a preview form, and acceptance tests. Power
grows by adding adapters, never by widening one into a shell.

| Adapter | Verbs | Preview form | Typical approval |
|---|---|---|---|
| **blender** (exists) | `preview`, `render` | Still frames + contact sheet | preview auto, render ask |
| **video** (v0.2.0) | `compress` | Draft preset output | auto |
| **assemble** | `probe`, `validate`, `assemble` | ffprobe report, validator output | probe/validate auto, assemble ask |
| **tts** | `synthesize`, `measure`, `mix` | Duration report, short sample | sample auto, full ask |
| **files** | `list`, `read`, `write`, `trash` | Unified diff / move manifest | read auto, write/trash ask |
| **vscode** | `open`, `diff`, `reveal` | The diff, in Ken's editor | auto (window, not hands) |
| **checks** | `run-tests`, `lint`, `typecheck` | Test report | auto; fixed command table |

Registry rule (v0.2.0): every adapter declares executable config,
verbs, per-verb param schema, validation, and daemon-owned argv
construction in `musex/adapters.py`. Muse supplies intent +
parameters; the daemon builds argv from fixed templates. No client
string becomes a flag. `video.compress` is preset-only
(`youtube-1440p`/`youtube-720p`/`draft`), spool input only,
`-protocol_whitelist file`; adding a preset is a reviewed code change.

Hard rules for every adapter:

- **No `shell` adapter. Ever, by design.** Missing capability = new
  narrow adapter with spec + tests, not an escape hatch. The checks
  adapter's command table is fixed argv arrays; params are validated
  values, never shell text. Shell metacharacters in params are inert.
- **Files is the dangerous one:** per-project roots only, writes as
  reviewed diffs, delete = recoverable trash with manifest (never
  permanent), dotfiles/credentials/system paths cannot be configured
  as roots at all.
- **External effects are not verbs:** no upload, post, send, spend.

### Phasing

- **Phase 1 — daemon core + Blender parity.** Daemon, ACL engine,
  auth, approvals, cage, audit; Blender adapter ported unchanged in
  behavior. Success = the next film runs through MuseX jobs with no
  file-drop and no manual watcher.
- **Phase 2 — film pipeline.** `assemble` + `tts`, so narration,
  render, assembly, validation are all MuseX jobs.
- **Phase 3 — files/vscode/checks.** The coding-work adapters, under
  the same ACL. This is where MuseX starts covering what VS Code
  mangling used to be for: Muse proposes diffs, Ken approves them.
- **Later, only on real need:** menu-bar status, more adapters,
  second machine. Each is a spec + tests + Ken decision.

## 9. Open decisions for Ken

1. **Approval channel.** App tap (recommended) + CLI fallback, or
   CLI only for v1? Affects Phase 1 scope.
2. **Transport.** How signed envelopes travel from Muse to the Mac:
   existing paired-device channel, Tailscale to the Unix socket via
   a forwarder, or a small relay Ken controls (the morijiu bridge
   pattern, self-hosted). Recommendation: whatever already reaches
   the Mac today, since envelopes are signed end-to-end and the
   transport need not be trusted.
3. **Implementation language.** Python (continuity with the watcher,
   fastest to Phase 1) vs. a compiled single binary (Go/Swift —
   cleaner install, stable TCC identity as an app bundle, more
   upfront work). Recommendation: Python for Phase 1 behind the
   spec; the spec, not the language, is the product. Revisit at
   publish time, because TCC grants attach to binary identity and
   a Python interpreter's identity is mushier than an app bundle's.
4. **Repo rename/publish.** `simagix/blender-bridge` → `simagix/musex`,
   Apache 2.0 `LICENSE`, first commit/push — still Ken's clicks,
   whenever he decides. README leads with the honest security
   paragraph (§10).

## 10. Threat model, stated plainly

- **The Blender adapter is code execution.** `scene.py` runs as Ken
  inside its cage. The cage scopes damage to the job directory; it
  does not make arbitrary Python safe. Anyone who can submit a
  signed request can run code as Ken within ACL+cage limits. That
  sentence belongs in the README, in red, forever.
- **The daemon is a high-value target.** It holds OS rights and runs
  always. Defenses: default-deny ACL, authenticated clients, Unix
  socket not LAN port, no network for workers, audit log, kill
  switch, and (v0.3.0) policy/clients hash pinning so a silent
  rulebook edit via the courier channel cannot take effect. It
  does not defend against an attacker who already has Ken's Mac
  session — nothing at this layer does. Full model: `SECURITY.md`.
- **Approval fatigue is a real failure mode.** A bad diff approved
  tired is still approved. Mitigations: previews that show the
  actual change, per-job single-use approvals, `ask` reserved for
  genuinely mutating verbs so asks stay rare enough to read.
- **Vs. Codex:** Codex's safety story is a sandbox around a universal
  verb (`exec`), coarse by necessity — inside the workspace anything
  goes. MuseX's story is a closed verb list with a semantic ACL and
  the sandbox as backstop. MuseX will always be less powerful and
  slower to grow. That is the trade Ken is choosing: hands he
  designed, with fingers he can count.

## 11. Acceptance tests (sketch, written before code)

- **Schema:** unknown adapter/verb/field rejected; hash mismatch
  refused; reused job ID refused; second daemon refused.
- **ACL:** no matching rule → denied + logged; deny pattern beats
  allow; symlink escape (`../`) refused after canonicalization;
  malformed policy → deny all; policy file unwritable by any job
  (test tries, fails).
- **Pinning (v0.3.0):** missing pin blocks; tampered policy blocks;
  tampered clients blocks before auth; writable pin untrusted;
  `policy-accept` from file transport refused; approve under a
  mismatched pin stays parked; accept restores service.
- **Auth:** unsigned/wrong-key/replayed envelope denied; unpaired
  client denied; socket not reachable from LAN.
- **Approvals:** `ask` job parks without executing; approval runs
  exactly the hashed inputs; changed inputs after approval refused;
  expired parked job never runs. Remote approval: Ken-held key via
  inbox runs a parked job; replayed nonce, expired envelope, wrong
  input_hash, wrong key, and unknown approver rejected + audited;
  approver cannot submit and submitter key cannot approve; pairing
  an approver blocks until `policy-accept`. Heartbeat: status.json
  shows parked/running/done with elapsed and last event.
- **Cage:** worker writing outside job dir fails; worker network
  attempt fails; env contains no secrets; timeout kills process
  group; crashing scene reports `failed` with exit code.
- **Audit:** every run reconstructable from log + artifacts alone;
  log append-only under adapter jobs; policy change recorded with
  before/after hash.
- **Kill switch:** `musex stop` mid-job kills workers, status =
  `killed`; daemon down = Muse has no hands (request fails clean).
- **Parity:** existing Blender jobs (preview + approved render)
  produce identical artifacts through the daemon as through the
  file-drop watcher.

## 12. Migration

1. Daemon ships alongside the watcher; watcher keeps working.
2. Blender adapter runs through daemon for one real film.
3. Watcher retired; inbox/outbox become daemon-owned spool.
4. `APPROVED` file support removed once app/CLI approval is proven.

No step removes Ken's ability to stop everything: stop the daemon,
and Muse is back to having a brain and no hands.
