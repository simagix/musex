"""MuseX Phase 1 acceptance tests (spec §11 core). Stdlib unittest only.

Run from ~/workspace/musex:  python3 -m unittest discover -s tests -v
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from musex import __version__, adapters, cli, client  # noqa: E402
from musex import ed25519
from musex.auth import ClientStore, sign, sign_ed25519  # noqa: E402
from musex.daemon import Daemon, DaemonConfig  # noqa: E402
from musex.policy import Policy  # noqa: E402
from musex.worker import seatbelt_profile, stderr_tail  # noqa: E402

FAKE_BLENDER = str(Path(__file__).parent / "fake_blender.py")
FAKE_FFMPEG = str(Path(__file__).parent / "fake_ffmpeg.py")
SCENE = b"# scene\nprint('hello')\n"
OUTPUTS = ["frames/", "scene_summary.json", "log.txt"]

POLICY = """\
version: 1
default: deny
rules:
  - verb: blender.preview
    path: {root}/BlenderJobs/**
    approval: auto
    deny: ["**/secret/**"]
    constraints: {{ timeout_s: 10, network: false }}
  - verb: blender.render
    path: {root}/BlenderJobs/**
    approval: ask
    constraints: {{ timeout_s: 10, network: false }}
  - verb: video.compress
    path: {root}/VideoJobs/**
    approval: auto
    constraints: {{ timeout_s: 10, network: false }}
"""


class VersionTest(unittest.TestCase):
    def test_version_file_and_cli(self):
        version_file = Path(__file__).resolve().parent.parent / "VERSION"
        expected = version_file.read_text().strip()
        self.assertRegex(expected, r"^\d+\.\d+\.\d+$")
        self.assertEqual(__version__, expected)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"v{expected}")


class MuseXTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.jobs_root = self.home / "BlenderJobs"
        self.jobs_root.mkdir(parents=True)
        self.state.mkdir(parents=True)
        (self.state / "policy.yaml").write_text(POLICY.format(root=self.home))
        self.key = ClientStore(self.state / "clients.json").pair("muse-ken")
        cfg = DaemonConfig(state_dir=self.state, home=self.home,
                           blender_bin=f"{sys.executable} {FAKE_BLENDER}".split()[0])
        # blender_bin must be a single argv[0]; wrap fake blender via shebang copy
        wrapper = self.root / "fake-blender"
        wrapper.write_text(Path(FAKE_BLENDER).read_text())
        wrapper.chmod(0o755)
        cfg.blender_bin = str(wrapper)
        ff_wrapper = self.root / "fake-ffmpeg"
        ff_wrapper.write_text(Path(FAKE_FFMPEG).read_text())
        ff_wrapper.chmod(0o755)
        cfg.ffmpeg_bin = str(ff_wrapper)
        (self.home / "VideoJobs").mkdir(parents=True, exist_ok=True)
        self.daemon = Daemon(cfg)
        self.thread = threading.Thread(target=self.daemon.serve_forever, daemon=True)
        self.thread.start()
        for _ in range(100):
            if cfg.socket_path.exists():
                break
            time.sleep(0.02)
        self.sock = cfg.socket_path
        self._n = 0

    def tearDown(self):
        self.daemon.stop()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def job(self, verb="preview", scene=SCENE, resource=None, outputs=OUTPUTS,
            params=None, job_id=None):
        self._n += 1
        return client.make_job(
            job_id or f"job-{self._n:03d}", "blender", verb,
            resource or str(self.jobs_root / "film1"),
            params or {"scene": "scene.py", "frames": [1, 240]},
            {"scene.py": scene}, outputs)

    def submit(self, job, key=None, principal="muse-ken"):
        return client.submit(self.sock, principal, key or self.key, job)

    # -- parity ---------------------------------------------------------------
    def test_preview_auto_runs_and_returns_manifest(self):
        result = self.submit(self.job())
        self.assertEqual(result["status"], "done", result)
        paths = {m["path"] for m in result["manifest"]}
        self.assertIn("frames/frame_0001.png", paths)
        self.assertIn("frames/frame_0240.png", paths)
        self.assertIn("scene_summary.json", paths)
        self.assertIn("log.txt", paths)
        for m in result["manifest"]:
            self.assertEqual(len(m["sha256"]), 64)
            self.assertGreater(m["bytes"], 0)

    def test_render_parks_then_approve_runs(self):
        result = self.submit(self.job(verb="render"))
        self.assertEqual(result["status"], "parked", result)
        approved = client.send(self.sock, {"type": "approve",
                                           "job_id": result["job_id"]})
        self.assertEqual(approved["status"], "done", approved)
        self.assertIn("frames/frame_0001.png",
                      {m["path"] for m in approved["manifest"]})

    def test_reject_parked(self):
        result = self.submit(self.job(verb="render"))
        rejected = client.send(self.sock, {"type": "reject",
                                           "job_id": result["job_id"]})
        self.assertEqual(rejected["status"], "rejected")

    # -- schema ---------------------------------------------------------------
    def test_unknown_adapter_rejected(self):
        job = self.job()
        job["adapter"] = "shell"
        result = self.submit(job)
        self.assertEqual(result["status"], "denied")
        self.assertIn("unknown adapter", result["reason"])

    def test_unknown_verb_and_field_rejected(self):
        job = self.job()
        job["verb"] = "exec"
        self.assertIn("unknown verb", self.submit(job)["reason"])
        job = self.job()
        job["surprise"] = True
        self.assertIn("unknown job fields", self.submit(job)["reason"])
        job = self.job(params={"scene": "scene.py", "frames": [1],
                               "command": "rm -rf /"})
        self.assertIn("unknown params", self.submit(job)["reason"])

    def test_hash_mismatch_refused(self):
        job = self.job()
        job["inputs"][0]["sha256"] = "0" * 64
        result = self.submit(job)
        self.assertEqual(result["status"], "failed")
        self.assertIn("hash mismatch", result["reason"])

    def test_reused_job_id_refused(self):
        job = self.job(job_id="dup-1")
        self.assertEqual(self.submit(job)["status"], "done")
        result = self.submit(self.job(job_id="dup-1"))
        self.assertEqual(result["status"], "denied")
        self.assertIn("immutable", result["reason"])

    def test_second_daemon_refused(self):
        other = Daemon(self.daemon.cfg)
        with self.assertRaises(RuntimeError):
            other.serve_forever()

    # -- ACL --------------------------------------------------------------------
    def test_no_rule_match_default_deny(self):
        result = self.submit(self.job(resource=str(self.home / "elsewhere")))
        self.assertEqual(result["status"], "denied")
        self.assertIn("default deny", result["reason"])

    def test_deny_pattern_beats_allow(self):
        result = self.submit(self.job(resource=str(self.jobs_root / "secret" / "x")))
        self.assertEqual(result["status"], "denied")
        self.assertIn("deny pattern", result["reason"])

    def test_dotdot_escape_refused(self):
        result = self.submit(self.job(
            resource=str(self.jobs_root / ".." / ".." / "etc")))
        self.assertEqual(result["status"], "denied")

    def test_symlink_escape_refused(self):
        outside = self.root / "outside"
        outside.mkdir()
        link = self.jobs_root / "link"
        link.symlink_to(outside, target_is_directory=True)
        result = self.submit(self.job(resource=str(link / "film")))
        self.assertEqual(result["status"], "denied", result)

    def test_rule_root_through_symlink_matches(self):
        # Regression (macOS /var -> /private/var): a rule written
        # against an unresolved symlinked root must match the
        # canonicalized resource under the real root.
        real = self.root / "real-home"
        (real / "BlenderJobs").mkdir(parents=True)
        link = self.root / "link-home"
        link.symlink_to(real, target_is_directory=True)
        pol = Policy.from_text(
            POLICY.format(root=link), self.home, self.state)
        d = pol.decide("muse-ken", "blender.preview",
                       str(real / "BlenderJobs" / "film1"))
        self.assertTrue(d.allowed, d.reason)

    def test_policy_unwritable_by_job(self):
        # Resource inside the state dir is a hard deny, whatever rules say.
        result = self.submit(self.job(resource=str(self.state)))
        self.assertEqual(result["status"], "denied")
        self.assertIn("hard deny", result["reason"])
        # And the Seatbelt profile denies worker writes to the state dir.
        profile = seatbelt_profile(self.root / "job", self.state, [])
        self.assertIn(f'(deny file-write* (subpath "{self.state.resolve()}"))', profile)
        self.assertIn("(deny network*)", profile)

    def test_malformed_policy_fails_closed(self):
        (self.state / "policy.yaml").write_text("rules: [unclosed\n  - verb: x")
        result = self.submit(self.job())
        self.assertEqual(result["status"], "denied", result)
        events = [e["event"] for e in self.daemon.audit.read_all()]
        self.assertIn("policy_malformed", events)

    def test_shell_rule_rejected_in_policy(self):
        with self.assertRaises(Exception):
            Policy.from_text(
                "version: 1\ndefault: deny\nrules:\n"
                "  - verb: shell.exec\n    path: /**\n    approval: auto\n",
                self.home, self.state)

    # -- auth -------------------------------------------------------------------
    def test_unsigned_and_wrong_key_denied(self):
        job = self.job()
        unsigned = client.send(self.sock, {"type": "submit", "envelope": {
            "principal": "muse-ken", "timestamp": int(time.time()),
            "nonce": "abc", "payload": job, "signature": "00" * 32}})
        self.assertEqual(unsigned["status"], "denied")
        wrong = self.submit(self.job(), key="ab" * 32)
        self.assertEqual(wrong["status"], "denied")
        self.assertIn("bad signature", wrong["reason"])

    def test_unpaired_principal_denied(self):
        result = self.submit(self.job(), principal="mallory")
        self.assertEqual(result["status"], "denied")
        self.assertIn("unpaired", result["reason"])

    def test_replay_denied(self):
        envelope = sign(self.key, "muse-ken", self.job())
        first = client.send(self.sock, {"type": "submit", "envelope": envelope})
        self.assertEqual(first["status"], "done")
        replay = client.send(self.sock, {"type": "submit", "envelope": envelope})
        self.assertEqual(replay["status"], "denied")
        self.assertIn("replayed", replay["reason"])

    def test_unpair_revokes(self):
        ClientStore(self.state / "clients.json").unpair("muse-ken")
        result = self.submit(self.job())
        self.assertEqual(result["status"], "denied")

    # -- approvals ---------------------------------------------------------------
    def test_changed_inputs_after_park_refused(self):
        result = self.submit(self.job(verb="render"))
        self.assertEqual(result["status"], "parked")
        spool_scene = (self.state / "spool" / "jobs" / result["job_id"]
                       / "inputs" / "scene.py")
        spool_scene.write_bytes(b"# tampered\n")
        approved = client.send(self.sock, {"type": "approve",
                                           "job_id": result["job_id"]})
        self.assertEqual(approved["status"], "failed")
        self.assertIn("changed since submit", approved["reason"])

    def test_expired_parked_job_never_runs(self):
        result = self.submit(self.job(verb="render"))
        record_path = (self.state / "spool" / "jobs" / result["job_id"]
                       / "record.json")
        record = json.loads(record_path.read_text())
        record["parked_at"] = time.time() - 25 * 3600
        record_path.write_text(json.dumps(record))
        approved = client.send(self.sock, {"type": "approve",
                                           "job_id": result["job_id"]})
        self.assertEqual(approved["status"], "denied")
        self.assertIn("expired", approved["reason"])

    # -- worker cage ---------------------------------------------------------------
    def test_crashing_scene_reports_failed(self):
        result = self.submit(self.job(scene=b"# MUSEX_CRASH\n"))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["exit_code"], 3)

    def test_zero_output_is_failed(self):
        result = self.submit(self.job(scene=b"# MUSEX_NO_OUTPUT\n"))
        self.assertEqual(result["status"], "failed")
        self.assertIn("missing/empty", result["reason"])

    def test_worker_timeout_kills(self):
        job = self.job(scene=b"# MUSEX_SLEEP\n",
                       params={"scene": "scene.py", "frames": [1],
                               "timeout_s": 0.5})
        start = time.time()
        result = self.submit(job)
        self.assertEqual(result["status"], "timeout", result)
        self.assertLess(time.time() - start, 10)

    def test_env_scrubbed_of_secrets(self):
        os.environ["MUSEX_TEST_SECRET"] = "hunter2"
        try:
            result = self.submit(self.job(outputs=OUTPUTS + ["env.json"]))
        finally:
            del os.environ["MUSEX_TEST_SECRET"]
        self.assertEqual(result["status"], "done", result)
        env_path = (self.state / "spool" / "jobs" / result["job_id"]
                    / "outputs" / "env.json")
        env = json.loads(env_path.read_text())
        self.assertNotIn("MUSEX_TEST_SECRET", env)
        self.assertEqual(env.get("MUSEX_VERB"), "blender.preview")

    # -- video.compress (v0.2.0) ---------------------------------------------------
    def video_job(self, params=None, data=b"FAKEVIDEO", outputs=None,
                  resource=None, job_id=None):
        self._n += 1
        return client.make_job(
            job_id or f"job-{self._n:03d}", "video", "compress",
            resource or str(self.home / "VideoJobs" / "film1"),
            params or {"preset": "youtube-1440p", "input": "in.mp4",
                       "output": "out.mp4"},
            {"in.mp4": data}, outputs or ["out.mp4", "log.txt"])

    def test_video_compress_auto_runs_and_returns_manifest(self):
        result = self.submit(self.video_job())
        self.assertEqual(result["status"], "done", result)
        paths = {m["path"] for m in result["manifest"]}
        self.assertIn("out.mp4", paths)
        argv = json.loads((self.state / "spool" / "jobs" / result["job_id"]
                           / "outputs" / "argv.json").read_text())
        # Daemon-owned template: preset flags present, input spool-only.
        self.assertIn("libx264", argv)
        self.assertIn("+faststart", argv)
        inp = argv[argv.index("-i") + 1]
        self.assertIn("/inputs/in.mp4", inp)

    def test_video_presets_all_accepted(self):
        for preset in ("youtube-1440p", "youtube-720p", "draft"):
            result = self.submit(self.video_job(params={
                "preset": preset, "input": "in.mp4", "output": "out.mp4"}))
            self.assertEqual(result["status"], "done", (preset, result))

    def test_video_unknown_preset_and_raw_flags_rejected(self):
        result = self.submit(self.video_job(params={
            "preset": "custom", "input": "in.mp4", "output": "out.mp4"}))
        self.assertEqual(result["status"], "denied")
        self.assertIn("preset", result["reason"])
        for bad in ({"preset": "draft", "input": "in.mp4",
                     "output": "out.mp4", "flags": "-vf movie=/etc/passwd"},
                    {"preset": "draft", "input": "in.mp4",
                     "output": "out.mp4", "argv": ["-i", "http://x"]}):
            result = self.submit(self.video_job(params=bad))
            self.assertEqual(result["status"], "denied")
            self.assertIn("unknown params", result["reason"])

    def test_video_path_traversal_rejected(self):
        for params in (
                {"preset": "draft", "input": "../in.mp4", "output": "out.mp4"},
                {"preset": "draft", "input": "/etc/passwd.mp4",
                 "output": "out.mp4"},
                {"preset": "draft", "input": "in.mp4",
                 "output": "../out.mp4"},
                {"preset": "draft", "input": "in.mp4",
                 "output": "sub/out.mp4"}):
            result = self.submit(self.video_job(params=params))
            self.assertEqual(result["status"], "denied", params)

    def test_video_input_must_be_spool_and_output_declared(self):
        result = self.submit(self.video_job(params={
            "preset": "draft", "input": "other.mp4", "output": "out.mp4"}))
        self.assertIn("not among inputs", result["reason"])
        result = self.submit(self.video_job(outputs=["log.txt"]))
        self.assertIn("must be declared", result["reason"])
        result = self.submit(self.video_job(params={
            "preset": "draft", "input": "in.mp4", "output": "out.mkv"},
            outputs=["out.mkv", "log.txt"]))
        self.assertIn(".mp4", result["reason"])

    def test_video_no_rule_default_deny(self):
        result = self.submit(self.video_job(
            resource=str(self.home / "elsewhere")))
        self.assertEqual(result["status"], "denied")
        self.assertIn("default deny", result["reason"])

    def test_video_crash_reports_failed(self):
        result = self.submit(self.video_job(data=b"MUSEX_CRASH"))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["exit_code"], 1)
        # Failure evidence travels: bounded stderr tail in the result
        # (outbox) and in the audit record, not just "exit 1".
        self.assertIn("fake ffmpeg: invalid data", result["stderr_tail"])
        events = [e for e in self.daemon.audit.read_all()
                  if e.get("job_id") == result["job_id"]
                  and e["event"] == "failed"]
        self.assertIn("fake ffmpeg: invalid data",
                      events[-1]["stderr_tail"])

    def test_silent_worker_log_never_empty(self):
        # Live test-3 (Dec 23, 2026): silent ffmpeg -> empty log.txt
        # failed manifest verification. Daemon header prevents that.
        result = self.submit(self.video_job(data=b"MUSEX_SILENT"))
        self.assertEqual(result["status"], "done", result)
        manifest = {m["path"]: m for m in result["manifest"]}
        self.assertIn("log.txt", manifest)
        self.assertGreater(manifest["log.txt"]["bytes"], 0)
        log = (self.state / "spool" / "jobs" / result["job_id"]
               / "outputs" / "log.txt").read_text()
        self.assertIn(f"job_id: {result['job_id']}", log)
        self.assertIn("verb: video.compress", log)
        self.assertIn("exit_code: 0", log)
        self.assertIn("duration_s:", log)
        self.assertIn("(no stdout)", log)
        self.assertIn("(no stderr)", log)

    def test_video_cage_read_paths_declared_and_in_profile(self):
        paths = adapters.cage_read_paths("video")
        self.assertEqual(
            [str(p) for p in paths],
            ["/usr/local/lib", "/usr/local/opt", "/usr/local/Cellar",
             "/opt/homebrew/lib", "/opt/homebrew/opt",
             "/opt/homebrew/Cellar"])
        # Blender is self-contained in its .app: no extra reads.
        self.assertEqual(adapters.cage_read_paths("blender"), [])
        profile = seatbelt_profile(self.root / "job", self.state, paths)
        for p in paths:
            self.assertIn(f'(subpath "{p}")', profile)
        self.assertNotIn('(subpath "/")', profile)

    def test_cage_read_path_validation_rejects_broad(self):
        for bad in (["/"], ["/usr"], ["/opt"], ["relative/lib"],
                    ["~/lib"], ["/Users/kchen/lib"], ["/home/kchen/lib"],
                    ["/usr/local/*"], ["/usr/local/../etc"],
                    ['/usr/local/"lib'], ["/usr/local/lib", "/usr/local/lib"],
                    "/usr/local/lib"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                adapters.validate_cage_read_paths(bad)
        self.assertEqual(
            adapters.validate_cage_read_paths(["/usr/local/lib"]),
            ("/usr/local/lib",))

    def test_stderr_tail_bounded(self):
        self.assertEqual(stderr_tail(""), "")
        self.assertEqual(stderr_tail("  boom\n"), "boom")
        tail = stderr_tail("x" * 5000 + "END")
        self.assertLessEqual(len(tail), 2000)
        self.assertTrue(tail.startswith("[truncated]"))
        self.assertTrue(tail.endswith("END"))

    def test_policy_unknown_verb_rejected(self):
        with self.assertRaises(Exception):
            Policy.from_text(
                "version: 1\ndefault: deny\nrules:\n"
                "  - verb: video.transcode\n    path: /**\n"
                "    approval: auto\n",
                self.home, self.state)

    # -- audit ---------------------------------------------------------------------
    def test_audit_reconstructable(self):
        result = self.submit(self.job(verb="render"))
        client.send(self.sock, {"type": "approve", "job_id": result["job_id"]})
        events = [e for e in self.daemon.audit.read_all()
                  if e.get("job_id") == result["job_id"]]
        kinds = [e["event"] for e in events]
        lifecycle = [k for k in kinds if k != "cage_unavailable"]
        self.assertEqual(lifecycle, ["submitted", "parked", "approved",
                                     "running", "done"], kinds)
        if sys.platform != "darwin":
            self.assertIn("cage_unavailable", kinds)  # honest fallback, logged
        submitted = events[0]
        self.assertEqual(submitted["inputs"][0]["sha256"],
                         hashlib.sha256(SCENE).hexdigest())

    def test_ed25519_envelope_and_file_transport(self):
        seed = bytes(range(32))
        ClientStore(self.state / "clients.json").pair_pubkey(
            "muse-cloud", ed25519.public_key(seed).hex())
        job = self.job(job_id="job-file-1")
        envelope = sign_ed25519(seed.hex(), "muse-cloud", job)
        inbox = self.state / "inbox"; inbox.mkdir(exist_ok=True)
        (inbox / "job-file-1.json").write_text(json.dumps(
            {"type": "submit", "envelope": envelope}))
        outbox_file = self.state / "outbox" / "job-file-1.json"
        for _ in range(100):
            if outbox_file.exists():
                break
            time.sleep(0.1)
        result = json.loads(outbox_file.read_text())
        self.assertEqual(result["status"], "done", result)
        self.assertTrue((self.state / "processed" / "job-file-1.json").exists())

    def test_file_transport_refuses_admin(self):
        inbox = self.state / "inbox"; inbox.mkdir(exist_ok=True)
        (inbox / "evil.json").write_text(json.dumps(
            {"type": "approve", "job_id": "job-001"}))
        outbox_file = self.state / "outbox" / "evil.json"
        for _ in range(100):
            if outbox_file.exists():
                break
            time.sleep(0.1)
        result = json.loads(outbox_file.read_text())
        self.assertEqual(result["status"], "error", result)

    def test_status_lists_parked(self):
        result = self.submit(self.job(verb="render"))
        status = client.send(self.sock, {"type": "status"})
        self.assertIn(result["job_id"], status["parked"])


if __name__ == "__main__":
    unittest.main()
