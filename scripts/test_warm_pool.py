#!/usr/bin/env python3
"""Tests for the warm pool's prewarm (scripts/warm-pool/pool.py, runner.sh).

Two halves. The coordinator half drives Pool with `run` replaced by a fake, so
no exec, gh or git call leaves the process: which runners prewarm when main
moves, that a prewarm never spends a lease or touches the breaker, and how
dispatch prefers a runner that is already built at main. The runner half runs
the real runner.sh against a local git repo with a fake `cargo` on PATH (a
shell script, nothing is compiled): a prewarm builds and runs nothing, a job
preempts a prewarm mid-build at once, and a prewarm never waits for a job.
"""
import argparse
import base64
import contextlib
import hashlib
import io
import fcntl
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import Mock, patch

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "warm-pool"))
import pool  # noqa: E402

MAIN = "a" * 40
OLD = "b" * 40


def args(state_dir, **kw):
    a = argparse.Namespace(state_dir=state_dir, size=3, max_leases=5, max_leases_per_day=20, max_inflight=2,
                           lease_minutes=330, replace_margin_min=35, drain_margin_min=8, stagger_min=40,
                           breaker=4, poll_s=1.5, job_timeout_s=60, lease_ref="ci/x", host_name="dvps",
                           ci_group="ci",
                           exclude="^$", json=False, prewarm=1)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def lease(n, state="ready", **kw):
    l = {"state": state, "label": f"ci-worker-dvps-{90000 + n}", "worker": f"ci-worker-{n}",
         "expires": time.time() + 3 * 3600, "last_used": n, "warm_head": OLD, "last_head": OLD}
    l.update(kw)
    return l


USE_VALID_BLOB = object()


def zip_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return out.getvalue()


class FakeRun:
    """Stands in for pool.run: records argv, answers from a script."""

    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer or (lambda argv: (0, "", ""))

    def __call__(self, argv, timeout=30, input=None, env=None):
        self.calls.append(list(argv))
        return self.answer(argv)


class PoolPrewarmTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p = pool.Pool(args(self.tmp))
        self.p.s["heads"] = {"main": MAIN}
        self.p.heads_at = time.time()
        self.fake = FakeRun()
        self.orig_run = pool.run
        pool.run = self.fake
        self.started = []
        self.p.run_prewarm = lambda name, spec: self.started.append((name, spec))
        orig_thread = pool.threading.Thread

        class SyncThread(orig_thread):
            def start(inner):  # run prewarm threads inline, deterministically
                inner.run()
        pool.threading.Thread = SyncThread
        self.addCleanup(setattr, pool.threading, "Thread", orig_thread)

    def tearDown(self):
        pool.run = self.orig_run
        shutil.rmtree(self.tmp, ignore_errors=True)

    def events(self, kind=None):
        f = pathlib.Path(self.tmp, "events.jsonl")
        evs = [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []
        return [e for e in evs if kind is None or e["kind"] == kind]

    def run_admission(self, verdict):
        runner = lease(1, state="warming", warm_head=None, requested=time.time())
        label = runner["label"]
        self.p.s["leases"][label] = runner
        released = []
        self.p.release = lambda name, why: released.append((name, why))
        self.p.ship = lambda worker: (0, "", "")
        result = {"kind": "prewarm", "head": MAIN, "id": "warm-90001", "verdict": verdict,
                  "summary": "built" if verdict == "pass" else "build failed: sim",
                  "timings": {"build_sim": 3}}
        self.fake.answer = lambda argv: (
            (0, "SETUP_OK", "") if argv[-1] == "setup" else
            (0, "FASTLANE_RESULT " + json.dumps(result), "")
        )
        self.p.warm(label)
        self.assertEqual(self.fake.calls, [
            ["tunlion", "exec", runner["worker"], *pool.WENV, "--", "bash", pool.REMOTE_BIN + "/runner.sh", "setup"],
            ["tunlion", "exec", runner["worker"], *pool.WENV, "--", "bash", pool.REMOTE_BIN + "/runner.sh",
             "prewarm", "warm-90001", MAIN],
        ])
        return runner, released

    def test_passing_admission_build_marks_main_warm_without_running_tests(self):
        runner, released = self.run_admission("pass")
        self.assertEqual(runner["state"], "ready")
        self.assertEqual(runner["warm_head"], MAIN)
        self.assertEqual(self.events("lease_ready")[0]["warm_verdict"], "pass")
        self.assertEqual(released, [])

    def test_failed_admission_build_is_never_marked_warm(self):
        runner, released = self.run_admission("fail")
        self.assertNotEqual(runner["state"], "ready")
        self.assertIsNone(runner["warm_head"])
        self.assertEqual(self.events("lease_ready"), [])
        self.assertIn("build failed: sim", self.events("provision_failed")[0]["why"])
        self.assertEqual(released, [(runner["label"], "provision_failed")])

    def test_main_move_prewarms_every_idle_ready_runner_behind_main(self):
        L = self.p.s["leases"]
        L["r1"] = lease(1)
        L["r2"] = lease(2)
        L["busy"] = lease(3, state="busy", job="j")
        L["warm"] = lease(4, warm_head=MAIN)
        L["retiring"] = lease(5, state="retiring")
        L["booting"] = lease(6, state="booting", worker=None)
        L["gone"] = lease(7, state="released")
        self.p.prewarm_tick()
        self.assertEqual(sorted(n for n, _ in self.started), ["r1", "r2"])
        for n, spec in self.started:
            self.assertEqual(spec["head"], MAIN)
            self.assertEqual(L[n]["prewarm"]["id"], spec["id"])
        self.assertEqual(len(self.events("prewarm_started")), 2)
        # Nothing left the process: main came from the branch poll.
        self.assertEqual(self.fake.calls, [])

    def test_a_prewarm_spends_no_lease_and_never_trips_the_breaker(self):
        self.p.s["leases"]["r1"] = lease(1)
        self.p.prewarm_tick()
        self.assertEqual(self.p.s["requests"], [])
        spec = self.p.s["leases"]["r1"]["prewarm"]
        for _ in range(6):  # failures, lost links: none of them count
            self.p.finish_prewarm("r1", spec, None, rc=124, err="timeout")
            self.p.finish_prewarm("r1", spec, {"verdict": "error", "summary": "could not fetch"})
        self.assertEqual(self.p.s["failures"], 0)
        self.assertEqual(self.p.s["mode"], "normal")
        self.assertEqual(self.p.s["backoff_until"], 0)
        self.assertEqual(self.p.s["leases"]["r1"].get("fails", 0), 0)
        self.assertEqual(self.p.s["leases"]["r1"]["state"], "ready")
        self.assertEqual(self.p.s["requests"], [])
        self.assertEqual(len(self.events("prewarm_failed")), 12)

    def test_built_prewarm_marks_the_runner_warm_and_is_not_repeated(self):
        self.p.s["leases"]["r1"] = lease(1)
        self.p.prewarm_tick()
        spec = self.p.s["leases"]["r1"]["prewarm"]
        self.p.finish_prewarm("r1", spec, {"verdict": "pass", "summary": "built",
                                           "timings": {"build_cli-unit": 40.0, "build_cli-unit_end": 41.0}})
        l = self.p.s["leases"]["r1"]
        self.assertEqual(l["warm_head"], MAIN)
        self.assertNotIn("prewarm", l)
        done = self.events("prewarm_done")
        self.assertEqual(done[0]["build_s"], {"build_cli-unit": 40.0})
        self.started.clear()
        self.p.prewarm_tick()
        self.assertEqual(self.started, [])

    def test_a_failed_prewarm_is_not_retried_for_the_same_tip(self):
        self.p.s["leases"]["r1"] = lease(1)
        self.p.prewarm_tick()
        self.p.finish_prewarm("r1", self.p.s["leases"]["r1"]["prewarm"], {"verdict": "error"})
        self.started.clear()
        self.p.prewarm_tick()
        self.assertEqual(self.started, [])
        # ... but a new tip of main gets one.
        self.p.s["heads"]["main"] = "c" * 40
        self.p.prewarm_tick()
        self.assertEqual([n for n, _ in self.started], ["r1"])

    def test_preempted_by_a_main_job_retries_once_preempted_by_a_branch_job_does_not(self):
        L = self.p.s["leases"]
        L["r1"] = lease(1)
        L["r2"] = lease(2)
        self.p.prewarm_tick()
        for n in ("r1", "r2"):
            self.p.finish_prewarm(n, L[n]["prewarm"], {"verdict": "preempted"})
        L["r1"]["last_head"] = MAIN        # the job that preempted it was main's
        L["r2"]["last_head"] = "d" * 40    # a branch's
        self.started.clear()
        self.p.prewarm_tick()
        self.assertEqual([n for n, _ in self.started], ["r1"])
        self.p.finish_prewarm("r1", L["r1"]["prewarm"], {"verdict": "preempted"})
        self.started.clear()
        self.p.prewarm_tick()
        self.assertEqual(self.started, [])   # never a loop
        self.assertEqual(len(self.events("prewarm_preempted")), 3)

    def test_no_prewarm_in_drain_mode_or_when_disabled(self):
        self.p.s["leases"]["r1"] = lease(1)
        self.p.s["mode"] = "drain"
        self.p.prewarm_tick()
        self.assertEqual(self.started, [])
        self.p.s["mode"] = "normal"
        self.p.a.prewarm = 0
        self.p.prewarm_tick()
        self.assertEqual(self.started, [])

    def test_a_job_may_take_a_prewarming_runner(self):
        L = self.p.s["leases"]
        L["r1"] = lease(1)
        self.p.prewarm_tick()
        self.p.run_job = lambda name, job: None
        self.p.s["queue"] = [{"id": "j1", "sha": "e" * 40, "branch": "work/x", "base": MAIN, "attempts": 0}]
        self.p.dispatch()
        self.assertEqual(L["r1"]["job"], "j1")
        self.assertEqual(L["r1"]["state"], "busy")
        # While busy it is not prewarmed again.
        self.assertFalse(self.p.wants_prewarm(L["r1"], MAIN))

    def test_pick_prefers_a_runner_built_at_main_and_not_prewarming(self):
        L = self.p.s["leases"]
        L["lru"] = lease(1, last_used=1)                         # behind main
        L["pw"] = lease(2, last_used=0, prewarm={"id": "p"})     # mid-prewarm
        L["warm"] = lease(3, last_used=9, warm_head=MAIN)
        job = {"branch": "work/new"}
        self.assertEqual(self.p.pick(job, ["lru", "pw", "warm"]), "warm")
        self.assertEqual(self.p.pick(job, ["lru", "pw"]), "lru")
        # Branch affinity still wins, unless that runner is prewarming.
        L["lru"]["last_branch"] = "work/new"
        self.assertEqual(self.p.pick(job, ["lru", "pw", "warm"]), "lru")
        L["pw"]["last_branch"] = "work/new"
        del L["lru"]["last_branch"]
        self.assertEqual(self.p.pick(job, ["pw", "warm"]), "warm")

    def test_main_is_read_from_the_poll_and_probed_at_most_once_a_minute(self):
        self.fake.answer = lambda argv: (0, f"{'f' * 40}\trefs/heads/main\n", "")
        self.assertEqual(self.p.main_head(), MAIN)
        self.assertEqual(self.fake.calls, [])
        self.p.heads_at = time.time() - 61    # the branch poll has stalled
        self.assertEqual(self.p.main_head(), "f" * 40)
        self.assertEqual(self.p.main_head(), MAIN)   # within 60 s: no second probe
        self.assertEqual(len(self.fake.calls), 1)
        self.assertEqual(self.fake.calls[0][:2], ["git", "ls-remote"])
        self.p.main_probe_at -= 61
        self.p.main_head()
        self.assertEqual(len(self.fake.calls), 2)

    def test_run_prewarm_reattaches_after_a_dropped_link(self):
        del self.p.run_prewarm   # the real one
        self.p.s["leases"]["r1"] = lease(1)
        spec = {"id": "prewarm-x-1-1", "head": MAIN, "started": time.time()}
        self.p.s["leases"]["r1"]["prewarm"] = spec
        res = {"id": spec["id"], "verdict": "pass", "summary": "built", "timings": {}}

        def answer(argv):
            if "prewarm" in argv:
                return 255, "", "link lost"
            return 0, "FASTLANE_RESULT " + json.dumps(res) + "\n", ""
        self.fake.answer = answer
        orig_sleep = pool.time.sleep
        pool.time.sleep = lambda s: None
        try:
            self.p.run_prewarm("r1", spec)
        finally:
            pool.time.sleep = orig_sleep
        self.assertEqual([c[c.index("--") + 3] for c in self.fake.calls], ["prewarm", "wait"])
        self.assertEqual(self.p.s["leases"]["r1"]["warm_head"], MAIN)
        self.assertTrue(pathlib.Path(self.tmp, "logs", f"{spec['id']}.log").exists())

    def test_adopt_reattaches_a_running_prewarm(self):
        self.p.s["leases"]["r1"] = lease(1, prewarm={"id": "prewarm-y-1-1", "head": MAIN, "started": 0})
        self.p.s["leases"]["dead"] = lease(2, state="released", prewarm={"id": "z", "head": MAIN, "started": 0})
        self.p.ship = lambda w: (0, "", "")
        self.p.adopt()
        self.assertEqual([n for n, _ in self.started], ["r1"])
        self.assertNotIn("prewarm", self.p.s["leases"]["dead"])


FAKE_CARGO = r'''#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1" in
  metadata) cat "$FAKE_META" ;;
  nextest)
    case "$2" in
      list) sleep "${FAKE_BUILD_S:-0}"; echo '{}' ;;
      run) echo "     Summary [   0.01s] 1 test run: 1 passed, 0 skipped" ;;
    esac ;;
esac
'''


@unittest.skipUnless(shutil.which("flock") and shutil.which("setsid") and shutil.which("git"),
                     "needs flock, setsid and git")
class RunnerPrewarmTests(unittest.TestCase):
    """The real runner.sh, a local repo, a fake cargo."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        home = self.tmp / "home"
        (home / ".cargo" / "bin").mkdir(parents=True)
        for name in ("cargo", "cargo-nextest"):
            f = home / ".cargo" / "bin" / name
            f.write_text(FAKE_CARGO)
            f.chmod(0o755)
        repo = self.tmp / "repo"
        (repo / "cli" / "src").mkdir(parents=True)
        (repo / "cli" / "src" / "main.rs").write_text("fn main() {}\n")
        g = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-qm", "one"], check=True)
        self.base = subprocess.run(g + ["rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        (repo / "cli" / "src" / "main.rs").write_text("fn main() { let _ = 1; }\n")
        subprocess.run(g + ["commit", "-qam", "two"], check=True)
        self.head = subprocess.run(g + ["rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        meta = {"workspace_root": "/ws", "packages": [{"id": "tunlion 0.1.0", "name": "tunlion",
                                                       "manifest_path": "/ws/cli/Cargo.toml", "dependencies": []}],
                "workspace_members": ["tunlion 0.1.0"]}
        (self.tmp / "meta.json").write_text(json.dumps(meta))
        self.root = self.tmp / "work"
        self.pool = self.root / "warm-pool"
        bin_ = self.pool / "bin"
        bin_.mkdir(parents=True)
        for f in (HERE / "warm-pool" / "runner.sh", HERE / "warm-pool" / "fast_lane_exec.py",
                  HERE / "fast_lane_plan.py", HERE / "ci_changes.py"):
            shutil.copy(f, bin_)
        self.log = self.tmp / "cargo.log"
        self.env = dict(os.environ, HOME=str(home), TUNLION_WORKER_ROOT=str(self.root),
                        WARM_POOL_REPO_URL="file://" + str(repo), FAKE_LOG=str(self.log),
                        FAKE_META=str(self.tmp / "meta.json"), FAKE_BUILD_S="0")
        r = self.runner("setup")
        self.assertIn("SETUP_OK", r.stdout, r.stderr)
        self.log.unlink(missing_ok=True)

    def runner(self, *argv, build_s="0", wait=True):
        env = dict(self.env, FAKE_BUILD_S=build_s)
        cmd = ["bash", str(self.pool / "bin" / "runner.sh"), *argv]
        if not wait:
            return subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)

    def live_fakes(self):
        """Processes started under this test's fake cargo (by its env), not
        zombies."""
        mark = ("FAKE_LOG=" + str(self.log)).encode()
        found = []
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                if pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                    continue
                if mark in pathlib.Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") and \
                        b"sleep" in pathlib.Path(f"/proc/{pid}/cmdline").read_bytes():
                    found.append(int(pid))
            except OSError:
                pass
        return found

    def cargo_calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_prewarm_builds_every_set_and_runs_nothing(self):
        r = self.runner("prewarm", "pw1", self.head)
        res = pool.parse_result(r.stdout)
        self.assertEqual(res["verdict"], "pass", r.stdout)
        self.assertEqual(res["kind"], "prewarm")
        builds = [c for c in self.cargo_calls() if c.startswith("nextest list")]
        self.assertTrue(builds)
        for c in builds:   # the job's profile and build command
            self.assertIn("--cargo-profile fast-test", c)
            self.assertIn("--list-type binaries-only", c)
        self.assertFalse([c for c in self.cargo_calls() if c.startswith("nextest run")])
        head = subprocess.run(["git", "-C", str(self.pool / "src"), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        self.assertEqual(head, self.head)
        self.assertFalse((self.pool / "prewarm.pid").exists())

    def test_a_job_preempts_a_prewarm_mid_build(self):
        pw = self.runner("prewarm", "pw2", self.head, build_s="117.5", wait=False)
        deadline = time.time() + 20
        while time.time() < deadline and not any(c.startswith("nextest list") for c in self.cargo_calls()):
            time.sleep(0.1)
        self.assertTrue((self.pool / "prewarm.pid").exists(), "prewarm never reached its build")
        t0 = time.time()
        job = self.runner("job", "j1", self.head, self.base)
        took = time.time() - t0
        res = pool.parse_result(job.stdout)
        self.assertEqual(res["verdict"], "pass", job.stdout)
        self.assertIn("preempted prewarm pw2", job.stdout)
        self.assertLess(took, 15, "the job waited for the prewarm's build")
        out, _ = pw.communicate(timeout=30)
        pres = pool.parse_result(out)
        self.assertEqual(pres["verdict"], "preempted", out)
        self.assertIn("during build", pres["summary"])
        self.assertTrue([c for c in self.cargo_calls() if c.startswith("nextest run")])
        # The prewarm's fake build (sleep 117.5) is gone, not left running.
        deadline = time.time() + 5
        while self.live_fakes() and time.time() < deadline:
            time.sleep(0.1)
        self.assertEqual(self.live_fakes(), [])

    def test_a_prewarm_never_waits_for_a_job(self):
        with open(self.pool / "job.lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            t0 = time.time()
            r = self.runner("prewarm", "pw3", self.head)
            self.assertLess(time.time() - t0, 10)
        self.assertEqual(pool.parse_result(r.stdout)["verdict"], "busy", r.stdout)
        self.assertEqual(self.cargo_calls(), [])


class PoolModeTests(unittest.TestCase):
    """`hold` stops leasing and keeps the leases that are up serving; `drain`
    releases idle ones; `undrain` resumes leasing from either."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p = pool.Pool(args(self.tmp))
        self.released = []
        self.p.release = lambda name, why: self.released.append((name, why))
        self.provisioned = []
        self.p.provision = lambda label: self.provisioned.append(label)
        orig_thread = pool.threading.Thread

        class SyncThread(orig_thread):
            def start(inner):
                inner.run()
        pool.threading.Thread = SyncThread
        self.addCleanup(setattr, pool.threading, "Thread", orig_thread)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        L = self.p.s["leases"]
        L["r1"] = lease(1)
        L["r2"] = lease(2, state="busy", job="j")

    def test_hold_keeps_idle_leases_serving_and_requests_none(self):
        self.p.apply_mode("hold")
        for _ in range(3):
            self.p.lease_tick()
        self.assertEqual(self.released, [])
        self.assertEqual(self.provisioned, [])
        self.assertEqual(self.p.s["requests"], [])
        self.assertEqual(self.p.s["leases"]["r1"]["state"], "ready")

    def test_hold_still_retires_a_lease_at_its_deadline(self):
        self.p.s["leases"]["r1"]["expires"] = time.time() + 60
        self.p.apply_mode("hold")
        self.p.lease_tick()
        self.assertEqual(self.released, [("r1", "retired")])
        self.assertEqual(self.provisioned, [])

    def test_drain_releases_idle_leases_at_once(self):
        self.p.apply_mode("drain")
        self.p.lease_tick()
        self.assertEqual(self.released, [("r1", "drained")])

    def test_undrain_after_hold_leases_again(self):
        self.p.apply_mode("hold")
        self.p.lease_tick()
        self.assertEqual(self.provisioned, [])
        self.p.apply_mode("normal")
        self.p.lease_tick()
        self.assertEqual(len(self.provisioned), 1)
        self.assertEqual(self.p.s["mode"], "normal")

    def test_new_lease_is_named_after_the_configured_host(self):
        self.p.lease_tick()
        self.assertEqual(len(self.provisioned), 1)
        self.assertRegex(self.provisioned[0], r"^ci-worker-dvps-9\d{4}$")


class WorkerDiscoveryTests(unittest.TestCase):
    LABEL = "ci-worker-dvps-90001"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = pool.Pool(args(self.tmp))
        self.fake = FakeRun()
        self.addCleanup(setattr, pool, "run", pool.run)
        pool.run = self.fake
        self.addCleanup(setattr, pool, "gh_api", pool.gh_api)
        self.addCleanup(setattr, pool, "gh_artifact_zip", pool.gh_artifact_zip)
        self.prefix = "0123456789abcdef0123"
        self.worker = self.prefix + "f" * 44
        now = time.time()
        self.keys = [
            {"groups": ["other"], "devices": [self.prefix + "a" * 44], "expires": now + 3600},
            {"groups": ["ci"], "revoked": True, "devices": [self.prefix + "b" * 44], "expires": now + 3600},
            {"groups": ["ci"], "expired": True, "devices": [self.prefix + "c" * 44], "expires": now + 3600},
            {"groups": ["ci"], "devices": [self.prefix + "d" * 44], "expires": now - 1},
            {"groups": ["ci"], "devices": ["not-a-device-key", self.worker], "expires": now + 3600},
        ]

    def discover(self, artifacts=None, blob=USE_VALID_BLOB, keys=None, ready_rc=0, join_rc=0,
                 join_out=None, api_error=False):
        self.fake.calls = []
        self.artifact_ids = []

        def fake_api(path, method="GET", fields=None, timeout=30):
            self.api_path = path
            if api_error:
                raise RuntimeError("api unavailable")
            if artifacts is None:
                return {"artifacts": [{"name": f"lease-identity-{self.LABEL}", "id": 123, "expired": False}]}
            return {"artifacts": artifacts}

        def fake_zip(artifact_id):
            self.artifact_ids.append(artifact_id)
            return zip_bytes([("device-id", self.prefix + "\n")]) if blob is USE_VALID_BLOB else blob

        pool.gh_api = fake_api
        pool.gh_artifact_zip = fake_zip

        def answer(argv):
            if argv[:3] == ["tunlion", "join-keys", "--json"]:
                out = join_out
                if out is None:
                    out = json.dumps({"keys": self.keys if keys is None else keys})
                return join_rc, out, ""
            if argv[:2] == ["tunlion", "exec"]:
                return ready_rc, "", ""
            return 0, "", ""

        self.fake.answer = answer
        return self.p.find_worker(self.LABEL, "999")

    def test_lease_device_id_accepts_only_one_bounded_matching_entry(self):
        self.assertEqual(
            pool.lease_device_id(zip_bytes([("device-id", " ABCDEF0123456789 \n")])),
            "abcdef0123456789")
        bad = [
            None,
            b"",
            b"not a zip",
            zip_bytes([("other", self.prefix)]),
            zip_bytes([("device-id", self.prefix), ("extra", "x")]),
            zip_bytes([("device-id", self.prefix + "g")]),
            zip_bytes([("device-id", "x" * 129)]),
        ]
        for blob in bad:
            with self.subTest(blob=repr(blob)[:40]):
                self.assertIsNone(pool.lease_device_id(blob))

    def test_redeemed_device_requires_one_live_ci_match(self):
        now = 1000.0
        keys = [
            {"groups": ["ci"], "devices": [self.worker], "expires": now + 10},
            {"groups": ["ci"], "devices": [self.worker], "expires": now - 1},
            {"groups": ["other"], "devices": [self.prefix + "a" * 44]},
            {"groups": ["ci"], "revoked": True, "devices": [self.prefix + "b" * 44]},
            {"groups": "ci", "devices": [self.prefix + "c" * 44]},
        ]
        self.assertEqual(pool.redeemed_device(keys, "ci", self.prefix, now), self.worker)
        keys.append({"groups": ["ci"], "devices": [self.prefix + "e" * 44], "expires": now + 10})
        self.assertIsNone(pool.redeemed_device(keys, "ci", self.prefix, now))

    def test_gh_artifact_zip_validates_id_and_download_result(self):
        completed = subprocess.CompletedProcess(["gh"], 0, stdout=b"zip-bytes", stderr=b"")
        with patch.object(pool.subprocess, "run", return_value=completed) as run_mock:
            self.assertEqual(pool.gh_artifact_zip(123), b"zip-bytes")
            run_mock.assert_called_once_with(
                ["gh", "api", f"repos/{pool.REPO}/actions/artifacts/123/zip"],
                capture_output=True, timeout=60)
        for artifact_id in (None, True, 0, -1, "123", 12.5):
            with self.subTest(artifact_id=artifact_id), \
                    patch.object(pool.subprocess, "run") as run_mock:
                self.assertIsNone(pool.gh_artifact_zip(artifact_id))
                run_mock.assert_not_called()
        failures = [
            subprocess.CompletedProcess(["gh"], 1, stdout=b"", stderr=b"no"),
            subprocess.TimeoutExpired(cmd="gh", timeout=60),
            OSError("gh missing"),
        ]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__), \
                    patch.object(pool.subprocess, "run", side_effect=[failure]):
                self.assertIsNone(pool.gh_artifact_zip(123))

    def test_find_worker_matches_run_artifact_to_join_key_and_ready_worker(self):
        self.assertEqual(self.discover(), self.worker)
        self.assertEqual(self.api_path, "actions/runs/999/artifacts?per_page=100")
        self.assertEqual(self.artifact_ids, [123])
        self.assertEqual(self.fake.calls, [
            ["tunlion", "join-keys", "--json"],
            ["tunlion", "exec", self.worker, "--", "sh", "-c", pool.READY],
        ])

    def test_find_worker_fails_closed_without_exactly_one_live_artifact(self):
        exact = {"name": f"lease-identity-{self.LABEL}", "id": 123, "expired": False}
        cases = [
            [],
            [exact, dict(exact, id=124)],
            [dict(exact, expired=True)],
            [{"name": "lease-identity-other", "id": 123, "expired": False}],
            {"not": "a list"},
        ]
        for artifacts in cases:
            with self.subTest(artifacts=artifacts):
                self.assertIsNone(self.discover(artifacts=artifacts))
                self.assertEqual(self.fake.calls, [])
        self.assertIsNone(self.discover(api_error=True))
        self.assertEqual(self.fake.calls, [])

    def test_find_worker_fails_closed_on_bad_blob_or_join_key_data(self):
        for blob in (None, b"not zip", zip_bytes([("device-id", "not-hex")])):
            with self.subTest(blob=repr(blob)[:40]):
                self.assertIsNone(self.discover(blob=blob))
                self.assertEqual(self.fake.calls, [])
        for out in ("not json", json.dumps([]), json.dumps({"keys": {"bad": []}})):
            with self.subTest(join_out=out):
                self.assertIsNone(self.discover(join_out=out))
                self.assertEqual(self.fake.calls, [["tunlion", "join-keys", "--json"]])
        self.assertIsNone(self.discover(join_rc=1))
        self.assertEqual(self.fake.calls, [["tunlion", "join-keys", "--json"]])

    def test_find_worker_fails_closed_on_ambiguous_taken_or_unready_device(self):
        ambiguous = self.keys + [
            {"groups": ["ci"], "devices": [self.prefix + "e" * 44], "expires": time.time() + 3600}]
        self.assertIsNone(self.discover(keys=ambiguous))
        self.assertEqual(self.fake.calls, [["tunlion", "join-keys", "--json"]])

        self.p.s["leases"]["other"] = lease(2, state="ready", worker=self.worker)
        self.assertIsNone(self.discover())
        self.assertEqual(self.fake.calls, [["tunlion", "join-keys", "--json"]])
        del self.p.s["leases"]["other"]

        self.assertIsNone(self.discover(ready_rc=1))
        self.assertEqual(self.fake.calls[-1],
                         ["tunlion", "exec", self.worker, "--", "sh", "-c", pool.READY])


class PoolHashTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(setattr, pool, "gh_api", pool.gh_api)
        self.addCleanup(setattr, pool, "main_pool_sha256", pool.main_pool_sha256)

    def test_main_pool_sha256_decodes_the_main_file(self):
        raw = b"#!/usr/bin/env python3\n"
        encoded = base64.b64encode(raw).decode()
        pool.gh_api = lambda path, method="GET", fields=None, timeout=30: {
            "type": "file", "encoding": "base64", "size": len(raw),
            "content": encoded[:8] + "\n" + encoded[8:],
        }
        self.assertEqual(pool.main_pool_sha256(), hashlib.sha256(raw).hexdigest())

    def test_main_pool_sha256_rejects_malformed_contents(self):
        raw = b"pool"
        encoded = base64.b64encode(raw).decode()
        good = {"type": "file", "encoding": "base64", "size": len(raw), "content": encoded}
        bad = [
            [],
            {**good, "type": "dir"},
            {**good, "encoding": "none"},
            {**good, "content": None},
            {**good, "content": "!!!"},
            {**good, "size": len(raw) + 1},
        ]
        for content in bad:
            with self.subTest(content=repr(content)[:60]):
                pool.gh_api = lambda *a, _c=content, **kw: _c
                with self.assertRaises(ValueError):
                    pool.main_pool_sha256()

    def test_local_pool_sha256_hashes_the_given_file(self):
        path = pathlib.Path(self.tmp) / "pool.py"
        path.write_bytes(b"local pool")
        self.assertEqual(pool.local_pool_sha256(path),
                         hashlib.sha256(b"local pool").hexdigest())

    def run_status(self, running_hash, main_hash="b" * 64, fetch_fails=False, json_mode=False):
        state = {"mode": "normal", "failures": 0, "backoff_until": 0,
                 "requests": [], "leases": {}, "queue": []}
        if running_hash is not None:
            state["pool_sha256"] = running_hash
        pathlib.Path(self.tmp, "state.json").write_text(json.dumps(state))
        if fetch_fails:
            def boom():
                raise RuntimeError("api unavailable")
            pool.main_pool_sha256 = boom
        else:
            pool.main_pool_sha256 = Mock(return_value=main_hash)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = pool.cmd_status(args(self.tmp, json=json_mode))
        return rc, out.getvalue(), pool.main_pool_sha256

    def test_status_reports_match_drift_and_unknown(self):
        running = "a" * 64
        rc, text, _ = self.run_status(running, running)
        self.assertEqual(rc, 0)
        self.assertIn("pool.py version: matches main", text)
        self.assertIn(f"running={running}, main={running}", text)

        rc, text, _ = self.run_status("c" * 64, running)
        self.assertIn("pool.py version: DIFFERS from main", text)

        rc, parsed, _ = self.run_status("c" * 64, running, json_mode=True)
        data = json.loads(parsed)
        self.assertEqual(data["main_pool_sha256"], running)
        self.assertIs(data["pool_matches_main"], False)

        rc, text, _ = self.run_status(running, fetch_fails=True)
        self.assertIn("pool.py version: unknown", text)
        rc, parsed, _ = self.run_status(running, fetch_fails=True, json_mode=True)
        data = json.loads(parsed)
        self.assertIsNone(data["main_pool_sha256"])
        self.assertIsNone(data["pool_matches_main"])

    def test_status_without_a_running_hash_does_not_fetch_main(self):
        rc, text, fetch = self.run_status(None)
        self.assertEqual(rc, 0)
        self.assertIn("pool.py version: unknown", text)
        fetch.assert_not_called()

    def test_serve_records_the_running_pool_hash(self):
        p = pool.Pool(args(self.tmp))
        p.adopt = lambda: p.stop.set()
        orig_thread = pool.threading.Thread

        class DummyThread:
            def __init__(self, *a, **kw):
                pass

            def start(self):
                pass

        pool.threading.Thread = DummyThread
        self.addCleanup(setattr, pool.threading, "Thread", orig_thread)
        p.serve()
        expected = hashlib.sha256(pathlib.Path(pool.__file__).read_bytes()).hexdigest()
        self.assertEqual(p.s["pool_sha256"], expected)
        events = [json.loads(x) for x in pathlib.Path(self.tmp, "events.jsonl").read_text().splitlines()]
        self.assertTrue(any(e.get("kind") == "pool_started" and e.get("sha256") == expected
                            for e in events))


class PoolHostRequiredTests(unittest.TestCase):
    def test_run_without_a_host_name_exits_with_a_clear_error(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        started = []
        orig_pool, orig_argv = pool.Pool, sys.argv
        pool.Pool = lambda a: started.append(a) or (_ for _ in ()).throw(AssertionError("pool started"))
        self.addCleanup(setattr, pool, "Pool", orig_pool)
        self.addCleanup(setattr, sys, "argv", orig_argv)
        os.environ.pop("WARM_POOL_HOST_NAME", None)
        sys.argv = ["pool.py", "run", "--state-dir", tmp]
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            pool.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("WARM_POOL_HOST_NAME", err.getvalue())
        self.assertEqual(started, [])


if __name__ == "__main__":
    unittest.main()
