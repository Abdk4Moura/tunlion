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

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "warm-pool"))
import pool  # noqa: E402

MAIN = "a" * 40
OLD = "b" * 40


def args(state_dir, **kw):
    a = argparse.Namespace(state_dir=state_dir, size=3, max_leases=5, max_leases_per_day=20, max_inflight=2,
                           lease_minutes=330, replace_margin_min=35, drain_margin_min=8, stagger_min=40,
                           breaker=4, poll_s=1.5, job_timeout_s=60, lease_ref="ci/x", host_name="dovm",
                           exclude="^$", json=False, prewarm=1, ci_group="ci")
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def lease(n, state="ready", **kw):
    l = {"state": state, "label": f"ci-worker-dovm-{90000 + n}", "worker": f"ci-worker-{n}",
         "expires": time.time() + 3 * 3600, "last_used": n, "warm_head": OLD, "last_head": OLD}
    l.update(kw)
    return l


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


def identity_zip(device_id):
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("device-id", device_id + "\n")
    return b.getvalue()


R1 = "68b3e6026428b5fa" + "c" * 48
R2 = "b64b7d62fcf2d862" + "d" * 48


class PoolFindWorkerTests(unittest.TestCase):
    """A lease is the device its own run names by key, redeemed into the CI
    group: never a device picked by name."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = pool.Pool(args(self.tmp))
        self.arts = {"7": [{"name": "lease-identity-L1", "id": 11}]}
        self.blobs = {11: identity_zip(R1[:16])}
        self.keys = {"keys": [
            {"key_id": "k1", "groups": ["ci"], "revoked": False, "expired": False, "expires": time.time() + 999,
             "devices": [R1, R2]},
            {"key_id": "k2", "groups": ["ci2"], "revoked": False, "expired": False, "expires": time.time() + 999,
             "devices": ["ee" * 32]},
        ]}
        self.execs = []
        self.exec_envs = []

        def fake_run(argv, timeout=30, input=None, env=None):
            if argv[:3] == ["tunlion", "keys", "--json"]:
                return 0, json.dumps(self.keys), ""
            if argv[:2] == ["tunlion", "exec"]:
                self.execs.append(argv[2])
                self.exec_envs.append(env)
                return 0, "", ""
            if argv[:2] == ["tunlion", "devices"]:
                raise AssertionError("names must not be consulted")
            return 1, "", "unexpected"
        self.orig = (pool.run, pool.gh_api, pool.gh_bytes)
        pool.run = fake_run
        pool.gh_api = lambda path, **kw: {"artifacts": self.arts.get(path.split("/")[2], [])}
        pool.gh_bytes = lambda path, timeout=60: self.blobs.get(int(path.split("/")[2]))
        self.addCleanup(lambda: setattr(pool, "run", self.orig[0]) or setattr(pool, "gh_api", self.orig[1])
                        or setattr(pool, "gh_bytes", self.orig[2]))

    def test_takes_the_device_its_run_names_by_key(self):
        self.assertEqual(self.p.find_worker("L1", "7"), R1)
        self.assertEqual(self.execs, [R1])

    def test_the_readiness_probe_keeps_the_daemon_link(self):
        # A key member is reached only over the daemon's link: the probe must
        # not turn the warm path off.
        self.assertEqual(self.p.find_worker("L1", "7"), R1)
        self.assertEqual(len(self.exec_envs), 1)
        env = self.exec_envs[0]
        self.assertTrue(env is None or "TUNLION_NO_WARM_REUSE" not in env, env and env.get("TUNLION_NO_WARM_REUSE"))

    def test_no_artifact_yet_means_not_serving_and_nothing_is_probed(self):
        self.assertIsNone(self.p.find_worker("L2", "8"))
        self.assertEqual(self.execs, [])

    def test_another_lease_s_artifact_name_is_not_taken(self):
        self.arts["7"] = [{"name": "lease-identity-L9", "id": 11}]
        self.assertIsNone(self.p.find_worker("L1", "7"))

    def test_a_device_redeemed_under_another_group_s_key_is_refused(self):
        self.blobs[11] = identity_zip("ee" * 8)
        self.assertIsNone(self.p.find_worker("L1", "7"))
        self.assertEqual(self.execs, [])

    def test_a_revoked_or_expired_key_does_not_vouch(self):
        self.keys["keys"][0]["revoked"] = True
        self.assertIsNone(self.p.find_worker("L1", "7"))
        self.keys["keys"][0]["revoked"] = False
        self.keys["keys"][0]["expires"] = time.time() - 1
        self.assertIsNone(self.p.find_worker("L1", "7"))

    def test_an_ambiguous_prefix_picks_nothing(self):
        self.keys["keys"][0]["devices"].append(R1[:16] + "f" * 48)
        self.assertIsNone(self.p.find_worker("L1", "7"))

    def test_a_worker_already_in_use_is_not_taken_again(self):
        self.p.s["leases"]["other"] = lease(1, worker=R1)
        self.assertIsNone(self.p.find_worker("L1", "7"))

    def test_a_malformed_claim_is_refused(self):
        self.blobs[11] = identity_zip("not-hex")
        self.assertIsNone(self.p.find_worker("L1", "7"))
        self.blobs[11] = b"not a zip"
        self.assertIsNone(self.p.find_worker("L1", "7"))


if __name__ == "__main__":
    unittest.main()
