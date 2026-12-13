#!/usr/bin/env python3
"""Warm CI pool manager: keep N leased runners warm and give every push a
fast-lane verdict as the `fast-lane` commit status.

Runs on the owner box (WARM_POOL_HOST_NAME), which only COORDINATES: it polls branch heads
with `git ls-remote`, dispatches lease workflows with `gh`, drives runners with
`tunlion exec`, and posts commit statuses. It never runs cargo. All building
and testing happens on the leases (scripts/warm-pool/runner.sh).

    pool.py run      [options]   the service (systemd: deploy/warm-pool/)
    pool.py status   [--json]    pool, queue and recent verdicts
    pool.py submit   SHA BRANCH  queue a job by hand
    pool.py retire   LABEL       hand a lease over now (replacement first)
    pool.py drain                stop leasing; release runners as they idle
    pool.py undrain              resume normal operation
    pool.py down                 release every lease now (cancel + forget)

Lifecycle of a lease: requested -> booting (workflow dispatched, waiting for
the device) -> warming (tooling shipped, full fast-lane build of main) ->
ready <-> busy -> retiring (near its deadline; a replacement is started) ->
releasing -> released. A lease is admitted to the pool only after its warm-up
build, so a replacement never serves a cold job: the handover is a rebuild on
the new box that runs while the old box still serves.

Prewarm: when main moves, every idle ready runner whose target dirs were not
yet built at main's tip checks it out and builds every fast-lane test set
(runner.sh prewarm: the job's planner, commands and profile, nothing run, no
status posted), in parallel across runners, one per runner. A real job
preempts it at once (runner.sh SIGTERMs the prewarm's process group; cargo
keeps the units it finished). Main's tip comes from the branch poll above; only
when that poll has not succeeded for 60 s does the prewarm read main itself,
at most once per 60 s. Prewarms never request leases and never touch the
provisioning failure count or the breaker; a runner that dies during one is
found by the health probe like any idle runner.

Safety:
- HARD CAP: never more than --max-leases leases alive at once (every state but
  released counts, including ones being requested or released), and never
  more than --max-leases-per-day requested in 24 h (each lease joins with
  the reusable TUNLION_CI_AUTH_KEY join key into the group `ci`).
- Provisioning failures back off exponentially (1, 2, 4 ... 60 min); after
  --breaker consecutive failures the pool stops leasing until `undrain`, so an
  enrollment problem never turns into a retry storm against the owner daemon.
- `hold` stops leasing the same way on purpose: the leases already up keep
  serving and retire at their deadlines, nothing new is requested. `drain`
  instead releases every idle lease at once. `undrain` ends either.
- Released leases have their workflow run cancelled. Its teardown ends the
  ephemeral device's membership; the pool never forgets a device by name.
- A lease worker is the full device key matched from that run's
  lease-identity artifact to one live redemption in the CI group, never a
  device name chosen by the join-key holder.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import zipfile
import zlib
from pathlib import Path

REPO = "Abdk4Moura/tunlion"
CONTEXT = "fast-lane"
HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
REMOTE_ROOT = "/home/runner/work/_temp/tunlion-work"
REMOTE_BIN = REMOTE_ROOT + "/warm-pool/bin"
WENV = ["--env", "HOME=/home/runner"]
LIVE = ("requested", "booting", "warming", "ready", "busy", "retiring", "releasing")
SERVING = ("ready", "busy")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DEVICE_ID_RE = re.compile(r"[0-9a-f]{16,64}")
DEVICE_KEY_RE = re.compile(r"[0-9a-f]{64}")
READY = f"test -f {REMOTE_ROOT}/worker.env"
LABEL_BASE = 90000


def lease_label(host, n):
    return f"ci-worker-{host}-{LABEL_BASE + n}"


def lease_device_id(blob):
    """Read the bounded ID written by the workflow, without extracting files."""
    if not isinstance(blob, (bytes, bytearray)) or not blob or len(blob) > 65536:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(bytes(blob))) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                return None
            entry = entries[0]
            if entry.filename != "device-id" or entry.file_size > 128:
                return None
            with archive.open(entry, "r") as member:
                raw = member.read(129)
            if len(raw) > 128:
                return None
            device_id = raw.decode("ascii").strip().lower()
    except (EOFError, RuntimeError, ValueError, OSError, zipfile.BadZipFile, zlib.error):
        return None
    return device_id if DEVICE_ID_RE.fullmatch(device_id) else None


def redeemed_device(keys, group, device_id, now):
    """Return the unique full device key redeemed under a live CI join key."""
    hits = set()
    for key in keys:
        if not isinstance(key, dict):
            continue
        groups = key.get("groups")
        if not isinstance(groups, (list, tuple, set, frozenset)) or group not in groups:
            continue
        if key.get("revoked") or key.get("expired"):
            continue
        expires = key.get("expires")
        if expires is not None and (type(expires) not in (int, float) or expires <= now):
            continue
        devices = key.get("devices")
        if not isinstance(devices, (list, tuple, set, frozenset)):
            continue
        hits.update(d for d in devices
                    if isinstance(d, str) and DEVICE_KEY_RE.fullmatch(d) and d.startswith(device_id))
    return hits.pop() if len(hits) == 1 else None


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def log(*a) -> None:
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def run(argv, timeout=30, input=None, env=None):
    """subprocess.run that never raises on timeout: returns (rc, out, err)."""
    try:
        r = subprocess.run(argv, capture_output=True, text=input is None or isinstance(input, str),
                           timeout=timeout, input=input, env=env)
        out = r.stdout if isinstance(r.stdout, str) else r.stdout.decode(errors="replace")
        err = r.stderr if isinstance(r.stderr, str) else r.stderr.decode(errors="replace")
        return r.returncode, out, err
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as e:
        return 127, "", str(e)


def gh_api(path, method="GET", fields=None, timeout=30):
    argv = ["gh", "api", "-X", method, "repos/" + REPO + "/" + path]
    for k, v in (fields or {}).items():
        argv += ["-f", f"{k}={v}"]
    rc, out, err = run(argv, timeout=timeout)
    if rc != 0:
        raise RuntimeError(f"gh api {method} {path}: rc={rc} {err.strip()[:200]}")
    return json.loads(out) if out.strip() else {}


def gh_artifact_zip(artifact_id):
    if type(artifact_id) is not int or artifact_id <= 0:
        return None
    try:
        r = subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact_id}/zip"],
                           capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def local_pool_sha256(path=None):
    return hashlib.sha256((Path(__file__) if path is None else Path(path)).read_bytes()).hexdigest()


def main_pool_sha256():
    content = gh_api("contents/scripts/warm-pool/pool.py?ref=main", timeout=5)
    if (not isinstance(content, dict) or content.get("type") != "file"
            or content.get("encoding") != "base64" or not isinstance(content.get("content"), str)):
        raise ValueError("unexpected pool.py contents response")
    encoded = "".join(content["content"].split())
    if len(encoded) > 2_000_000:
        raise ValueError("pool.py contents response is unexpectedly large")
    raw = base64.b64decode(encoded, validate=True)
    if content.get("size") is not None and content["size"] != len(raw):
        raise ValueError("pool.py contents size does not match its body")
    return hashlib.sha256(raw).hexdigest()


class Pool:
    def __init__(self, a):
        self.a = a
        self.ci_group = getattr(a, "ci_group", None) or os.environ.get("WARM_POOL_CI_GROUP", "ci")
        self.dir = Path(a.state_dir)
        (self.dir / "logs").mkdir(parents=True, exist_ok=True)
        (self.dir / "submit").mkdir(exist_ok=True)
        self.state_path = self.dir / "state.json"
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.inflight: dict[str, list[threading.Thread]] = {}
        self.heads_at = 0.0      # when the branch poll last succeeded
        self.main_probe_at = 0.0  # the prewarm's own fallback read of main
        self.s = self.load()

    # ---- state -----------------------------------------------------------
    def load(self):
        if self.state_path.exists():
            s = json.loads(self.state_path.read_text())
        else:
            s = {}
        s.setdefault("leases", {})
        s.setdefault("queue", [])
        s.setdefault("heads", {})
        s.setdefault("counter", 0)
        s.setdefault("requests", [])  # request timestamps, for the daily cap
        s.setdefault("failures", 0)
        s.setdefault("backoff_until", 0)
        s.setdefault("mode", "normal")  # normal | drain | hold | breaker
        s.setdefault("judged", [])  # recent SHAs with a verdict, newest last
        return s

    def save(self):
        with self.lock:
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.s, indent=1) + "\n")
            os.replace(tmp, self.state_path)

    def event(self, kind, **kw):
        rec = {"t": utcnow(), "ts": round(time.time(), 3), "kind": kind, **kw}
        with open(self.dir / "events.jsonl", "a") as f:
            f.write(json.dumps(rec) + "\n")
        log(kind, json.dumps(kw)[:300])

    def pinned(self):
        """Workers listed one per line in <dir>/pinned."""
        try:
            return {w.strip() for w in (self.dir / "pinned").read_text().split() if w.strip()}
        except OSError:
            return set()

    def live_leases(self):
        return {k: v for k, v in self.s["leases"].items() if v["state"] in LIVE}

    # ---- GitHub statuses ---------------------------------------------------
    def status(self, sha, state, description, url=None):
        fields = {"state": state, "context": CONTEXT, "description": description[:139]}
        if url:
            fields["target_url"] = url
        # A verdict that never posts leaves the PR pending forever, so final
        # states retry with backoff; a pending status is tried once.
        attempts = 1 if state == "pending" else 5
        for i in range(attempts):
            try:
                gh_api(f"statuses/{sha}", "POST", fields, timeout=20)
                return
            except Exception as e:  # a status that fails to post is logged, not fatal
                self.event("status_post_failed", sha=sha, state=state, attempt=i + 1, error=str(e)[:200])
                if i + 1 < attempts:
                    time.sleep(min(60, 5 * 2 ** i))

    def pending_status(self, sha, description, url=None):
        """A pending status posted in the background. final_status waits for
        every one of them first, so a slow pending POST can never land after
        the verdict and leave the commit pending."""
        t = threading.Thread(target=self.status, args=(sha, "pending", description, url), daemon=True)
        with self.lock:
            self.inflight.setdefault(sha, []).append(t)
        t.start()

    def final_status(self, sha, state, description, url=None):
        with self.lock:
            waits = self.inflight.pop(sha, [])
        for t in waits:
            t.join(30)
        self.status(sha, state, description, url)

    # ---- branch polling ----------------------------------------------------
    def poll_heads(self):
        rc, out, err = run(["git", "ls-remote", "--heads", f"https://github.com/{REPO}.git"], timeout=20)
        if rc != 0:
            return None
        heads = {}
        for line in out.splitlines():
            sha, _, ref = line.partition("\t")
            if ref.startswith("refs/heads/") and SHA_RE.match(sha):
                heads[ref[len("refs/heads/"):]] = sha
        return heads

    def poller(self):
        excl = re.compile(self.a.exclude)
        first = not self.s["heads"]
        while not self.stop.is_set():
            t0 = time.time()
            heads = self.poll_heads()
            if heads is not None:
                self.heads_at = time.time()
                with self.lock:
                    old = self.s["heads"]
                    main = heads.get("main", "")
                    for br, sha in heads.items():
                        if old.get(br) == sha or excl.search(br):
                            continue
                        # A commit already judged (or queued) needs no second
                        # verdict: a new branch cut from main's tip, a branch
                        # fast-forwarded to a tested commit.
                        if sha in self.s["judged"] or any(j["sha"] == sha for j in self.s["queue"]):
                            continue
                        if br != "main" and sha == main:
                            continue
                        prev = old.get(br)
                        if not first:
                            base = prev if br == "main" and prev else (main or sha)
                            self.enqueue(sha, br, base, seen_at=t0)
                    self.s["heads"] = heads
                    first = False
                    self.save()
            self.stop.wait(max(0.2, self.a.poll_s - (time.time() - t0)))

    def enqueue(self, sha, branch, base, seen_at=None, full=False):
        with self.lock:
            # A newer push supersedes a queued (not running) job of the branch.
            for j in [j for j in self.s["queue"] if j["branch"] == branch]:
                self.s["queue"].remove(j)
                threading.Thread(target=self.final_status, daemon=True, args=(
                    j["sha"], "error", "superseded by a newer push to the branch before it ran")).start()
            job = {"id": f"{sha[:12]}-{int(time.time() * 1000) % 10**9}", "sha": sha, "branch": branch,
                   "base": base, "seen_at": seen_at or time.time(), "enqueued_at": time.time(), "full": full,
                   "attempts": 0}
            self.s["queue"].append(job)
            self.save()
        self.event("enqueued", id=job["id"], branch=branch, sha=sha)
        self.pending_status(sha, "queued for a warm runner")

    # ---- dispatch ----------------------------------------------------------
    def pick(self, job, free):
        if job.get("prefer") in free:
            return job["prefer"]
        leases = self.s["leases"]
        for name in free:
            if leases[name].get("last_branch") == job["branch"] and not leases[name].get("prewarm"):
                return name
        # Otherwise a runner already built at main's tip and not prewarming,
        # then the least recently used.
        main = self.s["heads"].get("main")
        return min(free, key=lambda n: (bool(leases[n].get("prewarm")), leases[n].get("warm_head") != main,
                                        leases[n].get("last_used", 0)))

    def dispatch(self):
        with self.lock:
            if not self.s["queue"]:
                return
            free = [k for k, v in self.s["leases"].items() if v["state"] == "ready" and not v.get("job")
                    and v.get("expires", 0) - time.time() > self.a.drain_margin_min * 60]
            # A retiring lease still serves until its drain margin.
            free += [k for k, v in self.s["leases"].items() if v["state"] == "retiring" and not v.get("job")
                     and v.get("expires", 0) - time.time() > self.a.drain_margin_min * 60]
            # A pinned worker is busy outside the pool: give it no fast-lane jobs.
            pinned = self.pinned()
            free = [k for k in free if self.s["leases"][k].get("worker") not in pinned]
            while self.s["queue"] and free:
                job = self.s["queue"].pop(0)
                name = self.pick(job, free)
                free.remove(name)
                lease = self.s["leases"][name]
                lease["job"] = job["id"]
                lease["job_spec"] = job
                if lease["state"] == "ready":
                    lease["state"] = "busy"
                self.save()
                threading.Thread(target=self.run_job, args=(name, job), daemon=True).start()

    def run_job(self, name, job):
        lease = self.s["leases"][name]
        worker = lease["worker"]
        url = lease.get("run_url")
        job["attempts"] += 1
        t_start = time.time()
        # Off the critical path: the job does not wait for this round trip.
        self.pending_status(job["sha"], f"running on {worker}", url)
        argv = ["tunlion", "exec", worker, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh", "job",
                job["id"], job["sha"], job["base"]] + (["--all"] if job.get("full") else [])
        rc, out, err = run(argv, timeout=self.a.job_timeout_s)
        result = parse_result(out)
        tries = 0
        while result is None and tries < 3 and not self.stop.is_set():
            # The exec link dropped; the job runs detached on the runner.
            tries += 1
            time.sleep(5 * tries)
            rc, more, err2 = run(["tunlion", "exec", worker, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh",
                                  "wait", job["id"]], timeout=self.a.job_timeout_s)
            out += more
            result = parse_result(more)
        (self.dir / "logs" / f"{job['id']}.log").write_text(out + ("\n--- stderr ---\n" + err if err.strip() else ""))
        t_end = time.time()
        with self.lock:
            lease = self.s["leases"][name]
            lease["job"] = None
            lease.pop("job_spec", None)
            lease["last_used"] = t_end
            if lease["state"] == "busy":
                lease["state"] = "ready"
            if result is None:
                lease["fails"] = lease.get("fails", 0) + 1
                if job["attempts"] < 2:
                    self.s["queue"].insert(0, job)   # once more, on any runner
                self.save()
        if result is None:
            self.event("job_lost", id=job["id"], worker=worker, rc=rc, err=err.strip()[-200:])
            if job["attempts"] >= 2:
                self.final_status(job["sha"], "error", "the runner was lost twice; no verdict", url)
            return
        with self.lock:
            self.s["judged"] = (self.s["judged"] + [job["sha"]])[-500:]
            lease["fails"] = 0
            lease["last_branch"] = job["branch"]
            lease["last_head"] = job["sha"]
            if (result.get("plan") or {}).get("scope") == "all":
                lease["warm_head"] = job["sha"]   # every set was built at this commit
            self.save()
        v = result.get("verdict")
        state = {"pass": "success", "fail": "failure"}.get(v, "error")
        took = round(t_end - job["seen_at"], 1)
        desc = f"{v} in {took}s on {worker}: {result.get('summary', '')}"
        self.final_status(job["sha"], state, desc, url)
        posted = time.time()
        rec = {"id": job["id"], "sha": job["sha"], "branch": job["branch"], "worker": worker, "verdict": v,
               "summary": result.get("summary"), "scope": (result.get("plan") or {}).get("scope"),
               "seen_to_verdict_s": round(posted - job["seen_at"], 2),
               "queue_s": round(t_start - job["enqueued_at"], 2),
               "exec_s": round(t_end - t_start, 2), "runner_total_s": result.get("total_s"),
               "timings": result.get("timings"), "seen_at": job["seen_at"], "posted_at": posted}
        with open(self.dir / "jobs.jsonl", "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.event("verdict", id=job["id"], branch=job["branch"], verdict=v, seconds=rec["seen_to_verdict_s"],
                   worker=worker)

    # ---- prewarm -----------------------------------------------------------
    def main_head(self):
        """main's tip: the branch poll's, or (only when that poll has not
        succeeded for 60 s) one ls-remote of main, at most once per 60 s."""
        with self.lock:
            main = self.s["heads"].get("main")
        now = time.time()
        if now - self.heads_at <= 60 and main:
            return main
        if now - self.main_probe_at < 60:
            return main
        self.main_probe_at = now
        rc, out, err = run(["git", "ls-remote", f"https://github.com/{REPO}.git", "refs/heads/main"], timeout=20)
        sha = out.split("\t", 1)[0].strip() if rc == 0 else ""
        return sha if SHA_RE.match(sha) else main

    def wants_prewarm(self, l, main):
        if l["state"] != "ready" or l.get("job") or l.get("prewarm") or not l.get("worker"):
            return False
        if l.get("warm_head") == main:
            return False
        tries = (l.get("prewarm_tries") or {}).get(main, 0)
        # One prewarm per runner per main tip; a second only when the first
        # was cut short and the runner is still on main (a main job preempted
        # it), never in a loop.
        return tries == 0 or (tries < 2 and l.get("last_head") == main)

    def prewarm_tick(self):
        if not self.a.prewarm:
            return
        with self.lock:
            if self.s["mode"] == "drain":
                return
        main = self.main_head()
        if not main:
            return
        with self.lock:
            if self.s["mode"] == "drain":
                return
            start = []
            for name, l in self.s["leases"].items():
                if not self.wants_prewarm(l, main):
                    continue
                n = (l.get("prewarm_tries") or {}).get(main, 0) + 1
                l["prewarm_tries"] = {main: n}
                spec = {"id": f"prewarm-{main[:12]}-{name.rsplit('-', 1)[-1]}-{n}", "head": main,
                        "started": time.time()}
                l["prewarm"] = spec
                start.append((name, l["worker"], spec))
            if start:
                self.save()
        for name, worker, spec in start:
            self.event("prewarm_started", lease=name, worker=worker, id=spec["id"], head=spec["head"])
            threading.Thread(target=self.run_prewarm, args=(name, spec), daemon=True).start()

    def run_prewarm(self, name, spec):
        with self.lock:
            worker = self.s["leases"][name]["worker"]
        rc, out, err = run(["tunlion", "exec", worker, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh", "prewarm",
                            spec["id"], spec["head"]], timeout=self.a.job_timeout_s)
        res = parse_result(out)
        tries = 0
        while res is None and tries < 2 and not self.stop.is_set():
            with self.lock:
                if self.s["leases"][name]["state"] not in ("ready", "busy", "retiring"):
                    break
            # The exec link dropped; the prewarm runs detached on the runner.
            tries += 1
            time.sleep(5 * tries)
            rc, more, err = run(["tunlion", "exec", worker, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh",
                                 "wait", spec["id"]], timeout=self.a.job_timeout_s)
            out += more
            res = parse_result(more)
        (self.dir / "logs" / f"{spec['id']}.log").write_text(out + ("\n--- stderr ---\n" + err if err.strip() else ""))
        self.finish_prewarm(name, spec, res, rc, err)

    def finish_prewarm(self, name, spec, res, rc=0, err=""):
        took = round(time.time() - spec["started"], 1)
        v = (res or {}).get("verdict")
        with self.lock:
            l = self.s["leases"][name]
            if (l.get("prewarm") or {}).get("id") == spec["id"]:
                l.pop("prewarm", None)
            if v in ("pass", "fail"):
                # Built (a set that fails to build at main fails the same way
                # in a job: it is as warm as main allows).
                l["warm_head"] = spec["head"]
            self.save()
        worker = l.get("worker")
        timings = (res or {}).get("timings") or {}
        if v in ("pass", "fail"):
            self.event("prewarm_done", lease=name, worker=worker, id=spec["id"], head=spec["head"], verdict=v,
                       seconds=took, summary=res.get("summary"),
                       build_s={k: t for k, t in timings.items() if k.startswith("build") and not k.endswith("_end")})
        elif v == "preempted":
            self.event("prewarm_preempted", lease=name, worker=worker, id=spec["id"], seconds=took,
                       summary=res.get("summary"))
        elif v == "busy":
            self.event("prewarm_busy", lease=name, worker=worker, id=spec["id"])
        else:
            # Not a lease failure: no breaker, no fail count. A dead runner is
            # the health probe's to find.
            self.event("prewarm_failed", lease=name, worker=worker, id=spec["id"], seconds=took, rc=rc,
                       summary=(res or {}).get("summary") or err.strip()[-200:])

    def apply_mode(self, m):
        """A mode written by `drain`, `hold`, `undrain` or `down`."""
        with self.lock:
            if m == "down":
                self.s["mode"] = "drain"
                for k, v in self.live_leases().items():
                    if v["state"] not in ("releasing",):
                        self.release(k, "down")
            elif m in ("drain", "hold", "normal"):
                self.s["mode"] = m
                if m == "normal":
                    self.s["failures"] = 0
                    self.s["backoff_until"] = 0
            self.save()
        self.event("mode", mode=m)

    # ---- leases ------------------------------------------------------------
    def lease_tick(self):
        now = time.time()
        with self.lock:
            live = self.live_leases()
            for name, l in live.items():
                if l["state"] in ("ready", "busy") and l.get("expires", 0) - now < self.a.replace_margin_min * 60:
                    l["state"] = "retiring"
                    self.event("retiring", lease=name, minutes_left=round((l["expires"] - now) / 60, 1))
            # Retire: idle and (a replacement serves, or past the drain margin).
            serving = [k for k, v in live.items() if v["state"] in SERVING]
            for name, l in live.items():
                if l["state"] != "retiring" or l.get("job"):
                    continue
                late = l.get("expires", 0) - now < self.a.drain_margin_min * 60
                # A pinned worker is in use outside the pool (a long direct
                # exec): keep it until its own deadline, never retire it early.
                if l.get("worker") in self.pinned() and not late:
                    continue
                if late or len(serving) >= self.a.size:
                    self.release(name, "retired")
            if self.s["mode"] == "drain":
                for name, l in live.items():
                    if l["state"] in ("ready", "retiring") and not l.get("job"):
                        self.release(name, "drained")
                return
            if self.s["mode"] in ("breaker", "hold"):
                return
            self.s["requests"] = [t for t in self.s["requests"] if now - t < 86400]
            live = self.live_leases()
            counting = [k for k, v in live.items() if v["state"] in ("requested", "booting", "warming", "ready", "busy")]
            inflight = [k for k, v in live.items() if v["state"] in ("requested", "booting", "warming")]
            want = self.a.size - len(counting)
            if want <= 0 or now < self.s["backoff_until"]:
                return
            if len(inflight) >= self.a.max_inflight:
                return
            if len(live) >= self.a.max_leases:
                return  # the hard cap
            if len(self.s["requests"]) >= self.a.max_leases_per_day:
                if not self.s.get("day_cap_logged"):
                    self.event("daily_cap_reached", cap=self.a.max_leases_per_day)
                    self.s["day_cap_logged"] = True
                return
            self.s["day_cap_logged"] = False
            self.s["counter"] += 1
            label = lease_label(self.a.host_name, self.s["counter"])
            minutes = self.stagger_minutes(now)
            self.s["leases"][label] = {"state": "requested", "label": label, "minutes": minutes,
                                       "requested": now, "expires": now + minutes * 60}
            self.s["requests"].append(now)
            self.save()
        self.event("lease_requested", lease=label, minutes=minutes)
        threading.Thread(target=self.provision, args=(label,), daemon=True).start()

    def stagger_minutes(self, now):
        """Lease length that keeps expiries apart, so replacements never all
        fall due at once: the longest length whose expiry is at least
        --stagger-min from every live lease's, else the maximum."""
        exps = [v["expires"] for v in self.live_leases().values()]
        for m in range(self.a.lease_minutes, self.a.lease_minutes // 2, -5):
            if all(abs(now + m * 60 - e) >= self.a.stagger_min * 60 for e in exps):
                return m
        return self.a.lease_minutes

    def fail_provision(self, label, why):
        with self.lock:
            l = self.s["leases"][label]
            l["error"] = why[:300]
            self.s["failures"] += 1
            k = self.s["failures"]
            self.s["backoff_until"] = time.time() + min(60, 2 ** (k - 1)) * 60
            if k >= self.a.breaker:
                self.s["mode"] = "breaker"
            self.save()
        self.event("provision_failed", lease=label, why=why[:300], consecutive=k,
                   breaker=self.s["mode"] == "breaker")
        self.release(label, "provision_failed")

    def provision(self, label):
        self._guard(label, lambda: self._provision(label))

    def _guard(self, label, fn):
        try:
            fn()
        except Exception as e:
            self.fail_provision(label, "exception: " + repr(e) + " " + traceback.format_exc()[-300:])

    def _provision(self, label, resume=False):
        l = self.s["leases"][label]
        before = set()
        if not resume:
            before = {r["id"] for r in gh_api("actions/workflows/ci-dogfood.yml/runs?per_page=30")["workflow_runs"]}
            # Dispatch exactly once: a retried dispatch could start a second lease.
            rc, out, err = run(["gh", "workflow", "run", "ci-dogfood.yml", "-R", REPO, "--ref", self.a.lease_ref,
                                "-f", "runner_name=" + label, "-f", "host_name=" + self.a.host_name,
                                "-f", "worker_minutes=" + str(l["minutes"])], timeout=60)
            if rc != 0:
                return self.fail_provision(label, "workflow dispatch failed: " + err.strip()[:200])
            with self.lock:
                l["state"] = "booting"
                self.save()
        deadline = time.time() + 900
        run_id = l.get("run")
        while time.time() < deadline and not self.stop.is_set():
            if run_id is None:
                for r in gh_api("actions/workflows/ci-dogfood.yml/runs?per_page=30")["workflow_runs"]:
                    if r["id"] in before or r["head_branch"] != self.a.lease_ref:
                        continue
                    jobs = gh_api(f"actions/runs/{r['id']}/jobs")["jobs"]
                    if any(label in j["name"] for j in jobs):
                        run_id = str(r["id"])
                        with self.lock:
                            l["run"] = run_id
                            l["run_url"] = r["html_url"]
                            self.save()
                        break
            if run_id:
                r = gh_api(f"actions/runs/{run_id}")
                if r["status"] == "completed":
                    return self.fail_provision(label, f"lease run ended before it served: {r['conclusion']}")
                worker = self.find_worker(label, run_id)
                if worker:
                    with self.lock:
                        if any(v.get("worker") == worker for v in self.live_leases().values()):
                            continue
                        l["worker"] = worker
                        l["verified"] = time.time()
                        l["state"] = "warming"
                        self.save()
                    self.event("lease_serving", lease=label, worker=worker, run=run_id,
                               boot_s=round(time.time() - l["requested"], 1))
                    return self.warm(label)
            time.sleep(8)
        self.fail_provision(label, "the lease never served within 15 minutes")

    def find_worker(self, label, run_id):
        # A join-key holder chooses its own name. Use only a Run-scoped
        # artifact matched to the unique key redemption into the CI group.
        # Malformed or transient discovery data means "not yet", never a
        # guessed worker: provisioning retries until its own deadline.
        try:
            listing = gh_api(f"actions/runs/{run_id}/artifacts?per_page=100")
        except (AttributeError, RuntimeError, TypeError, ValueError):
            return None
        artifacts = listing.get("artifacts") if isinstance(listing, dict) else None
        if not isinstance(artifacts, list):
            return None
        exact = [a for a in artifacts
                 if isinstance(a, dict) and a.get("name") == f"lease-identity-{label}"
                 and a.get("expired") is not True]
        if len(exact) != 1:
            return None
        device_id = lease_device_id(gh_artifact_zip(exact[0].get("id")))
        if device_id is None:
            return None
        rc, out, _ = run(["tunlion", "join-keys", "--json"], timeout=30)
        if rc != 0:
            return None
        try:
            payload = json.loads(out)
            keys = payload.get("keys") if isinstance(payload, dict) else None
            if not isinstance(keys, list):
                return None
            worker = redeemed_device(keys, self.ci_group, device_id, time.time())
        except (TypeError, ValueError):
            return None
        with self.lock:
            if not worker or any(v.get("worker") == worker for v in self.live_leases().values()):
                return None
        rc, _, _ = run(["tunlion", "exec", worker, "--", "sh", "-c", READY], timeout=25)
        return worker if rc == 0 else None

    def ship(self, worker):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            t.add(str(HERE / "runner.sh"), "runner.sh")
            t.add(str(HERE / "fast_lane_exec.py"), "fast_lane_exec.py")
            t.add(str(SCRIPTS / "fast_lane_plan.py"), "fast_lane_plan.py")
            t.add(str(SCRIPTS / "ci_changes.py"), "ci_changes.py")
        return run(["tunlion", "exec", worker, "--", "bash", "-c",
                    f"mkdir -p {REMOTE_BIN} && tar -xzf - -C {REMOTE_BIN}"], timeout=60, input=buf.getvalue())

    def warm(self, label):
        l = self.s["leases"][label]
        w = l["worker"]
        t0 = time.time()
        rc, out, err = self.ship(w)
        if rc != 0:
            return self.fail_provision(label, "could not ship the runner tooling: " + err.strip()[:200])
        rc, out, err = run(["tunlion", "exec", w, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh", "setup"], timeout=300)
        if rc != 0 or "SETUP_OK" not in out:
            return self.fail_provision(label, "runner setup failed: " + (out + err).strip()[-300:])
        with self.lock:
            main = self.s["heads"].get("main")
        if not main:
            heads = self.poll_heads() or {}
            main = heads.get("main")
        if not main:
            return self.fail_provision(label, "could not read main's head")
        # Build every fast-lane test set. Main's normal job still runs the
        # tests and posts the verdict; admission only needs the warm target.
        wid = f"warm-{label.rsplit('-', 1)[1]}"
        rc, out, err = run(["tunlion", "exec", w, *WENV, "--", "bash", REMOTE_BIN + "/runner.sh", "prewarm",
                            wid, main], timeout=3600)
        res = parse_result(out)
        (self.dir / "logs" / f"{wid}-{label}.log").write_text(out + "\n--- stderr ---\n" + err)
        if (rc != 0 or not isinstance(res, dict) or res.get("kind") != "prewarm" or res.get("id") != wid
                or res.get("head") != main or res.get("verdict") != "pass"):
            detail = res.get("summary") if isinstance(res, dict) else None
            detail = detail or (out + err).strip()[-200:] or "no result"
            return self.fail_provision(label, f"warm-up build did not pass (exec {rc}): {detail}")
        with self.lock:
            l["state"] = "ready"
            l["admitted"] = time.time()
            l["warm_s"] = round(time.time() - t0, 1)
            l["warm_result"] = {"verdict": res.get("verdict"), "timings": res.get("timings")}
            l["last_branch"] = "main"
            l["last_head"] = main
            l["warm_head"] = main
            self.s["failures"] = 0
            self.save()
        self.event("lease_ready", lease=label, worker=w, warm_s=l["warm_s"], warm_verdict=res.get("verdict"),
                   request_to_ready_s=round(time.time() - l["requested"], 1))

    def release(self, label, why):
        with self.lock:
            l = self.s["leases"][label]
            if l["state"] in ("releasing", "released"):
                return
            l["state"] = "releasing"
            l["release_reason"] = why
            self.save()
        threading.Thread(target=self._release, args=(label,), daemon=True).start()

    def _release(self, label):
        l = self.s["leases"][label]
        run_id = l.get("run")
        note = {}
        try:
            if l.get("state") == "releasing" and not run_id and l.get("label"):
                # Dispatched but its run was never found: look once more.
                for r in gh_api("actions/workflows/ci-dogfood.yml/runs?per_page=30")["workflow_runs"]:
                    if r["head_branch"] == self.a.lease_ref and r["status"] != "completed":
                        jobs = gh_api(f"actions/runs/{r['id']}/jobs")["jobs"]
                        if any(label in j["name"] for j in jobs):
                            run_id = str(r["id"])
                            break
            if run_id:
                deadline = time.time() + 600
                cancelled = False
                while time.time() < deadline:
                    r = gh_api(f"actions/runs/{run_id}")
                    if r["status"] == "completed":
                        break
                    if not cancelled:
                        run(["gh", "run", "cancel", run_id, "-R", REPO], timeout=30)
                        cancelled = True
                    time.sleep(10)
                note["run_completed"] = True
        except Exception as e:
            note["error"] = repr(e)[:200]
        with self.lock:
            l["state"] = "released"
            l["released"] = time.time()
            l["release"] = note
            self.save()
        self.event("lease_released", lease=label, worker=l.get("worker"), reason=l.get("release_reason"), **note)

    def health_tick(self):
        """Idle serving runners answer a bounded exec; three misses in a row
        and the lease is released. A completed lease run is dead at once."""
        with self.lock:
            idle = [(k, v["worker"], v.get("run")) for k, v in self.s["leases"].items()
                    if v["state"] in ("ready", "retiring") and not v.get("job") and v.get("worker")]
        for name, worker, run_id in idle:
            rc, out, err = run(["tunlion", "exec", worker, "--", "true"], timeout=20)
            dead_run = False
            if run_id:
                try:
                    dead_run = gh_api(f"actions/runs/{run_id}")["status"] == "completed"
                except Exception:
                    pass
            with self.lock:
                l = self.s["leases"][name]
                if l.get("job"):
                    continue
                l["health_misses"] = 0 if rc == 0 else l.get("health_misses", 0) + 1
                if dead_run or l["health_misses"] >= 3:
                    self.event("lease_dead", lease=name, worker=worker, run_ended=dead_run)
                    self.release(name, "dead")
                self.save()

    def control_tick(self):
        for f in sorted((self.dir / "submit").glob("*.json")):
            try:
                j = json.loads(f.read_text())
                if "retire" in j:
                    # Hand a lease over now, as if its deadline were near: a
                    # replacement warms, then the old one is released.
                    with self.lock:
                        l = self.s["leases"].get(j["retire"])
                        if l and l["state"] in SERVING:
                            l["expires"] = min(l["expires"], time.time() + self.a.replace_margin_min * 60 - 1)
                            l["early_retire"] = True
                            self.save()
                    self.event("retire_requested", lease=j["retire"], found=bool(l))
                elif SHA_RE.match(j["sha"]):
                    with self.lock:
                        base = j.get("base") or self.s["heads"].get("main") or j["sha"]
                    self.enqueue(j["sha"], j.get("branch", "manual"), base, full=bool(j.get("full")))
            except Exception as e:
                self.event("bad_submit", file=f.name, error=repr(e)[:200])
            f.unlink(missing_ok=True)

    def adopt(self):
        """On start: requeue jobs that were running, and drop leases whose
        provisioning was interrupted (they cannot be resumed safely)."""
        with self.lock:
            for k, v in self.s["leases"].items():
                if v.get("job"):
                    # The job keeps running detached on the runner; the same
                    # id reattaches to it (runner.sh job on an existing id).
                    spec = v.pop("job_spec", None)
                    if spec and not any(j["id"] == spec["id"] for j in self.s["queue"]):
                        spec["attempts"] = max(0, spec.get("attempts", 1) - 1)
                        spec["prefer"] = k
                        self.s["queue"].insert(0, spec)
                    v["job"] = None
                if v["state"] == "busy":
                    v["state"] = "ready"
            prewarms = [(k, v["prewarm"]) for k, v in self.s["leases"].items()
                        if v.get("prewarm") and v["state"] in ("ready", "retiring") and v.get("worker")]
            for k, v in self.s["leases"].items():
                if v.get("prewarm") and (k, v["prewarm"]) not in prewarms:
                    v.pop("prewarm")
            interrupted = [k for k, v in self.s["leases"].items() if v["state"] in ("requested", "booting", "warming")]
            releasing = [k for k, v in self.s["leases"].items() if v["state"] == "releasing"]
            self.save()
        for k in interrupted:
            v = self.s["leases"][k]
            if v.get("run"):
                # Its run is known: pick it up where it stopped (the warm-up
                # job reattaches by id), instead of spending another lease.
                self.event("resumed_provision", lease=k, state=v["state"])
                if v["state"] == "warming" and v.get("worker"):
                    target = lambda k=k: self.warm(k)  # noqa: E731
                else:
                    target = lambda k=k: self._provision(k, resume=True)  # noqa: E731
                threading.Thread(target=self._guard, args=(k, target), daemon=True).start()
            else:
                # Dispatched, or maybe dispatched, with no run on record: release
                # (it looks the run up by label once more before giving up).
                self.event("interrupted_provision", lease=k)
                self.release(k, "interrupted")
        for k in releasing:
            threading.Thread(target=self._release, args=(k,), daemon=True).start()
        for k, spec in prewarms:
            # Still running detached on the runner: the same id reattaches.
            self.event("prewarm_reattach", lease=k, id=spec["id"])
            threading.Thread(target=self.run_prewarm, args=(k, spec), daemon=True).start()
        # Serving runners get this version's runner tooling, so an update to
        # the manager reaches them without a new lease.
        for k, v in list(self.s["leases"].items()):
            if v["state"] in ("ready", "retiring") and v.get("worker"):
                rc, out, err = self.ship(v["worker"])
                self.event("reshipped", lease=k, worker=v["worker"], ok=rc == 0)

    def serve(self):
        self.s["pool_sha256"] = local_pool_sha256()
        self.save()
        self.event("pool_started", sha256=self.s["pool_sha256"])
        self.adopt()
        threading.Thread(target=self.poller, daemon=True).start()
        last_health = 0.0
        while not self.stop.is_set():
            try:
                self.control_tick()
                self.lease_tick()
                self.dispatch()
                self.prewarm_tick()
                if time.time() - last_health > 60:
                    last_health = time.time()
                    threading.Thread(target=self.health_tick, daemon=True).start()
            except Exception:
                self.event("tick_error", tb=traceback.format_exc()[-500:])
            self.stop.wait(0.5)
        self.save()


def parse_result(out):
    for line in reversed(out.splitlines()):
        if line.startswith("FASTLANE_RESULT "):
            try:
                return json.loads(line[len("FASTLANE_RESULT "):])
            except ValueError:
                return None
    return None


def cmd_status(a):
    p = Path(a.state_dir) / "state.json"
    if not p.exists():
        print("no pool state at", p)
        return 1
    s = json.loads(p.read_text())
    running_hash = s.get("pool_sha256")
    main_hash = None
    if running_hash:
        try:
            main_hash = main_pool_sha256()
        except (AttributeError, KeyError, RuntimeError, TypeError, ValueError):
            pass
    matches = running_hash == main_hash if running_hash and main_hash else None
    if a.json:
        s["main_pool_sha256"] = main_hash
        s["pool_matches_main"] = matches
        print(json.dumps(s, indent=1))
        return 0
    version = "unknown" if matches is None else ("matches main" if matches else "DIFFERS from main")
    print(f"pool.py version: {version} (running={running_hash or '-'}, main={main_hash or '-'})")
    now = time.time()
    print(f"mode={s.get('mode')} failures={s.get('failures')} "
          f"backoff={max(0, round((s.get('backoff_until', 0) - now) / 60, 1))}min "
          f"requests_24h={len([t for t in s.get('requests', []) if now - t < 86400])}")
    for k, v in s["leases"].items():
        if v["state"] == "released" and now - v.get("released", 0) > 3600:
            continue
        left = round((v.get("expires", now) - now) / 60)
        print(f"  {k:22} {v['state']:9} {v.get('worker', '-'):18} {left:4}min left  job={v.get('job') or '-'}"
              f"  last={v.get('last_branch', '-')}  warm_s={v.get('warm_s', '-')}"
              f"  warm_head={(v.get('warm_head') or '-')[:10]}"
              + (f"  prewarm={v['prewarm']['id']}" if v.get("prewarm") else ""))
    print(f"queue: {len(s['queue'])}")
    for j in s["queue"]:
        print(f"  {j['id']} {j['branch']} waiting {round(now - j['enqueued_at'])}s")
    jl = Path(a.state_dir) / "jobs.jsonl"
    if jl.exists():
        print("recent verdicts:")
        for line in jl.read_text().splitlines()[-10:]:
            r = json.loads(line)
            print(f"  {r['verdict']:5} {r['seen_to_verdict_s']:6}s {r['branch'][:40]:40} {r['sha'][:10]} {r.get('scope')}")
    return 0


def write_mode(a, mode):
    p = Path(a.state_dir) / "control-mode"
    p.write_text(mode)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "status", "submit", "retire", "drain", "hold", "undrain", "down"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--state-dir", default=os.environ.get("WARM_POOL_DIR", "/root/warm-pool"))
    ap.add_argument("--size", type=int, default=int(os.environ.get("WARM_POOL_SIZE", "3")))
    ap.add_argument("--max-leases", type=int, default=int(os.environ.get("WARM_POOL_MAX_LEASES", "5")),
                    help="hard cap on leases alive at once, in any state")
    ap.add_argument("--max-leases-per-day", type=int, default=int(os.environ.get("WARM_POOL_MAX_PER_DAY", "20")))
    ap.add_argument("--max-inflight", type=int, default=2, help="leases being provisioned at once")
    ap.add_argument("--lease-minutes", type=int, default=330)
    ap.add_argument("--replace-margin-min", type=int, default=int(os.environ.get("WARM_POOL_REPLACE_MARGIN_MIN", "45")),
                    help="start a replacement this long before a lease's deadline")
    ap.add_argument("--drain-margin-min", type=int, default=int(os.environ.get("WARM_POOL_DRAIN_MARGIN_MIN", "30")), help="stop giving a lease jobs this close to its deadline")
    ap.add_argument("--stagger-min", type=int, default=40)
    ap.add_argument("--breaker", type=int, default=4, help="consecutive provisioning failures that stop leasing")
    ap.add_argument("--poll-s", type=float, default=1.5)
    ap.add_argument("--job-timeout-s", type=int, default=1800)
    ap.add_argument("--prewarm", type=int, choices=(0, 1), default=int(os.environ.get("WARM_POOL_PREWARM", "1")),
                    help="1: build main's new tip on idle runners when main moves")
    ap.add_argument("--lease-ref", default=os.environ.get("WARM_POOL_LEASE_REF", "ci/tunlion-worker-cache-20261020"))
    ap.add_argument("--host-name", default=os.environ.get("WARM_POOL_HOST_NAME", ""),
                    help="device the leases send back to; names the leases ci-worker-<host>-N (required for run)")
    ap.add_argument("--exclude", default=r"^(dependabot/|ci/devloop-results|gh-pages$)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    d = Path(a.state_dir)
    if a.cmd == "status":
        return cmd_status(a)
    if a.cmd == "submit":
        sha, branch = (a.args + ["", "manual"])[:2]
        if not SHA_RE.match(sha):
            ap.error("submit needs a full 40-hex SHA")
        (d / "submit").mkdir(parents=True, exist_ok=True)
        (d / "submit" / f"{time.time_ns()}.json").write_text(json.dumps({"sha": sha, "branch": branch}))
        print("queued", sha, branch)
        return 0
    if a.cmd == "retire":
        if not a.args:
            ap.error("retire needs a lease label (see status)")
        (d / "submit").mkdir(parents=True, exist_ok=True)
        (d / "submit" / f"{time.time_ns()}.json").write_text(json.dumps({"retire": a.args[0]}))
        print("retire requested:", a.args[0])
        return 0
    if a.cmd in ("drain", "hold", "undrain", "down"):
        d.mkdir(parents=True, exist_ok=True)
        write_mode(a, {"drain": "drain", "hold": "hold", "undrain": "normal", "down": "down"}[a.cmd])
        print("requested:", a.cmd, "(the service applies it within a second)")
        return 0
    if not a.host_name:
        ap.error("run needs the name of the device the leases send back to: set WARM_POOL_HOST_NAME (in pool.env) or pass --host-name")
    pool = Pool(a)
    signal.signal(signal.SIGTERM, lambda *_: pool.stop.set())
    signal.signal(signal.SIGINT, lambda *_: pool.stop.set())

    def mode_watch():
        p = d / "control-mode"
        while not pool.stop.is_set():
            if p.exists():
                m = p.read_text().strip()
                p.unlink(missing_ok=True)
                pool.apply_mode(m)
            pool.stop.wait(1)

    threading.Thread(target=mode_watch, daemon=True).start()
    log("warm pool:", json.dumps({k: v for k, v in vars(a).items() if k not in ("args",)}))
    pool.serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
