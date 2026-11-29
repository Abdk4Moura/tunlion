# Chaos fuzzer (stage 1)

Real tunlion daemons, real kernel networking, faults on a schedule, rules
checked after every heal. See the module docstring of `chaos.py` for the
design; this file is only how to run it.

## Before you start fuzz work

Many agents fuzz at once, from many worktrees. Check what is known first:

1. The ledger: `python3 -I fuzz/chaos/chaos.py ledger` (counts by status,
   every entry, and the signatures the shared store saw that the ledger does
   not hold yet). For one finding or one shape:
   `python3 -I fuzz/chaos/explain.py --known <finding dir | job dir | signature>`,
   e.g. `--known "O11 lan-dial"` or `--known chaos-results/<job>`.
2. Open PRs: `gh pr list --search "chaos in:title,body"`, and the `owner` of
   any open ledger entry: someone may be on it already.
3. Run through `run-on-lease.sh` so the job reads the shared store (on do-vm,
   `/root/chaos-store`) and is absorbed into it: your explore skips what
   another agent already covered, and every finding comes back tagged NEW,
   KNOWN-OPEN (with the PR or the agent), KNOWN-FLAKY, BY-DESIGN or
   REGRESSION. Investigate NEW and REGRESSION; for KNOWN-OPEN talk to the owner.
4. When you fix one, add or update its ledger entry (`fuzz/chaos/findings.json`)
   in the same PR: status `fixed`, `pr`, `merge_commit` (after the merge, or
   in a follow-up), the `corpus` schedule that reproduces it.

## Run

From the owner box, against a leased test machine (never on the owner box):

    fuzz/chaos/run-on-lease.sh <worker> canary           # does the instrument work?
    fuzz/chaos/run-on-lease.sh <worker> replay           # every schedule in corpus/
    fuzz/chaos/run-on-lease.sh <worker> explore --budget-min 60

`replay` and `explore` run the canary once, on world 0, while the other
worlds already work; if it fails the whole job exits 4.

One job runs several independent worlds at once (`--worlds N`; default 2 per
core, at most one per GiB available, at most 16). Each world has its own
slot: namespaces `chz<k>_*`, subnet `10.(90+k).0.0/16`, backend port
`8155+k`, chains `CHZ<k>*`, lock `/run/tunlion-chaos.slot<k>.lock`, so two
jobs can share a machine as long as slots are free. `throughput.json` in the
results records runs per hour and the machine's load.

The campaign runs detached on the worker (its own session and log), so a
dropped `tunlion exec` link does not end it: `run-on-lease.sh` reattaches,
follows it to the end and fetches the results.

### Build

The script builds the daemon with the `fuzz` profile (root `Cargo.toml`): no
LTO, incremental, workspace code at -O2 and dependencies at -O3, line tables
kept. On a 4-core lease, after the first build, a one-line change rebuilds in
about 22 s (in `cli/`) or 7 s (in `crates/filament-peerloop`), against 280 to
320 s for `--release`. To keep it that fast, the worker keeps ONE source dir
(`src-stable`, updated with `rsync --checksum` so unchanged files keep their
mtimes) and ONE target dir, and you should keep using the same worker: a new
lease starts cold (about 400 s), or, when the worker workflow restored
`cargo-target` from the Actions cache, rebuilds only the workspace crates
(about 190 s when the dependencies are already built).

Knobs, each part of the binary cache key:

    CHAOS_PROFILE=release   the shipped fat-LTO build (minutes per rebuild)
    CHAOS_FEATURES="a b"    extra cargo features on top of test-hooks
    CHAOS_RUSTFLAGS=...     e.g. "--cfg tokio_unstable"; gets its own target dir
    CHAOS_SYMBOLS=1         line tables and no strip (already so for `fuzz`)

Exit codes: 0 clean, 1 hard finding, 3 refused (a precondition is unmet, so
there is no result), 4 the canary was not detected (the instrument is broken),
5 the harness crashed, 6 a REGRESSION (a finding the ledger marks fixed came
back; see "Findings ledger").

The baseline runs before any fault. A daemon that is RUNNING but has not
answered its control socket 60 s after start is a hard finding
(O3-unresponsive-at-start, with its thread dump), not a refusal: no fault was
injected, so the product is at fault, not the fixture. An exited daemon or a
signaling link that is down still refuses, naming which. (Until 2026-11-26
every case refused as "signaling not ready ... noanswer"; the cause was the
daemon misreading /proc/locks under lock churn and not serving its socket.)

## Coverage carries over

`explore` keeps a schedule only when it reaches a behaviour (a daemon log
line reduced to its kind: timestamps, numbers, paths, quoted values, hex and
session ids replaced; task and thread dump lines ignored) that no campaign has
reached before. The behaviours already covered are in `seen.json`, and the
schedules that reached them are in `corpus-grown/`, which `explore` seeds
from. After a campaign, fold it back in so the next one starts where it
stopped instead of re-covering the same cases:

    python3 -I fuzz/chaos/absorb.py chaos-results/<job>/out
    git add fuzz/chaos/seen.json fuzz/chaos/corpus-grown && git commit

The summary's `new_behaviours` is what the campaign added. A campaign that
adds little is a sign the mutator, not the product, has run out of ground.

### The shared store

Absorbing by hand, per worktree, lost coverage: parallel agents all started
from main's `seen.json`. So `run-on-lease.sh` now does it for every job it
fetches (explore and replay), into ONE store on the owner box:

    /root/chaos-store/            (CHAOS_STORE; default ~/chaos-store; off disables)
      seen.json                   every behaviour any absorbed explore reached
      corpus-grown/               every schedule an explore kept (by content hash)
      findings.json               observed hits: signature -> count, first/last jobs
      jobs.jsonl                  one line per absorbed job (worktree, sha, what it added)

Every write holds an flock on `<store>/.lock`, so concurrent agents are safe;
a job already absorbed is skipped. Before shipping, `run-on-lease.sh` copies a
snapshot of the store into the job as `fuzz/chaos/store/`, and `explore`
treats the UNION of the repo's and the store's `seen.json` as covered (and
seeds from the store's grown schedules too). The log says how much came from
each: `explore: N seed schedules (M from the shared store), K behaviours
already covered (repo R, store S ...)`.

    python3 -I fuzz/chaos/absorb.py --store chaos-results/<job>    # one job by hand
    python3 -I fuzz/chaos/absorb.py --store --scan /root/Projects/*/chaos-results
    python3 -I fuzz/chaos/absorb.py --sync-repo                     # store -> repo files, for a PR

`--sync-repo` writes the store's delta into `seen.json` and `corpus-grown/`
(only schedules today's `chaos.py` accepts) and lists the signatures the store
saw that the ledger lacks. A campaign from before `seen.json` (#775) gives its
findings but not its schedules: they were kept against its own empty coverage.

## Retention: what a job brings back

A job used to bring back every world's last run whole, transfer payloads
included (one explore job was 520 MB, and do-vm's disk filled twice). Now,
applied on the worker before anything is shipped:

- Transfer payloads (each device's `files/` and `drop/`) are never kept.
  `last-run-dev/w<k>/payload-manifest.json` lists each one (path, size,
  sha256), and every send op record carries `want_sha256` and `got_sha256`:
  the integrity rules judged the bytes when the op ran.
- A world whose last run had a finding, or did not finish (refused, crashed),
  keeps its full logs and state (`last-run.json` says which run). A clean one
  keeps only `summary.json`: the run's label and each log's size and last
  40 lines. A clean run's record in `runs/` drops the full stderr and visitor
  daemon logs (the tails stay).
- Logs (`*.log`, `*.stderr`, `*.txt`) are gzipped, in findings and in
  `last-run-dev`. Read them with `zless`, or:

      python3 -I fuzz/chaos/explain.py chaos-results/<job>
      python3 -I fuzz/chaos/explain.py chaos-results/<job>/out/findings/<id>
      python3 -I fuzz/chaos/explain.py <finding dir> --log alpha-daemon.log

- `--max-out-mib` (default 64) caps the results dir: over it, full
  `last-run-dev` worlds collapse to summaries, largest first, and the job logs
  `RETENTION WARNING`. Findings are never trimmed. `out/retention.json`
  records the size and what was trimmed. `run-on-lease.sh` then does not fetch
  a tarball over `CHAOS_MAX_JOB_MIB` (default 96) whole: the essentials come
  back, the rest stays on the worker, with the same warning.

## Findings

Each finding is a directory under `chaos-results/<job>/out/findings/<id>/`
with `schedule.json` (replay it with `replay <file>`), `verdict.json` (which
rule fired, every operation's exit code and stderr, every fault, its window and
whether it bit) and every daemon's log (gzipped, see Retention). An explore finding's `schedule.json` is
the MINIMIZED schedule, while the logs and `verdict.json` come from the run that
failed first; when minimization dropped a fault, that run's schedule is in
`run-schedule.json` (`verdict.json` names it as `schedule_of_this_run`). Read
the logs against that one: a fault it holds is absent from `schedule.json`. To keep a finding as a regression test, copy its
`schedule.json` into `corpus/` with an `origin` line saying what it caught.

## Findings ledger

`findings.json` is the source of truth for what is known, reviewed through
PRs. Each entry: `signature`, `status` (`open`, `fixed`, `known-flaky`,
`by-design`), `pr` (the fix, or the issue/PR tracking an open one),
`merge_commit` (fixed), `corpus` (the schedules that reproduce it), `owner`
(open: the agent or worktree on it) and a one-line `description`. One
signature may carry several entries (several PRs fixed the same shape).

The SIGNATURE (`ledger.py`, `signature()`) is the oracle plus key fields read
from the finding's text, never a timing, count, pid, peer id, port, path or
device name: devices become roles (`owner`, `delegate`, `visitor`), an op is
its kind and variants, O11 is its loop phase (plus the handler for
`handler`, `ctl`, `ctl-ready`; in other phases the event is only what woke the
pass), O14/O15 carry the error's stable first words, O2 the phase it hung in.
Examples:

    O11-loop-budget:lan-dial
    O11-loop-budget:handler/Control:file-offer
    O2-hang:send:owner->delegate:fault-window
    O14-failed-unfaulted:send:owner->delegate:the-warm-link-to-the-daemon-is-closed
    O16-signaling-unheard

Every hard finding is tagged when it is reported (logged, and in its
`verdict.json` as `ledger`, and in `out/ledger.json`):

- NEW: no entry, and no other absorbed job hit it.
- KNOWN-OPEN: an open entry (its PR or owner named), or an earlier job of any
  agent hit it (that job and worktree named) and it is not in the ledger yet.
- KNOWN-FLAKY, BY-DESIGN: an entry with that status.
- REGRESSION: every entry for it is `fixed`. Logged with `!!!!!!!!`, the fixing
  PR and the corpus schedule, and the job exits 6 instead of 1.

A tag never excuses a finding: a known one still fails the job (exit 1).

## Visitors

A `visit` op brings a transient device through a world: a fresh namespace
joins with the run's reusable runner invitation (alpha mints one per run with
`add --for runner --reuse <visits+1>`), runs `up`, proves alpha answers it
(`reach alpha`), optionally sends one file (`"act": "send"`), stays `stay`
seconds and vanishes with no goodbye (its traffic is dropped before its
processes die, so not even a FIN leaves). Visits run like any op, so they can
be sequential or overlap:

    {"at": 2.0, "op": "visit", "src": "alpha", "dst": "vis1", "stay": 5.0, "act": "none"}

A schedule with visits turns on alpha's debug log and adds two rules:

- O12-redial-departed: in the 150 s that start 5 s after the last visitor
  left, alpha must not establish any peer id other than a live device's more
  than MAX_ATTEMPTS (5) times: the stuck-retry ladder gives up after that.
- O13-enrollment-starved: one more visitor, after all of them left, must enroll
  within 60 s and be answered; so must any visitor that comes after another one
  engaged.
- O14-failed-unfaulted: an op that ran with no fault active, nor one healed within 30 s before it, must succeed (hooks are recoverable by definition)
- O15-no-recovery-in-op: an op that a fault overlapped, still running 30 s after the last fault had healed (and no other fault active), must not then fail: the world was whole for as long as O14 allows to settle
- O16-signaling-unheard: see "Connected but unheard" below (judged on every run, visitors or not)

A visitor that cannot engage before any other visitor did refuses the run, as
does a missing ESTABLISH line in alpha's log (the rule would be blind).
`corpus/transient-visitors-sequential.json` is the 2026-11-26 production case.

## Sends to stdout

A send op with `"via": "stdout"` runs `send <file> --word ...` on `src` and a
one-shot `receive <code> -y -o -` on `dst`, reading its stdout slowly so the
pipe fills (the shape of gate T3). Stdout cannot be rewound, so O7
(false success) judges what the reader got: either end exiting 0 while those
bytes are not the source file is a finding. `random_op` picks it for about a
third of sends; `corpus/send-stdout.json` is the T3 case.

    {"at": 1.0, "op": "send", "via": "stdout", "src": "alpha", "dst": "bravo", "kib": 5120}

Every send is from the owner. The delegates join with `--allow shell`, which
is their whole invitation ceiling (no transfer), so a file from one is refused
by design ("this capability is outside the device's invitation ceiling"); a
schedule with such a step is refused as a bad schedule instead of reported.

## Cold sends

`"cold": true` on a send makes it build its own link (`TUNLION_NO_WARM_REUSE=1`)
instead of riding its daemon's warm one, as every send did before #754; its own
signaling client, dials and re-dials are only reachable that way. `random_op`
draws it for about a fifth of sends. A cold send whose local-network link is
cut while the server is down (the #748 shape) fails by O15 on main today; its
schedule goes in with the product fix.

## Exec variants

The delegates grant each other shell at setup, so an exec goes to the owner
(a paired device) or to the other delegate (a fleet sibling). Flags vary it;
`random_op` draws each blindly, so explore reaches them like any op:

- `"oneshot": true`: the command runs as a ONE-SHOT dialer, with a copy of the
  device's config dir minus the daemon's runtime files (so no control socket
  to ride or to broker through) and `TUNLION_NO_WARM_REUSE=1`: a machine with
  no `up`, as on Windows. To a sibling it dials the fleet secret.
  `corpus/exec-oneshot-fleet-sibling.json` is the Revoke Gates sibling-shell
  case (#757), `corpus/exec-from-degraded-machine-oneshot.json` the #749 one.
- `"out_mib": N` (with `"stall_s"`): the command cats N MiB of random bytes on
  `dst`, and the CLI's stdout on `src` is read slowly (it stops `stall_s`
  after the first 4 MiB, then reads at 8 MB/s). The output must arrive whole
  and byte-exact with rc 0 (O7 judges a 0 with other bytes). The hang rule for
  a stream is no progress for the op's deadline, with a 600 s cap.
  `corpus/exec-bulk-output-slow-reader.json` is the #760 case.
- `"hold_s": N`: the command sleeps N seconds before it answers, so its own
  link to `dst` stays up the whole time, proven as `src` beside `src`'s daemon
  link (a `tunlion shell` left open). Its deadline is the exec bound plus N.
  `corpus/send-beside-held-client-link.json` is the 2026-11-29 dovm -> pop-os
  case: the owner's warm send rode the client's link, not the daemon's.

    {"at": 35.0, "op": "exec", "src": "bravo", "dst": "charlie", "oneshot": true}
    {"at": 35.0, "op": "exec", "src": "bravo", "dst": "alpha", "out_mib": 40, "stall_s": 15.0}
    {"at": 1.0, "op": "exec", "src": "bravo", "dst": "alpha", "oneshot": true, "hold_s": 100.0}

## Connected but unheard (O16)

O16-signaling-unheard, judged once every daemon says connected after heal:
a daemon's socket to the server must not sit in retransmit backoff 7 or more
(data unacknowledged for at least 25.4 s, since the timeout doubles from
200 ms) with data still queued, sampled twice 3 s apart. That is a daemon
that says connected while the server hears nothing it writes: #761, a
signaling write lost in an outage and still queued behind a retransmit timer
a minute out when the network came back. The exec after heal is no longer a
witness of it (it rides the peers' warm links), the socket is.

Two things reach it:

- `TUNLION_SIGNALING_SILENCE_MS=60000` in `RECOVERABLE_HOOKS`: the
  documented watchdog knob, slowed (probe after 60 s of silence, give up
  after 120 s). With the default 15 s watchdog the daemon abandons the
  socket 30 s into an outage, which hid the missing kernel bound; slower, the
  bound (`TCP_USER_TIMEOUT`) is all there is.
  `corpus/signaling-write-lost-in-outage-slow-watchdog.json` isolates alpha
  for 87 s with it.
- `random_suspend` draws a pair: `net.isolate` of a device and, 5 to 20 s into
  it, a `proc.freeze` of the same device that lasts until a few seconds after
  the network is back (the lid closes, Wi-Fi goes, the machine sleeps, it wakes
  on a working network), the shape of the original #761 finding. Drawn
  separately the two almost never line up. On today's daemon the watchdog
  mostly gives such a socket up the moment the process wakes.

## Op hooks

`RECOVERABLE_OP_HOOKS` are test hooks for the COMMANDS a device runs (a
schedule's `op_env`), drawn for the owner, the device that sends, and
validated by `hookcheck` like the daemon hooks.
`TUNLION_TEST_WARM_LINK_DIES_AT_FIRST_WRITE=1` makes a send's warm link die
between the send adopting it and its first write, once per command: #773's
race, whose window is microseconds. A send must drop that link and recover.
`corpus/send-warm-link-dies-at-first-write.json` is that case.

## Host load

`disk.slow` keeps a loop that writes 128 MiB, fsyncs it and pauses 0.5 s
(`dd ... conv=fsync`) on the filesystem of `target`'s config dir for the
fault's window, so every fsync a daemon does waits behind it. The disk is the
machine's: every device (and every world) shares it, `target` only says where
the load is written. It is skipped when the work dir is on tmpfs, where an
fsync costs nothing. It is what #768 (fsync'd state writes on the event loop,
O11) needed: that only reproduced with the worker's disk loaded by hand. Under
it main tripped O11 in the receive-completion handlers (MaybeComplete,
Control:file-end) until #802 moved that work off the loop;
`corpus/loop-pcstate-after-thaw-disk.json` is that case.

    {"at": 0.5, "dur": 150.0, "fault": "disk.slow", "target": "alpha"}

`host.lockchurn` (no target) runs four threads that flock and unlock their
own files (about 7000 times a second, 0.07 of a core) for the window: other
programs on the machine using file locks, so `/proc/locks` changes under
anyone who reads it. It bites a daemon that starts while it runs (a proc.kill
heal). `corpus/daemon-restart-under-lock-churn.json` is the #762 case (a
daemon that misread /proc/locks never served its control socket;
O3-unresponsive).

## Retiring a hand-written gate

Only when reverting that gate's original fix makes `replay` of the matching
corpus schedule go red. Until then both run.

## Unit checks (no root, no machine)

    python3 -I fuzz/chaos/chaos.py selftest
