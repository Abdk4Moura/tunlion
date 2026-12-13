# Symptom patches audit, December 2026

Scope: every pull request merged from #1100 to #1230 (99), plus the open fix
pull requests #1221, #1222, #1224, #1226, #1227, #1231, #1232, #1233 and #1234
(9). Each diff was read, not only its title. Line numbers are on main at
5873c0975.

The link liveness redesign (one liveness state owned by the link manager,
read by every consumer) is specified in #1235 (`docs/design-link-liveness.md`)
and is not audited again here. #1234 (redial after 20 s of peer silence) is
the patch it replaces.

## Rules used

- **Root cause:** the change removes the mechanism that produced the bug.
- **Symptom patch:** the change adds a retry, a sleep or a spacing; raises a
  timeout, budget or cap; special-cases one input; guards one call site of a
  problem that exists at several; adds a fallback; or makes a test tolerate
  the behaviour.
- **Tuning:** a number that really is a policy choice, or a retry at a
  boundary the project does not own (a package mirror).
- **Not a fix:** features, docs, CI plumbing, diagnostics, new guards.

## Totals

| | count |
|---|---|
| pull requests reviewed | 108 |
| fixes among them | 57 |
| root cause | 26 |
| symptom patch | 21 |
| tuning | 10 |
| not a fix (feature, docs, CI plumbing, diagnostics) | 51 |

## Every fix, classified

| PR | verdict | why | class |
|---|---|---|---|
| #1100 | root cause | one prerelease rule for the CLI channels | E |
| #1106 | symptom | fixed one copy of the prerelease predicate; the desktop copy is still wrong (see E) | E |
| #1115 | root cause | a zombie counts as gone; the check is now correct | |
| #1128 | root cause | the wrong-code arm now asserts the refusal itself, product unchanged | |
| #1131 | root cause | Chromium install measured outside the gate's bound | |
| #1132 | root cause | lockdown answers correlated by id, success only from a verified field | D (done right) |
| #1143 | root cause | one store open per listing, engine work cached | |
| #1144 | symptom | a "sid in use" close falls back cold; the cause (both ends in one sid role) stays | E |
| #1159 | root cause | config lock in every test, with a panic guard | |
| #1160 | tuning | warm pool drain margin 8 to 30 min | |
| #1164 | symptom | own-key check widened at the fleet-hello site only; #1233 is the same defect at the LAN dial | C |
| #1165 | tuning | per-test hang limit in the warm pool | |
| #1171 | root cause | lockdown wake-up per test thread | |
| #1176 | tuning | desktop installed-size cap raised (owner's raise-now rule) | H |
| #1178 | symptom | prompt names: a longer denylist of quote look-alikes and blanks | G |
| #1179 | root cause | a key-joined Core no longer mints an identity | |
| #1180 | root cause | trust rule for another owner's hello on a vouched link | |
| #1182 | tuning | apt retries at the package mirror | |
| #1183 | symptom | PAC test readiness deadline 2 s to 30 s | H |
| #1188 | symptom | 250 ms slack on a hold measured from two log timestamps | H |
| #1193 | tuning | Playwright system packages through the apt retry | |
| #1195 | symptom | gate-count table made a floor; a dropped gate plus an added gate is no longer caught | H |
| #1199 | tuning | scheduled main runs every two hours because the heavy pool is oversubscribed | H |
| #1200 | symptom | a priority lane routes around a store-lane job that blocked for about 5 minutes; which job blocked is still unknown | A, B |
| #1201 | symptom | PAC test retries on fresh ports after `free_port()` races | H |
| #1202 | symptom | forward gate retries the next fixed port in the ephemeral range | H |
| #1207 | symptom | desktop regex shortens 64-hex runs on the Fleet line | F |
| #1208 | symptom | the same regex at two more sites (toasts, status line) | F |
| #1209 | symptom | bounded waits on a synchronous flock taken on the event loop; the lock is still taken there | A |
| #1210 | root cause | store open no longer holds `access.lock` while it verifies | A (done right) |
| #1211 | symptom | live rechecks moved to blocking threads so #1209's bounded wait does not hold workers | A |
| #1213 | symptom | exec client polls every 250 ms for 3 s while a link under 20 s old has not proven its key | B |
| #1214 | symptom | `/proc/locks` read 8 times, 2 ms apart; the PR says it reduces, not removes, the false "free" | H |
| #1215 | tuning | release build timeout 10 to 20 min on an oversubscribed slot | H |
| #1216 | tuning | establishment-proof timeout 10 to 20 min on the same slot | H |
| #1218 | root cause | the number check no longer matches inside hex ids | |
| #1219 | root cause | a passing gate removes its temp dir | |
| #1228 | tuning | desktop size caps raised again, with headroom | H |
| #1229 | symptom | a test retries exit 15 for a minute because the daemon's ready edge precedes its loop answering | B |
| #1230 | symptom | an error after the deadline is relabelled a timeout by reading the clock; every other inner error is still called a refusal | D |
| #1175, #1173, #1189, #1168, #1192, #1163, #1186, #1181 | root cause | build break, registry entry, wording, desktop state and approval-path bugs fixed where they arise | |
| #1221 (open) | tuning | `DECISION_WAIT` 3 s to 1 s on top of #1209; keeps the busy refusal | A |
| #1222 (open) | root cause | the CLI says pending changes in words (`sentence`) | F (done right) |
| #1224 (open) | root cause | long names elide in the chip | |
| #1226 (open) | symptom | desktop regex threshold 64 to 16 hex digits | F |
| #1227 (open) | root cause | a key member shown by its announced name | F |
| #1231 (open) | root cause | Android never opens files it may not read | |
| #1232 (open) | root cause | a sibling link listed under its proven name | F |
| #1233 (open) | symptom | self-dial filtered in `LanService::dial` only | C |
| #1234 (open) | symptom | redial after 20 s of silence; replaced by #1235 | (liveness) |

Not a fix (51): #1104, #1107, #1112, #1114, #1116, #1120, #1123, #1125, #1127,
#1129, #1136, #1137, #1138, #1139, #1145, #1146, #1147, #1148, #1149, #1150,
#1151, #1153, #1154, #1155, #1156, #1157, #1158, #1161, #1166, #1167, #1169,
#1170, #1172, #1174, #1177, #1184, #1185, #1187, #1190, #1191, #1194, #1197,
#1198, #1203, #1204, #1206, #1212, #1217, #1220, #1223, #1225.

Two of these are diagnostics added after a failure nobody could explain
(#1212 names the store-lane job; #1217 makes a flaky test explain itself).
They are right to have, and each marks an open root cause: the 5-minute store
lane block (#1200) and the session ticker flake.

## Defect classes, ranked by risk

### A. The access store is read under a synchronous file lock on async paths

Memory classes: tunlion-access-lock-loop-stall; shared mutable state read
synchronously on async paths.

**Still locked on hot paths: yes.** Every admission (exec, shell, stream,
route) and every live recheck reaches `SharedAccessStore::with_store_within`,
which takes the in-process cache mutex and then `access.lock` (a blocking
`flock`) and runs `reload_incremental`:

- `crates/filament-peerloop/src/access_gate.rs:821` (`routes_via`), `:878`
  (`decide_or_busy`, behind `decide_for` and `decide_for_recheck`), `:1248`
  (`grant_here`);
- `crates/filament-peerloop/src/access.rs:404` (`agreement_veto`);
- `crates/filament-peerloop/src/recv/dispatch/phases/ctl.rs:325`;
- the wait itself: `access_store.rs:2837` (`DECISION_WAIT` = 3 s on main),
  `access_store.rs:3306` (`with_store_within`), and the per-thread
  `LOCK_DEADLINE` that `AccessLock::acquire` honours.

The patches bound the wait (#1209), move rechecks to blocking threads
(#1211), and shorten the bound (#1221). The waits are bounded, but the
mechanism is unchanged: a decision on the event loop still takes a
cross-process lock. When another process holds `access.lock` for longer than
the bound, the result is a refusal (exit 4) that the access rules did not
make. The desktop app polls `devices --json` and `requests --json` every
second, so another process is often holding it. #1210 is the real fix for
the long holds, and the reason #1221 can drop the bound to 1 s.

The codebase already has the pattern that removes this:
`CutSnapshot`, `privileged`, `held_hashes` and `mesh_members` are published
off the loop and read lock-free (`access_store.rs:3112` `mesh_vouches_now`,
`:3257` `refresh_cut_snapshot`). #1180's hello handler reads only that
snapshot, and a source scan enforces it.

**Structural fix.** One owner of the store, and one published decision
snapshot. The store lane (the only writer, already off the loop) rebuilds an
immutable `Arc<DecisionSnapshot>` (the engine plus local state at revision N)
after its own writes and when the log's generation or length changes on disk
(another process wrote). Every decision and recheck is a pure function of the
current snapshot. Nothing outside the store module takes `access.lock` or the
cache mutex.

Deleted when it lands: `with_store_within`, `DeadlineScope` and
`LOCK_DEADLINE`, `DECISION_WAIT`, `StoreBusy` and `is_busy`, the `None` arm of
`decide_for_recheck`, `withdrawn_off_thread` (both kinds), and the busy
refusal.

The guard list in `access_lock_guard_tests.rs` becomes one rule: no
`with_store` outside the store owner. #1200's priority lane can also go for
cuts, since a cut reaches the snapshot when the lane that writes it runs.

A cut written by a CLI process is seen once the lock is released and the
snapshot is rebuilt. That is the same freshness a recheck has today.

**Verify by:**
- a source-scan guard: no `with_store`, `AccessLock` or `reload_incremental`
  is reachable outside the store-owner module;
- a failing-first test: change `access-lock-hold-gates.sh` so that, while
  `access.lock` is held for 40 s, a granted exec runs and a cut device is
  refused. Main today refuses both after `DECISION_WAIT`.

**User-visible risk if left:**
- spurious "not allowed" on exec and shell while any CLI command or the
  desktop poll holds the lock past the bound;
- up to 1 to 3 s of event-loop hold per admission, which is the mechanism
  behind the 37 s stall and the dropped links;
- the 5-minute store-lane block (#1200) is still unexplained. A store-lane
  job waits for `access.lock` with no bound, by design (#1209), so a holder
  that never lets go stalls the lane.

**Size:** M. **Before launch: yes.**

### B. Link and daemon readiness is inferred from timing instead of signalled

New class: readiness is inferred from timing instead of signalled.

Evidence:
- **A proven key waits for a durable write.** In
  `recv/dispatch/handlers/control_identity.rs:158-190` the identity proof is
  verified on the loop, but "the link is marked proven ... only when the write
  is done". A link is therefore unproven for as long as the store lane takes:
  2 s median, 30 to 93 s tails, about 300 s once (#1200).
- **#1213** answers that window with a guess. `conn.rs:1161`
  `PROOF_IN_FLIGHT` (20 s) treats a young unproven link as "proving", and
  `cli/src/exec_warm.rs:114` `PROVING_WAIT` makes the client ask again every
  250 ms for 3 s. A proof that takes 3.1 s still fails with exit 6.
- **#1200** routes around the slow lane instead of removing the gate.
- **#1229.** `up --detach` reports ready on the ready marker or on the control
  socket being present (`cli/src/status_cmd.rs:1341-1352`). Neither means the
  loop answers requests. On `NotReadyYet` after 10 s it still exits 0.
  - The second `up` then waits `UP_RESPONSE_WAIT` (`up_logs.rs:597`) and
    exits 15.
  - The test now retries exit 15 for a minute. A script that runs
    `up --detach` and then `exec` has the same race and no retry.
- The Windows install path polls `daemon_alive()` 40 times, 250 ms apart
  (`up_logs.rs:283-290`).

**Structural fix.** Readiness is an event that waiters await, never an age
or a poll.
1. In the link manager (the same owner #1235 gives liveness), "proven" is a
   state transition, set when the proof verifies. The durable record follows
   and does not gate it. A warm request that names a key registers a waiter
   on that transition, bounded by the request's own deadline, in the daemon
   and off the loop.
   - Deleted: `PROOF_IN_FLIGHT`, `proof_in_flight`, `WARM_MISS_PROVING`,
     `PROVING_WAIT` and the client retry loop, and the priority lane for
     proofs.
2. The daemon has one ready edge: its loop has answered a control request.
   The ready marker and sd_notify `READY=1` are written from that point, and
   `up --detach` waits for it.
   - Deleted: the retry in `up_already_running_tests.rs` and the
     `daemon_alive()` poll.

**Verify by:**
- (1) a failing-first test: with the store lane held, a verified proof makes
  `exec <key>` succeed at once. Main today returns exit 6 after 3 s. Then add
  the Proving to Proven transition to the #1235 liveness model so a model
  check covers it.
- (2) a failing-first test: `up --detach` followed immediately by `up`
  returns 16 every time on one starved core, with no retry.

**User-visible risk if left:**
- `exec` to a key-joined device fails with "the daemon holds none now" after
  every network change whose proof takes more than 3 s;
- scripts that chain `up --detach` race the daemon.

**Size:** M (1 is S on top of #1235, 2 is S). **Before launch: yes**, with
#1235.

### C. A device can reach itself as a peer; the check covers one path

Memory class: decision-on-a-narrow-view.

Evidence:
- **#1164.** The own-key check on a fleet hello compared against the overlay
  key only, so it compared against nothing without `mesh`. It now also checks
  the certificate key, at that one site
  (`crates/filament-peerloop/src/recv/fleet_bind.rs:182`).
- **#1233 (open).** A remembered LAN address that this device also has (a
  bridge gateway on both machines) dials our own listener. The pair secret is
  symmetric, so the connection authenticates as the peer. Requests meant for
  the peer come back to this device, and the self-link replaces the real one.
  The fix filters addresses in `LanService::dial` only.
  - Direct QUIC candidates, relay and signaling-offered addresses are not
    covered by that filter.

Authentication with a shared pair secret proves "one of the two holders". It
does not prove "the other holder". Every check that relies on it to identify
the far end is narrower than the decision it supports.

**Structural fix.** The link handshake carries a per-process instance nonce,
and the link manager refuses, before admission and for every transport, any
link whose far nonce or proven device key equals ours.
- Deleted: the own-listener filter in `LanService::dial` and the special
  path in `is_own_hello`.

**Verify by:**
- a failing-first test per transport that dials this daemon's own listener
  and expects a refusal;
- a source scan that every accept path goes through the one check.

**User-visible risk if left:** a command meant for another device runs on
this one, and that device is shown online when it is not. This is a
correctness and a security problem.

**Size:** S. **Before launch: yes.**

### D. An outcome is inferred by elimination instead of stated

Memory classes: reply-gated-on-accept (filament-establishment-stall-rootcause);
trust model rule "refusal is not silence".

Evidence:
- **#1230.** `join_candidate` (`cli/src/lan_pair.rs:811-829`) maps every
  inner ceremony error to `CANDIDATE_REFUSED`, which prints "rejected the
  code; check it and try again". The fix reads the clock: an error after the
  deadline becomes a timeout. A reset, an I/O error or a protocol error
  before the deadline still tells the person their code was rejected.
- **#1144.** A close reason string (`SID_IN_USE`, `l2/mux.rs:59`) is compared
  in three places (`l2/warm.rs:173`, `:301`, `l2/warm_exec.rs:704`) to
  re-label one refusal as "unavailable".

#1132 shows the right shape: success only from a correlated, verified field.

**Structural fix.** Ceremony and open results are typed enums.
- `Refused` can be built only from the peer's explicit refusal frame.
  Deadline, transport and protocol failures are their own variants.
- Close reasons on the wire are codes, not strings.
- Deleted: the clock check in `join_candidate` and the `SID_IN_USE` string
  comparisons.

**Verify by:** a failing-first test where a candidate resets the connection
mid-ceremony and the join must not print "rejected the code". Main prints it.

**User-visible risk if left:** a person is told their code is wrong when the
network failed, and retypes a correct code.

**Size:** S. **Before launch:** optional. Recommended, because the cost is
small.

### E. Both ends, or several copies, compute the same input separately

Memory class: cross-impl-comparison-invariant.

Evidence:
- **L2 sid halves (#1133 open, #1144).** Each end picks its half from a role
  ("the answerer") that depends on random daemon uids, and links "whose two
  ends took the same role" exist. #1133 accepts opens in our own half so as
  not to break them. #1144 falls back cold on the resulting "sid in use".
  The PR's own notes say that on such links a delayed duplicate pty-open can
  reattach, and a stale close can end a later stream (`l2/mux.rs:202`,
  `:522`).
- **The prerelease predicate is copied into five workflows.** #1100 and #1106
  fixed the CLI copies after a stable tag was skipped.
  `.github/workflows/desktop-release.yml:205` still tests
  `[[ "$TAG" == *-* ]]` on the whole `desktop-v...` tag, so every desktop
  release will be marked a prerelease. No desktop release exists yet, so the
  first one will show it.

**Structural fix.**
- **Sid halves.** Derive the half from one value both ends see identically
  and that differs by construction, for example the order of the two proven
  device keys, or the transport's negotiated client and server role. Refuse
  an open in the wrong half as a protocol error.
  - Deleted: `note_inbound_sid`, `our_half_sid_opens`, and the
    `SID_IN_USE` fallbacks.
- **Releases.** One script, `scripts/release-channel.sh TAG`, prints
  `stable` or `prerelease`, and every workflow and installer calls it.

**Verify by:**
- a model check of the role function: both ends always get opposite halves
  over every uid order and crossed open;
- a source scan: no workflow pattern-matches a tag for a hyphen itself.

**User-visible risk if left:**
- rare reattach of a stale pty, and a stream closed by a stale frame;
- the desktop release is labelled a prerelease.

**Size:** sid halves M; release script S. **Before launch:** the release
script, yes. Sid halves can follow unless #1133 is landing anyway.

### F. Device identity crosses the CLI boundary as free text

New class.

Evidence: raw keys reached the screen and were cleaned site by site:
- #1207: the desktop regex for 64-hex runs on the Fleet line;
- #1208: the same regex in toasts and the status line;
- #1226: the threshold lowered to 16 hex digits;
- #1222: a `sentence` field added;
- #1227: an announced name for key members;
- #1232: sibling links named by their proven name.

The guards disagree on what a key looks like: #1226 uses 16 or more hex
digits (`desktop/common/src/lib.rs:37` `plain_keys`), #1197 uses 40 or more,
and #1177 uses "a long hex run". The core of the problem is that
`describe_object` writes whole keys into sentences, and several name sources
(trusted link, sibling, key member, said name) are resolved in different
places.

**Structural fix.** One resolver in the CLI turns a device key into a
`DeviceRef { label, short_key, key }`. Every `--json` field that names a
device carries that object, and no prose field contains a key. The desktop
draws `label` and never formats a key.
- Deleted: `plain_keys` and its callers, the summary fallback in #1222, and
  the differing hex-run thresholds.

**Verify by:** a contract test on the recorded real-CLI fixtures (#1225,
#1226). No string field except `key` matches 16 or more hex digits.

**User-visible risk if left:** a raw key or a key name shown as a device name
in a path nobody has rendered yet. The risk is cosmetic and confusing, not
unsafe.

**Size:** M. **Before launch:** can follow. The regex holds the line.

### G. Names shown in approval prompts are cleaned by denylist

New class.

Evidence: #1178 extends `is_quote_like` and the blank-mark list
(`cli/src/access_target.rs:187`, `:194` `prompt_name`) one code point at a
time, and marks itself "security surface". A name chosen by the joining
device is shown inside the owner's approval prompt. Each new look-alike
needs a new release.

**Structural fix.** An allowlist: keep letters, digits and spaces, plus a
short list of plain punctuation, and replace everything else with one visible
mark. Show the short key beside any name that changed in cleaning.
- Deleted: `is_quote_like` and the blank list.

**Verify by:** a property test. No cleaned name contains a character outside
the allowlist, over all of Unicode's assigned code points.

**User-visible risk if left:** a joining device can shape the owner's
approval line with a look-alike that is not on the list yet.

**Size:** S. **Before launch: yes.**

### H. Tests and CI tolerate the behaviour instead of signalling it

New class: CI capacity and test readiness hidden by raised bounds.

Evidence:
- **Readiness by deadline or port guessing:**
  - #1183: a 30 s deadline;
  - #1201: `free_port()` binds and releases a port, then retries
    (`cli/tests/cli_integration/proxy_http_pac_tests.rs:74`);
  - #1202: fixed ports in the ephemeral range, with retries.
- **Measurements taken from two log timestamps, given slack:** #1188.
- **The gate-count table made a floor:** #1195.
- **`/proc/locks` read repeatedly in the hope of a consistent view:** #1214
  (`cli/src/platform/locks.rs:176-240`), used by `down` and shell support
  (`daemon_stop.rs:372`, `:421`, `shell_support.rs:53`) to decide whether a
  daemon holds the lock.
- **Bounds raised to fit an oversubscribed heavy slot:**
  - #1215 and #1216: timeouts raised to 20 min;
  - #1199: scheduled runs halved, at a load average above 30 on 20 threads;
  - #1176 and #1228: size caps raised twice in one week.

**Structural fix**, in four parts:
1. **Fixtures bind port 0 and read the bound port** from the process's own
   banner, which already prints it.
   - Deleted: `free_port()` and the port retry loops.
2. **The product logs the measured hold** (`held_ms`) in the cutover line.
   - Deleted: the slack and the two-timestamp arithmetic.
3. **Each gate declares itself by name, and the suite checks that set.**
   - Deleted: the count table.
4. **Each job on a heavy slot gets a CPU reservation** (cgroup quota, jobs per
   slot at most cores divided by its need). Each timeout is set from a
   recorded p95 duration, with an alarm when a job's p95 grows.
   - Deleted: the ad hoc timeout raises.

For #1214, `down` and the shell should ask the daemon over its control socket
(the ready edge in B). `/proc/locks` stays for naming a stuck holder only.

**Verify by:**
- failing-first: the PAC test with a port pre-bound by another process
  passes with no retry;
- a source scan: no `free_port` and no fixed port in 32768 to 60999 in gate
  scripts;
- the timeout alarm itself, checked by feeding it a run history with a
  regressed job.

**User-visible risk if left:** low directly. Red runs that pass on rerun
teach everyone to rerun. Real regressions (a model check that grows, a binary
that grows) then hide inside raised bounds.

**Size:** M overall, made of S pieces. **Before launch:** no, except the
ready edge, which is in B.

## What the classes have in common

Most of the 21 symptom patches answer "it was slow" or "it was not there yet"
with a bound, a retry or a slack. Underneath each one, either a shared
resource is taken synchronously by a path that must not wait (A), or a state
that has a definite moment of becoming true is not published as an event (B,
H). The narrow-view and comparison classes (C, E) explain most of the rest.

## Recommended before Tue 15 Dec

In order:
1. **A**, the published decision snapshot (M).
2. **B**, proven as a link-manager transition plus one daemon ready edge,
   built with #1235 (M).
3. **C**, refuse a self-link in the link manager for every transport (S).
4. **G**, an allowlist for prompt names (S).
5. **E**, the release-channel script only (S). This also fixes the desktop
   prerelease label.

After launch: D (S, cheap if there is room), F (M), the sid halves in E (M),
and H.
