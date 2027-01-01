# What tunlion is allowed to print, and how

Rules for anything a person reads. Written down because the UI layer is the
part most often finished last, by whoever is closest to the feature, and it is
where this project's recurring defect lives.

## The rule that matters most

**Only assert what the program has established at the moment it speaks.**

One week produced four bugs that were all this:

- #204 `! autostart installed; starting the receiver now failed` — the receiver
  had started. The liveness check read `/proc` and was constant-false on Windows.
- #205 `the always-on receiver is not running` — it was running. The control
  socket is a unix socket and the Windows stub returns None.
- #206 `mount-open-ack not received (timed out)` — the peer refused, instantly.
  The protocol has no denial message, so refusal and silence look identical.
- #207 `keep this window open until the other device claims it` — the window
  plays no part in the claim.

Four subsystems, one defect. Each line was written by someone who knew what was
true at that moment, and each reads as confident fact to a user who does not.

If the program cannot establish a claim, say the weaker true thing. "Could not
confirm a receiver on this platform" is worth more than a confident wrong
"the receiver is not running", because it sends the reader somewhere useful.
A denial with a reason beats a timeout. "We are still waiting" beats "it failed".

The test for a line: **what would have to be true for this sentence to be a
lie, and does the code rule that out?** If it does not rule it out, weaken the
sentence or strengthen the check.

## A true sentence can still be the bug

The rule above catches false statements. This one catches the harder case: a
statement that is **exactly true** and creates a false belief anyway. It passes
review, because review asks whether the sentence is true and it is.

The example is `revoke`, which printed:

```
revoked 'laptop'; it is denied on reconnect
```

Every word is accurate. It is also the whole of #235: a device that never
disconnects is never denied, so a held-open mount kept serving files created
after the revoke. The limitation was stated, precisely, in the success message
of the verb, and everyone who read it, including the person who later quoted it
as evidence the mitigation worked, read it as a guarantee.

Two names worth knowing, because the fix differs at each layer. **Paltering** is
the deception-literature term for a true statement chosen because the impression
it leaves is false; the finding that matters is that people who palter judge
themselves honest, because they check their sentence rather than the belief it
produced. **Vacuous truth** is the formal version: a property over an empty set
holds and asserts nothing.

### The question to ask, which is checkable

"Is this misleading?" is useless in review, because it requires the reviewer to
already know the answer. This is not:

> **A guarantee conditioned on an event is only as strong as your control over
> that event.** Any security statement of the form "X happens on E" must name who
> controls E. If the adversary does, the statement is vacuous at their
> discretion.

"Denied on reconnect" is universally quantified over reconnections and the
attacker decides whether any occur. "Will learn about it when it next connects"
has the same shape. So does any future "revoked everywhere" that depends on
delivery.

Where the honest sentence cannot be unconditional, state the bound you can
actually deliver. "Loses access within 10 minutes of hearing, or when its roster
expires" is worth more than "denied on reconnect", because the reader can act on
a number and cannot act on a condition they do not control.

### It is the same defect as an unfalsifiable test

`cli/src/main.rs` once asserted `is_tunlion_process(std::process::id())` where
the test binary is named `tunlion-<hash>`, so the input could not fail and the
check was never exercised (#224). **A test that cannot fail and a sentence that
cannot be false are the same defect in different materials.**

The red-before-green rule on the gate board catches the executable case. Nothing
automatic catches the prose case, which is why it is written down here.

## stdout and stderr are different audiences

**stdout is for machines.** JSON under `--json`, tokens, paths, anything a user
pipes into something else. Use `println!`. Never gate it on verbosity: a script
that gets less output under `-q` is broken.

**stderr is for humans**, and always through `ui::`. Never `eprintln!`.

**A reader that stops reading is not an error.** `tunlion status | head -2`
used to exit 101 with a Rust panic, because a print into a closed pipe panics.
`main` installs `ui::exit_quietly_on_broken_pipe`, so a print into a closed
pipe (stdout or stderr) ends the command quietly, nothing more printed, with
**the exit code the command had already decided on**, and 0 when it had not
decided one. A command whose answer is its exit code (`status`: 11 no
daemon, 6 not answering; `reach --until-direct`: 5; `devices --caps <unknown>`:
3) decides it BEFORE printing, with `ui::exit_code_on_closed_pipe(code)`, so
`tunlion status | head -1` exits 11 exactly as `tunlion status` does; it used
to exit 0 there and the answer a script needed was lost. We chose this over
dying by SIGPIPE (exit 141): 141 says only "the reader left", which under
`set -o pipefail` fails a pipeline whose `head` did its job, and still loses
the verdict. Only the print itself counts: a socket or child pipe that closes
under a command is still that command's failure.

**A closed pipe never turns undone work into success.** The rule above is
for verbs that only LOOK (`status`, `devices`, `logs`, `reach`, `doctor`,
`id`, `addr`, `requests`): when their reader stops, nothing is left undone.
An ACTION (`send`, `sync`, `exec`, `receive`, `add`, `join`, `up`, every
other verb) is different: `tunlion send f --to beta 2>&1 | head -1` exited 0
after 0.6 s with nothing delivered, because its second human line hit the
closed pipe and the hook above exited 0 in the middle of the transfer. The
rule per class:

- human lines (stderr, through `ui::`) never panic: a closed stderr is
  dropped silently and the command keeps working, so an action finishes the
  job and exits with its REAL result (0 delivered, 4 refused, 6 unreachable);
- an action whose bare print to a closed STDOUT still hits the hook exits
  141 (128 + SIGPIPE, what a shell reports for SIGPIPE) unless it already
  decided its code, never 0: under `set -o pipefail` that fails the
  pipeline, which is right, because the work was not confirmed done;
- `exec` writes the remote command's output itself: a closed local stdout
  ends it with 141, never "Error: Broken pipe" and 1;
- `logs` and `logs -f` stop quietly with 0 when their reader goes away.
- `exec`'s connect wait is a TRANSIENT stderr line, not a permanent one: it
  appears only on a live terminal, only after 300 ms (a warm or fast path
  prints nothing), and never under `-q`, `--json`, or a pipe. It is erased
  before the remote command's first byte, so a pipeline's stderr stays clean
  and the command's stdout is never touched.

Mixing them inside one screen is the specific bug to avoid. The invitation
screen currently prints its body with `eprintln!` and its footer with
`ui::say`, so under `-q` you get the footer and not the invitation.

## Levels

- `ui::critical` — must-see even under `-q`. Route label, relay banner, a path
  changing under the user, fatal errors. Use sparingly; everything cannot be critical.
- `ui::say` — the default. Normal useful narration. Suppressed by `-q`.
- `ui::debug` — internals a user may want on demand: resilience events, stalls,
  repairs, reconnects, upgrade probes, and diagnostics addressed to us rather
  than to them. Shown at `-v`.
- `ui::trace` — the noisy layer: ICE candidates, per-frame detail. Shown at
  `-vv`.

If a line is worth printing at all, it belongs at exactly one of these. Deciding
is part of writing the feature, not a finishing pass.

This list said `ui::trace` was the `-v` level until 2026-08-18, when someone
implementing #231 read the doc, wrote the fix to it, and found the code maps
`-v` to `ui::debug` and `-vv` to `ui::trace`. A doc that misstates a level sends
diagnostics one notch quieter or louder than intended and nothing catches it,
which is how internal telemetry ended up on the flagship receive path in the
first place.

## Styling

`ui::paint(Tone, s)` for colour, `ui::glyph_*()` for symbols. Both already
handle terminals that cannot render them, so never hardcode an escape or a
Unicode glyph. `ui::paint_when(color, ...)` where the caller knows colour is off.

Style goes *inside* a `ui::` call, never around a bare print. `ui::paint` inside
`eprintln!` gets the colour and loses the verbosity gate, which is the trap: it
looks like it went through the UI layer.

A mutation's result is one line: glyph, past-tense verb, name, then only the
facts that change what the reader does next (`closed 1 link`, `key refused for
21 days`, the next `tunlion up` start). An unconfirmed daemon is the one red
line, naming the restart and keeping the nonzero exit. The paragraph that
explains why the action is safe belongs in `--help`, not after every success.

**ASCII terminals get ASCII.** The terminal is Unicode only when the first
non-empty of LC_ALL, LC_CTYPE, LANG names UTF-8 AND `TERM` is not `dumb`. On
any other terminal every human line is passed through `ui::ascii_glyphs`
before it is written, so a glyph hardcoded at a call site anyway (`✓`, `⚡`,
`○`, `→`, `●`, `•`, `─`) still reaches it as ASCII (`ok`, `*`, `o`, `->`).
Only those glyphs are mapped: a file name's own non-ASCII letters are data.

**The daemon log has times and does not repeat itself.** From the moment
`up` starts serving, if its stderr is not a terminal (daemon.log, the
journal, a redirect), every line starts with an ISO-8601 UTC timestamp. A
status line the daemon repeats on every reconnect ("known device 'x'
appeared", "L3 peer ...") goes through `ui::say_folded`: a copy within 60 s
of its last printing is folded into a count carried by its next printing,
`(and N more like it in the last 60s)`. Folding is per call site on
purpose: a refusal, an error, or anything a person or a gate counts is one
line per event.

## Prose

Plain sentences that stop when they are done. No em dashes. Do not tell the user
what to feel about an outcome, and do not congratulate them.

Name the thing that has to happen next, in the words of the command that does
it. "start `tunlion up`" beats "ensure a receiver is available".

Never print an instruction naming a command that does not exist. Three did:
`tunlion nc` from the internal ProxyCommand call sites, and `tunlion proxy` and
`tunlion dial` from a printed hint (#202).

## Do not offer what cannot work

The launcher offered "Mount remote files" to a device whose ceiling was
`transfer`, which it had printed during join minutes earlier (#206). Either do
not offer it, or offer it and explain before opening a stream that will time out.

A menu entry is a promise. Removing one is also a change: after any removal,
diff the surface against the previous tag and account for every entry that
disappeared. #198 shipped because a removal audit checked that the new thing
worked, not that the old thing still existed.

## Prompts

`[y/N]` promises one keypress. Read one key when interactive on a TTY; Enter
takes the capitalised default; keep line reading for non-TTY stdin so scripts
are unaffected (#208).

Say what a pause is for. If the program is waiting on the user rather than on
the network, the prompt should say so.

## One shape per repeated result

A verb that prints a result more than once prints the SAME line every time, from
one formatter. `reach` renders every probe through `ping::probe_line`:

```
pong via relay(198.51.100.4:3478) 41 ms
pong via 203.0.113.7:41641 (direct-quic) 9 ms
```

`reach` prints it once, `reach --until-direct` once a second until the link is
direct. One formatter means one unit test for the shape, and it means a reader
who has seen the line once can read the loop.

Under `--json` the same probe is one envelope per line on stdout,
`{"ok","verb":"reach","data":{route,direct,rtt_ms,addr}}` — per verb, not a
global wrapper, and the exit code is what a script branches on (0 direct,
5 still on a relay at the timeout, 6 no link at all: the peer is offline).
A plain `reach --json` carries the same `ok`, `verb` and `data` keys next to
the flat fields older scripts read (`warm`, `route`, `established`,
`total_ms`, `failed_phase`), and `ok` is true only when the peer answered.

## Exit codes

Every verb ends in one of these. They are printed in `tunlion --help` (EXIT
CODES) and defined once, in `cli/src/exit_codes.rs` (`ExitKind`), which a unit
test holds to the help text.

| code | token (`error.code`) | means |
|---|---|---|
| 0 | | success |
| 1 | `error` | anything not classified below |
| 2 | `usage` | bad arguments or flags, or a missing local prerequisite (`mount` with no FUSE), or a local input `send` cannot use: missing, unreadable, not a regular file (a FIFO or device), or unreadable part way through; `doctor`: a damaged state file (the preflight still prints its full report, and `state_files.problems` under `--json`) |
| 3 | `unknown_device` | no such device, or not paired with this one |
| 4 | `denied` | refused by the peer, a capability or ceiling, or the system |
| 5 | `still_relayed` | `reach --until-direct`: the link is up but still on a relay |
| 6 | `unreachable` | the peer is offline, unreachable, or did not answer in time |
| 7 | `network` | the tunlion server cannot be reached (no internet, DNS) |
| 8 | `partial` | some files moved and some did not (`send`, `sync`). A `send` that got no delivery confirmation for ANY file is 6, not 8: the receiver is gone or stopped answering |
| 9 | `no_identity` | this device has no identity yet: `tunlion setup`, or `tunlion join <invitation>`; also a fleet send or dial whose own device key cannot be read (the message names the file) |
| 10 | | `up`: a daemon is already running with different settings; nothing was applied, and the message names the restart (`DAEMON_CONFLICT`) |
| 11 | | `status`: no daemon is running for this config directory (`STATUS_NOT_RUNNING`) |
| 12 | `local_resource` | a resource on THIS machine ran out: its disk or quota is full, it has no file descriptors or memory left (a full stdin spool, `add --out` onto a full disk). A receiver's full disk is 4 for the sender, the peer refusing, with `error.reason: "no_space"`, and 12 for `receive` itself |
| 13 | `tls_certificate` | the tunlion server answered, but its TLS certificate was not trusted here: a proxy that inspects TLS and re-signs with its own CA, or a missing CA. Set `SSL_CERT_FILE` (or `SSL_CERT_DIR`) to your CA bundle. Also a set `SSL_CERT_FILE` / `SSL_CERT_DIR` that loads no certificate |
| 14 | | the daemon (`up`) exited on its own because its event loop stalled for `LOOP_STALL_EXIT_SECS` (120 s): a wedged await it could not recover from. A service manager restarts it; otherwise `tunlion up` starts a fresh one (`DAEMON_LOOP_STALLED`) |
| 15 | | `up`: a daemon holds this config directory but does not answer its control socket, so it may be stalled; nothing was started or applied. `tunlion down` stops it (it forces the stop after a bounded wait). Distinct from 10, a daemon that answered with other settings (`DAEMON_NOT_RESPONDING`) |
| 16 | | `up` (foreground): a daemon already serves this config directory with the settings asked for; nothing was started. It names `tunlion status`, `tunlion down --yes` and `tunlion logs -f`. It used to follow that daemon's log until ctrl-c. `up --detach` over such a daemon is still 0 (`DAEMON_ALREADY_RUNNING`) |
| 126 | | `exec`: the remote command was found but cannot be executed there |
| 127 | | `exec`: the remote command is not on the remote daemon's PATH |
| 130 | `interrupted` | interrupted (SIGINT) |
| 141 | | this side's output was closed before an ACTION finished (`send ... \| head -1`); see "A closed pipe" |
| 143 | `interrupted` | terminated (SIGTERM) |

Rules that go with them:

- **Codes 3, 4 and 5 kept the meanings they already had** (`sync`,
  `devices --caps`, `reach --until-direct`), because gates assert them. `sync`
  moved its unreachable from 5 to 6 and its partial from 7 to 8, so one number
  means one thing across every verb.
- **`status` answers with its exit code.** 0 when the daemon serving this
  config directory answers; 11 when none is running; 6 (`unreachable`) when one
  runs but does not answer on its control socket in time (suspended, wedged).
  Both used to exit 0, so a script had to parse prose. `status --json` exits
  with the same code, and its `"ok"` is `code == 0` with an `error`
  (`not_running` / `unreachable`, the code, a message) when it is not; the
  data fields (`running`, `responding`, `suspended`, `proxy`, ...) are all
  still there. It used to say `"ok": true` with exit 0 for a down or frozen
  daemon. A closed pipe keeps the code (`status | head -1` exits 11 with no
  daemon), and `proxy` is reported only while the daemon answers. A daemon
  that answers on a device with no identity is 9 (`no_identity`), not 0: it
  can receive by code and nothing else, and every verb naming a device fails
  with 9 there. 11 and 6 win over 9.
- **`exec` passes the remote command's own status through.** A remote `exit 3`
  is a local 3; tunlion's own failures use the table, so for `exec` alone a
  low code is ambiguous. `1` is still the catch-all for anything unclassified,
  so a script that only tests `!= 0` is unaffected by any of this.
- **A command that only looks never creates an identity.** On a keyless
  device `id` answers `no identity yet; run ...` and exits 9 (`--json`:
  `"identity": null`). `status --json` and `doctor --json` report
  `"identity": null` and keep their own exit rules; `status` prints the same
  one-line hint. `devices` with no identity and nothing stored answers like
  `id` (exit 9, the failure envelope under `--json`); a keyless device that
  paired by code lists those devices, prints the hint, and exits 0. (Human
  output with nothing stored still shows the empty list on stdout.)
- **`setup` never replaces an identity.** On a device that holds the owner key,
  or a device certificate from joining someone else's identity, replacing it
  takes `tunlion down` then `tunlion reset`; `-y` is not consent to replace an
  identity. There is no `init`: a device's own key is created the first time a
  verb needs it (join, receive, up).
- **`identity` is always the owner fingerprint or null**, on every verb that
  reports it (`id`, `setup`, `status`, `doctor`). Whether this device holds the
  owner key or joined someone else's is a separate field, `role`: `"owner"`,
  `"joined-device"`, or null.
- **Every `--json` success carries `"ok": true`** (and `verb`), the mirror of
  the failure envelope, and `ok` is true exactly when the exit code is 0.
  `set --json` prints an array and stays one.
- **`devices --json` is the envelope, schema 2**:
  `{"ok":true,"verb":"devices","schema":2,"data":{"devices":[...]}}`. The rows
  are unchanged one level down. COMPATIBILITY: schema 1 (every release before
  this) printed the bare array; a script reading `.[]` reads
  `.data.devices[]` now, and one that must handle both can test
  `type == "array"`. Each row's `online` comes from the same rule the human
  list uses (the daemon holds a link to it and it answered a liveness ping just
  now): `true`/`false`, or `null` when no daemon answers and nothing can know.
  It used to be computed separately and said `false` beside a human row that
  said online.
- **Every verb's `--help` ends in EXIT CODES**, the codes that verb can
  return, generated from one table in `exit_codes.rs`
  (`verb_exit_codes`). A unit test cross-checks the table against every
  `ExitKind` the verb's source names, so a new error path cannot add a code
  its help does not list.
- **An interrupt under `--json` is a failure object too.** SIGINT (130) and
  SIGTERM (143), for every verb:
  `{"ok":false,"verb":"send","error":{"code":"interrupted","exit":130,"signal":"SIGINT","message":"interrupted (SIGINT) before it finished"}}`.
  It is printed once, and never after the verb already printed its answer.
- **`reach --json` with no warm link** reports the cold probe as what it is:
  `warm: false`, `link: "cold"`, `connect_ms` (the measured establish), and
  `data` filled from the path the probe link took (`route`, `direct`, `addr`,
  `connect_ms`). `data.rtt_ms` is null on a cold probe: an establish time is
  not a round trip. A probe that did not connect has `link: "none"`.
- **A refusal carries its typed reason in `--json`.** Each `send --json` file
  has `refusal`: null when delivered, else `{"reason","message"}` with the
  receiver's token (`no_space`, `name_too_long`, `read_only`, `permission`,
  `io`, `inbox_missing`, ...) or `declined` for a plain no, and its sentence
  ("receiver is out of disk space for a.bin (needs 2.9 MiB, has 980.0 KiB)").
  `error.message` names the refusals, and `error.reason` is the token when one
  kind of refusal failed the send. It said `"message": "failed (denied)"`.
- **`exec` exit codes.** The remote command's own status passes through. 127
  when the command is not on the remote daemon's PATH and 126 when it is there
  but cannot be executed: the codes a shell uses, produced locally from the
  remote daemon's refusal (it used to be 4, "denied"). 141 when this side's
  stdout was closed before the remote command finished (`exec ... | head -2`;
  it was 1 with "Error: Broken pipe"). Tunlion's own failures use the table, so
  a remote status equal to one of them is ambiguous; the stderr line says
  which.
- **`sync --json` is one document** like every other verb:
  `{"ok","verb":"sync","data":{"counts":{...},"bytes":{...},"files":[...],...}}`.
  `--json-lines` is the explicit NDJSON mode: one `{"ok":true,"verb":"sync","data":{"file","state","bytes"}}`
  record per file as it happens, then the summary (without `files`). The
  counters: `counts.total` is every local entry (regular files plus entries
  skipped while walking) and `sent + updated + same + skipped + failed`
  (`+ would_send + would_update` on a dry run) equals it; `deleted` and
  `would_delete` count REMOTE files and are outside `total`. `bytes.total` is
  the tree's size, `bytes.moved` what was sent and acknowledged (0 on a dry
  run, failed files excluded), `bytes.would_move` the dry run's answer. The
  schema-1 `moved`/`total` keys stay, and are bytes; the per-state counts also
  stay flat beside them.
- **`logs` is data**: the log lines go to stdout (`logs | grep`, `logs -n 100`,
  `logs -f`); "no log yet" and "detached" stay on stderr. `-n`/`--lines` is
  `--tail`.
- **`reach` confirms liveness.** A warm link is reported only after the peer
  answers a `reach-ping` on it (1.5 s, TUNLION_REACH_PING_MS); a peer stopped
  or killed keeps its link "alive" locally until QUIC's idle timeout, so with
  no answer reach falls through to the full probe and reports offline, exit 6.
- **`send` exit codes:** an unreadable local file is 2 (nothing contacted); a
  known device that never appears on the server is offline, 6, after 10 s
  (TUNLION_SEND_OFFLINE_SECS) instead of the whole `--timeout`; no peer within
  `--timeout` (default 60, TUNLION_SEND_TIMEOUT as the fallback, 0 = no limit)
  is 6; bytes sent but never acknowledged whole is 8.
- **Transfer history is structured on both ends.** `status --json` `recent` is
  a list of objects `{time, direction, peer, file, stored, bytes, sha256, ok}`
  (newest last, the file keeps 200); text mode renders one line each.
- **`ok` describes the outcome, not the invocation.** `reach` and `doctor` on
  an offline peer are `"ok": false` with exit 6; `doctor` with the tunlion
  server unreachable is `"ok": false` with exit 7.
- **Under `--json`, a failure is one JSON object on stdout**:
  `{"ok":false,"verb":"<verb>","error":{"code":"<token>","exit":<n>,"message":"<text>"}}`,
  plus `detail` with the raw error chain when it differs from the message.
  stderr still carries the human line, for a log.
- **A network failure is one plain line**, `Can't reach the tunlion server (no
  internet or DNS?). Run tunlion doctor for details.`; the raw error chain is
  shown under `-v`.
- **An untrusted server certificate is one plain line too**, exit 13, never
  the network's 7: `The tunlion server's TLS certificate was not trusted. A
  proxy that inspects TLS, or a missing CA? Set SSL_CERT_FILE to your CA
  bundle.` The signaling websocket, the HTTPS API and the TURN-over-TLS relay
  trust the same certificates: the OS trust store, plus `SSL_CERT_FILE` /
  `SSL_CERT_DIR` (on Linux these replace the default locations, as for
  OpenSSL; on macOS, Windows and Android they add to the store). When no
  trust store loads at all (`SSL_CERT_FILE` naming a missing or empty file),
  the line says that instead: `No CA certificates could be loaded, so no TLS
  server can be trusted. ...`, also exit 13. `doctor` reports
  `CERTIFICATE NOT TRUSTED` (or `NO TRUST STORE`) for its signaling check and exits 13;
  `doctor --json` has `signaling.tls_certificate_trusted: false`. A daemon
  waiting on such a server logs the same sentence instead of "waiting for
  network".
- **`send --json`** prints one result object: `ok`, `verb`, `peer`, `bytes`
  (total), `files` (each with `file`, `bytes`, `sha256`, `delivered`,
  `declined` (a person said no), `refused` (the receiver refused it for a
  reason of its own: disk full, bad name, ...)), `file` and `sha256` at the top when exactly one file was sent,
  and `error` on failure. `stored_name` (top level for one file, and per file)
  is the name the receiver stored it under, from an additive field on its
  delivery-ack; null from an older receiver. A send whose files were all
  declined exits 4; some delivered and some declined exits 8.
- **`send --json` prints progress event lines before the result object**,
  one JSON object per line (NDJSON) while the bytes stream:
  `{"bytes":524288,"event":"progress","file":"report.pdf","rate_bps":1048576,"total":2097152,"verb":"send"}`.
  `file` is the name offered to the receiver, `total` its size, `bytes` how
  many have left this side so far, `rate_bps` the current rate in bytes per
  second (smoothed, an estimate). They are throttled to at most 4 a second
  across the whole send, and each file ends with one line where `bytes`
  equals `total`, never throttled away (an empty file gets just that line).
  `bytes` is what was sent, not what the receiver verified: only the result
  object's `delivered` says a file landed. A file resumed after a dropped
  link counts from its resume offset, and a send that is refused or fails
  before any bytes move prints no progress lines. No event line has an `ok`
  key, and the result object is always the LAST line, with the same shape as
  before these events existed, so a script that reads the last line (or the
  one line with `ok`) is unchanged. An interrupt still ends with the
  interrupted result object.
- **`send --json` with a code starts with a code event**,
  `{"event":"code","verb":"send","code":"<words-NNNN>","expires_in_secs":600,"receive":"tunlion receive <code>"}`,
  printed the moment the code exists, then the progress events once the
  receiver claims it, then the result object when the send ends. A script
  reads the first line to hand the code on and the last line for the
  outcome; only the last has `ok`. A send to a device (`--to`) has no code
  event. A code send waits as long as it advertises: the
  code's lifetime (10 min), or `--timeout` when given, and "expires in" says
  that bound. It gave up after 60 s while saying 10 min.
- **An interrupted `send --json`** prints the same result object as every
  other send failure (`peer`, `bytes`, `files`), with `error.code`
  `interrupted`, `error.exit` 130 or 143 and `error.signal`.
- **`receive` ends with the receiver's own reason.** A one-shot receive that
  refused or declined every file ends as soon as nothing is in flight (it
  used to hold the line for the sender, then say "the sender is unreachable",
  exit 6): this machine's disk is full is 12 (`local_resource`, reason
  `no_space`); no tty to ask on and no `-y` is 2 (`usage`, reason `no_tty`);
  a person saying no, or a capability refusing the sender, is 4 (`denied`);
  another local storage failure (read-only folder, a name the filesystem
  refuses) is 2. Some files stored and some refused is 8.
- **`receive --json`** prints one result object, the `send` contract: `ok`
  (true exactly when the exit is 0), `verb: "receive"`, `dir`, `bytes` (what
  was stored), `files` (each with `file`, `bytes`, `sha256`, `received`,
  `stored_name`, `refusal`: null or `{"reason","message"}`, `carrier`: what
  carried the stored file's last byte, `"webrtc"` or the direct route label
  such as `"direct-quic"`, null for a refusal), and `error`
  `{code, exit, reason, message}` on failure. `--json` with `-o -` is refused
  (both write to stdout).
- **A corrupt state file is an error, never an empty store.** When
  `devices.json`, `revoked-keys.json`, `used-invitations.json`, `peerconf`
  or `config` does not parse, or exists but is empty (tunlion never
  writes an empty one, so an empty file is a truncation), every command (except `reset`, `down`, `restart`, `logs`,
  `config`, `completions`, `man`, `update`) exits 2 naming the file and the
  parse error, and no write replaces it. Every write first keeps the previous
  good file as `<name>.bak`, and the error names that copy when it exists. A
  corrupt or empty `devices.json` used to list no devices with exit 0. In
  `--json` the error's `code` is `corrupt_state` (exit 2).
- **`devices --json` rows carry `status`**, the human row's word for the same
  value: `"online"` (`online: true`), `"idle"` (`online: false`: no answering
  link right now), or null.
- **`restart` keeps the daemon's mode.** An installed service is restarted by
  its service manager, a `--detach` daemon by `down`'s stop and `up --detach`'s
  start with the flags it was running with, and an attached `tunlion up` is
  left running with a message that `restart` cannot start an attached daemon
  from here. It asks with `down`'s confirmation (`--yes`; without a terminal it
  is a usage error, exit 2). It waits on the new daemon's ready edge, not a
  timer, then prints `restarted and serving (pid N, version V)`, or exits
  nonzero with the reason. It does not support `--json`.
- **`up --detach` waits up to 10 s** for the daemon to report it is serving
  (the ready marker it writes beside systemd's READY=1, or its control
  socket). A daemon that exits during startup is reported with its last lines
  of output and a nonzero exit (7 when it said the network was the cause, 13
  for an untrusted server certificate). A
  daemon still waiting for the network is reported as started but not
  connected yet, exit 0: it keeps retrying, by design.
- **`up` does not exit when the tunlion server is unreachable.** The daemon
  retries with backoff (1, 2, 4, 8, 16, then every 30 s) and says once that it
  is waiting for the network.
- **`up.pid` holds the pid alone**, so `kill $(cat up.pid)` works. The
  executable the daemon started from is in `up.exe` beside it.

## Enforcing this

`cli/tests/surface_output.rs` holds a per-file budget of bare print macros and
fails when one grows. It is a ratchet, not a wall: 338 existing sites are
grandfathered, and the number may only go down. New user-facing output goes
through `ui::`.

To lower a budget, convert the calls and lower the number in the same commit.
Raising one needs a comment saying why, and "it was easier" is not a why.

The ratchet exists because documentation has not been enough. The surface rules
that would have prevented #198 and #202 were already written down. What caught
the dead verbs in the end was a test that reads the source.

## Nudges: an error should name the next command

> Status: proposed UX guidance. Not a normative CLI reference.

### The bug that started this

`tunlion add` in a script said:

    ✗ add is interactive (it needs consent on both ends). For automation,
      create a bounded invitation instead:
          tunlion add --for device

That suggested command fails with the same message. `--out` is required too, so
the error told you to run the thing that produced it. It was a hardcoded string
in `fleet_ui/pair_ui.rs`, never checked against the path it describes.

A suggested command is a CLAIM ABOUT BEHAVIOUR. This one was wrong and nothing
could have noticed, because no test reads error text.

### The principle

A refusal should answer "what do I do now" for the thing the operator was
evidently trying, not restate the rule they broke.

Three properties, in order of how much they cost when missing:

1. **Every suggested command must run.** Otherwise the error is worse than
   silence: it spends the reader's trust and their next minute.
2. **The suggestion is relative to the attempt.** Someone who typed
   `add laptop` already said who; do not re-explain `--for`, name the one piece
   they missed. Someone who typed bare `add` has not chosen yet, so enumerate.
3. **Name the other end.** An invitation whose reader does not know that
   `tunlion join <file>` claims it is not a working instruction. Half a
   ceremony is not guidance.

The third matters most for AGENTS, which cannot infer the claim side from
context the way a person browsing `--help` might.

### Prior art worth stealing

**rustc / clippy** is the richest model. A diagnostic is structured, not a
string: primary message, spans, `note:`, `help:`, and suggestions that each
carry an APPLICABILITY (`MachineApplicable`, `MaybeIncorrect`,
`HasPlaceholders`). That is what lets `cargo fix` apply them and
`--error-format=json` emit `suggested_replacement` for tooling. The
machine-readable half is exactly the agent case.

Crucially rustc's UI tests capture the FULL diagnostic including every `help:`,
so a suggestion that stopped working shows up as a test diff. Our bug is
structurally impossible there.

**git** has an explicit advice subsystem: `advice.*` config keys, each hint
individually silenceable (`advice.detachedHead`, `advice.pushNonFastForward`).
The insight is that nudges need an off switch or experts learn to ignore all
output, which costs you the messages that matter.

**Rust crates**: `miette` (diagnostic errors with help text, related
diagnostics, severity, source snippets) is the closest drop-in; `ariadne` is a
similar renderer. `clap` already does did-you-mean for typo'd flags via strsim,
but nothing attempt-relative.

**Elsewhere**: `oclif` errors carry a literal `suggestions: string[]`.
`kubectl`, `npm` and `deno` do similarity-based command suggestions.
`clig.dev` (Command Line Interface Guidelines) is the design-side reference and
says errors should suggest next steps, without giving you code.

### What this repo should do

Not adopt a framework yet. The cheap, specific fix is a small internal type so
suggestions stop being ad-hoc strings:

    Nudge { what_failed, options: Vec<(intent, command)>, next_step }

Then one test asserts every `command` in every Nudge parses as valid argv. That
kills the whole class, and the pattern already exists here:
`printed_hints_name_verbs_that_exist` does exactly this for the first-screen
menu. It just does not cover error text, which is where the bug was.

If richer output is wanted later (spans, JSON for agents), `miette` is the
adoption path and rustc's applicability levels are the model to copy.

NOTE: crate APIs move; check current `miette` docs before adopting.
