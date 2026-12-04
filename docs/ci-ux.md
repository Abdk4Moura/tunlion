# tunlion for CI: the contract, and where the UX hurts

Status: first pass, 2026-10-17. This describes the CI caller, not the human one.
It exists because `.github/workflows/ci-dogfood.yml` runs the whole pipeline
through tunlion and the friction showed up in the order below.

## The shape

A CI box is a temporary machine with no account, no SSH, and an outbound network
only. It joins the mesh with a bounded invitation, receives a job, runs it, sends
the artifacts back, and dies.

```
# owner, once per pool
tunlion add --for runner --reuse 20 --expires 30m --out pool.inv

# the box
tunlion join pool.inv --name ci-<run>
tunlion up --detach --dir "$WORK"        # receives into $WORK, stays connected
# wait for the job payload to land in $WORK
# run the declared command
# send the bundle back
tunlion send bundle.tar --to <owner-device> --timeout 600 --json
tunlion down -y
```

That works today. The rest of this file is what it costs.

## What a CI caller needs from the CLI

1. **No prompts, ever.** Everything must work at a non-TTY. Mostly true:
   `--no-interactive`, `-y` where confirmation is needed, `--json` on the verbs
   that carry it.
   For credential creation, the target kind is required intent: interactive
   `add` guides the user and visibly preselects safe defaults; Enter accepts
   them. In a script, missing intent fails with a copyable command. Optional
   policy settings keep their safe defaults (runner: one use, one hour, transfer
   only) instead of making automation restate them.
2. **Bounded waits.** A job that hangs burns the whole workflow. `send` has
   `--timeout`; `receive` and `up` do not, so a CI script has to wrap them in
   `timeout(1)`. That is the single most annoying gap.
3. **A verifiable result.** The caller needs to know the bytes arrived intact.
   There is no `--expect-sha256` and no manifest, so every caller reimplements
   hashing and comparison.
4. **One job, then exit.** `receive` is one-shot by default (good), but there is
   no "wait for one payload from this sender, for at most N seconds, and tell me
   what arrived".
5. **A way to wait for a peer.** The owner cannot say "block until the runner
   joins". It polls `tunlion devices --json`. That is a loop in every script.
6. **Cleanup.** A box joined with a runner invitation is an ephemeral device:
   the owner lists it under EPHEMERAL (never on its other devices), its access
   ends at its lease (`TUNLION_LEASE=120m` on the box, default 6h, never past
   the invitation), and the owner removes its record when it departs (`down`
   on the box says goodbye first) or after 15 minutes without a live link. A
   box joined with a `--for device` invitation is a permanent fleet member
   instead, and leaves a record the owner must forget. A pool
   invitation can now be retired in one step: `tunlion devices` lists it with
   its uses left, and `tunlion add --withdraw <name> -y` makes the file
   unclaimable at once (the boxes that already joined are unaffected; cut each
   off with `tunlion demote <box> --to cut -y`).
7. **Error text for machines.** The exit-code table in
   `cli/skills/tunlion/SKILL.md` is good. What is missing is an exit code for
   "nobody arrived before the deadline" distinct from "the peer went away".

## What the dogfood run actually does

`ci-dogfood.yml` is dispatched by `scripts/ci-dogfood.sh`. The box joins with
the standing `TUNLION_CI_AUTH_KEY` auth key into the group `ci`. The script
dispatches, waits until the device answers (`reach`, not `devices --json`), and sends a
payload tarball. The box joins, runs `up --detach --dir`, waits for the payload,
executes `job.json`'s declared `cmd`, bundles the outputs with their hashes, and
sends one bundle back. The owner verifies `sha256sum -c` and prints the build
info.

The box no longer checks out this repo or builds tunlion. It downloads the
binary from the last green `publish-edge` run and verifies its sha256, so the
only inputs are a key and a payload. `publish-edge.yml` builds once per main
change under the narrow `cli/**`, `crates/**` paths.

The point is not that a CI box can build; it is that the transport, the admission,
the execution and the return trip are all tunlion's, and the result is checkable
on both ends.

## The fix list, in order

1. DONE: `receive --timeout <secs>` exits 6 (`unreachable`) with "nothing
   arrived within Ns" when no sender has offered anything by the deadline.
   `--timeout 0` waits without limit; it conflicts with `--keep-open`. This
   removes the `timeout(1)` wrapper from every caller.
2. DONE: a key can be presented the way Tailscale presents one, without argv:
   `TUNLION_AUTH_KEY=... tunlion join` (or `tunlion up`, which joins first when
   it has no identity). `--auth-key-file -` reads stdin. No file has to be
   written by the job.
3. IMPLEMENTED: `receive --expect-sha256 <hex>` refuses an offer unless its
   whole-file digest matches; accepted bytes are still verified against that
   digest before completion is acknowledged. Older senders without a whole-file
   digest are refused rather than treated as verified. Removes hand-rolled
   verification for a pinned artifact.
4. `up` has no `--json`. A CI box starts the daemon and then has to poll
   `status --json` to learn whether it came up, because `up --json` is refused as
   unimplemented (exit 2). Either give `up` a machine-readable result or make
   `up --detach` print the daemon pid and state.
5. `tunlion wait <device> --timeout <secs>`: block until a named device answers.
   Today a caller polls `devices --json` and reads `online`, which is NOT
   sendability: a connected daemon that is not mid-transfer reports
   `online: false` and `status: idle`, while `reach` succeeds. That trap cost the
   first single-command dogfood a 15-minute timeout on a box that had been up
   for five minutes (`lastSeen` 11:37:23, daemon stopped 11:37:27). One verb
   should answer "can I send to it yet", so no caller has to learn the
   difference between online, idle and reachable.
6. `receive --json` should end with one object naming every file it wrote and its
   sha256, so a caller has a manifest without hashing again.
7. A cohort action: retire an invitation and stop renewal for every device it
   admitted. Today the record carries no provenance, so this needs the field
   first.
8. A `tunlion job` verb wrapping (3)+(4)+(5) and the manifest, so the box side is
   one command instead of a script.

## What is deliberately out of scope

- General-purpose command execution on CI runners. The workflow takes an
  enumerated job spec, never an arbitrary command string.
- Secrets in argv. Invitation material arrives as a secret written to a `0600`
  file and is passed by path, as everywhere else.
- Replacing the runner in `runner/`. That one is for long-lived boxes with
  planted secrets; this is for boxes that join, work, and die.
