---
name: tunlion
description: Move files, run commands, and reach ports using the tunlion CLI (peer to peer, end-to-end encrypted, no cloud upload). Use for sending or receiving with a one-time code, reaching known paired or fleet devices, running an authorized command on another machine, forwarding or publishing a port, enrolling a device, or managing tunlion access. Fleet siblings need no pairwise pairing. New enrollment and external transfers require the user's explicit intent. Do not use for cloud uploads, email delivery, or accessing machines without authorization.
---

# tunlion

tunlion connects the user's devices directly (QUIC or WebRTC, relay only as a
fallback). Every command below is the one correct form; do not guess other
flags. When unsure of a flag, run `tunlion <command> --help`, which also lists
the exit codes that command can return.

## Rules

1. Always pass `--json` on commands that support it: `init add join id status
   set reach send receive sync doctor addr devices skill requests setup owner pending join-key join-keys
   grant grants revoke never rules groups group enrol freeze unfreeze remove history`. Other commands refuse
   `--json`; read their exit code and stderr instead.
2. Decide by exit code, never by parsing human text. Under `--json`,
   `ok` is true exactly when the exit code is 0, and a failure is one object:
   `{"ok":false,"error":{"code":"unknown_device","exit":3,"message":"..."}}`.
3. In a noninteractive tool session, prompts do not appear; commands that need
   confirmation (`down`, `restart`, `reset`, `devices forget`, `expose --off`) fail unless you pass `-y`. Pass `-y` only when the user asked for that exact
   action. A noninteractive `setup` needs `--name`, `--posture`, `--phrase-out <path>` and `-y`. `reset` wipes this machine's identity: never run it unless the user
   explicitly asked. `tunlion demo` is a tour for people at a terminal; do not
   run it.
4. Device names come from `tunlion devices --json` (the list is under
   `data.devices`). Never invent one.
5. Never put invitation material on the command line. Write it to a file and
   pass the path (`join <path>` or `join --invite-file <path>`).
6. Do not retry blindly. Act on the exit code using the table below.

## Exit codes and what to do

| Exit | `error.code` | Meaning | Do this |
|---|---|---|---|
| 0 | | success | report the result |
| 1 | `error` | other error | report the message; do not retry |
| 2 | `usage`, `corrupt_state` | bad flags, local file problem, corrupt state file | fix the command; for `corrupt_state` report the named file, do not delete it |
| 3 | `unknown_device` | no paired device by that name | run `tunlion devices --json`, pick an exact name or ask the user |
| 4 | `denied` | the peer, a capability, or the system refused | stop and tell the user; it needs a grant on that device (`tunlion grant <device> <verb>` run there, naming this device; or with owner proof, `--on` that device) |
| 5 | `still_relayed` | `reach --until-direct` timed out on a relay | the link works; report that it is relayed |
| 6 | `unreachable` | peer offline or did not answer in time | retry once after `tunlion reach <device> --json`; if still 6, tell the user the device looks offline |
| 7 | `network` | cannot reach the tunlion server | check this machine's internet; stop |
| 8 | `partial` | some files moved, some did not | report which; re-running `sync` moves only what is missing |
| 9 | `no_identity` | this device was never set up, or its own device key could not be read (the message names the file) | stop; the user must run `tunlion init` or `tunlion join`, or fix that file's permissions |
| 10 | | `up`: a daemon already runs with different settings | run `tunlion down -y` first only if the user wants the new settings |
| 11 | | `status`: no daemon running | start one with `tunlion up --detach` if the task needs it |
| 12 | `local_resource` | disk, quota, open files or memory ran out here | stop and report |
| 13 | `tls_certificate` | the tunlion server's TLS certificate was not trusted (a TLS-inspecting proxy, or a missing CA) | stop; tell the user to set `SSL_CERT_FILE` to their CA bundle |
| 16 | | `up` (no `--detach`): a daemon already runs here; nothing was started | it is up: carry on (`tunlion status --json` shows it) |
| 17 | `queued` | `grant`, `revoke`, `never`, `freeze`, `unfreeze`, `remove`: queued for owner proof, not signed (`"queued": true`) | tell the user to run `tunlion pending confirm`; never sign for them |
| 126 / 127 | | `exec`: remote command not executable / not on PATH | fix the command name or path |
| 130 / 143 | | interrupted / terminated | report; do not retry automatically |
| 141 | | output closed early (`| head`) | expected for piped reads |

`exec` passes the remote command's own exit status through, so a remote
status of 3 looks like tunlion's 3; the reason line on stderr says which.

## Tasks

### Set up a machine with a join key

```bash
# one command: join if this machine has no identity, then serve
TUNLION_JOIN_KEY=filament-invite:v2:... tunlion up --detach

# or, when the join and the serve are separate steps
TUNLION_JOIN_KEY=filament-invite:v2:... tunlion join
tunlion up --detach
```

The key may also come from `--join-key-file <path>` on `up` (use `-` for
stdin). `TUNLION_JOIN_KEY` is the one environment name for every kind of key
(an invitation or a `tlk_` join key); no other name is read. Prefer it or a
file over `--join-key <key>`: argv is visible in `ps` and in shell history.
Without an identity and without a key, `up` still exits 9.

To mint the key on the owner, see `tunlion add --for runner --reuse 5 --out ci.key`.
Every invitation that can still be claimed is listed by `tunlion devices --json`
under `data.invitations` (name, kind, allow, uses, usesLeft, maxUses, expires,
id). `tunlion add --withdraw <name> -y` takes one back: from then on the owner
refuses every claim with it (`--json` reports what was withdrawn). Devices
that already joined with it keep their access; cut one off with
`tunlion devices forget <device> -y`.

### Join an access mesh with a join key (`tlk_`)

```bash
# on a primary device: one owner confirmation; the token is shown once
# your own new laptop: one use, valid for a day
tunlion join-key create --group laptops --expires 1d --json
# a CI fleet: reusable, and each runner leaves on `tunlion down`
tunlion join-key create --group ci --reusable --ephemeral --expires 30d --json
# on the joining machine: no prompts
TUNLION_JOIN_KEY=tlk_... tunlion up --detach
```

`up --join-key-file -` (stdin) and `up --join-key <token>` work too; prefer
the environment or stdin, since argv shows in `ps`. A member is reached by its
device key as a name (`<20+ hex>`), never by a name it chose itself; grant to
it through its key's group (`--on group:ci`), which covers every device in that
group, runners that join later included. `up` never
prints the token. The device joins only the key's groups: it is never part of
Everyone and reaches only what those groups are granted. With `--ephemeral` it
leaves on `tunlion down`. `tunlion join-keys --json` lists keys, their uses and the
devices they joined; `tunlion join-key revoke <key-id>` stops new joins (devices
already joined stay until removed).

At a terminal, `up` with a key asks whether this device is "One of my
devices" or "Temporary". Enter, a pipe and `--json` pick Temporary, so a
script never stops on it. "One of my devices" joins as a temporary member
and asks the owner, who approves on one of their devices (`tunlion requests
approve <id>`, entering the number the joining device shows; the owner's
phone, if they have one, is asked first for the proof). Until then, or after a decline or an
hour with no answer, it stays temporary. An `--ephemeral` key never asks.

### Fleet permissions and limits

An ordinary pairing is not fleet enrollment. `add --for device` (also
`add <name>`) enrolls one of the user's devices; `add --for person` is external;
`add --for runner` is temporary unattended enrollment, not lasting membership.
Never enroll someone else's or a borrowed machine as the user's own device just
to avoid a refusal. Invitation ceilings cannot be widened by a later grant.

What any device may do on another is decided by one access engine on the
receiving device, from signed objects it holds: grants (signed by the target
device itself, or with owner proof), revokes, nevers, freezes and removals. A
pairing or a user id grants nothing by itself. A device with no access store
(no `tunlion setup`, not joined to a mesh) refuses every daemon open.

```bash
tunlion grant laptop shell                      # on this device: it signs, no owner proof
tunlion grant group:laptops shell --on group:servers --json   # owner proof: queued
tunlion grants --json                           # names for revoke
tunlion revoke <name> --json
tunlion never studio shell                      # this device: local switch; another: owner proof, on only
tunlion freeze <device> --json --yes            # queued; a person confirms
tunlion remove <device> --json --yes            # queued; lists what it added, with keep defaults
tunlion history <device> --json                 # verified against its hash chain
```

A change on this device (a grant on it, a revoke of one, its own never) is
signed by the device at once. Anything else needs owner proof: with `--json`,
`--yes` or no terminal it is only queued, and you must tell the user to run
`tunlion pending confirm`. Never pass a phrase or assertion to get around that.
`freeze` and `remove` with `--json` and no `--yes` are the desktop app's form:
they ask the owner to unlock (the owner's phone, then Touch ID or the OS
password) and refuse without one instead of queueing; use `--yes` to queue.
`freeze`, `unfreeze` and `remove` without a terminal take a device's full key
or a name the user gave it, not a key prefix.
Do not add grants to bypass a denial; tell the user. A never switch wins over
every grant.

### Check what is available

```bash
tunlion status --json           # is the daemon up on this machine (exit 11 if not)
tunlion devices --json          # known devices, fleet siblings, open invitations
tunlion reach <device> --json   # reachable? direct or relay, and rtt
```

### Send a file

To a known paired device or fleet sibling (no code; the receiver must be running
`tunlion up`, and its authorization still applies):

```bash
tunlion send <path>... --to <device> --json
```

To anyone, with a one-time code the user reads out or pastes:

```bash
tunlion send <path> --code --timeout 600 --json > send.out &
```

`send` blocks until the receiver claims the code, so run it in the background.
With `--json` it prints one line per event: the first line is
`{"event":"code","code":"grouchy-manatee-136","receive":"tunlion receive grouchy-manatee-136",...}`.
Give the user that code right away, then wait for the process. While the
bytes stream it prints progress lines, at most 4 a second and one per file
with `bytes == total` at the end:
`{"bytes":524288,"event":"progress","file":"report.pdf","rate_bps":1048576,"total":2097152,"verb":"send"}`
(a `--to` send prints these too). Its last line is always the result object
(the only line with `ok`) and its exit code is the outcome. If nobody claims the
code within `--timeout` seconds (default 60), it exits 6. The other side runs
`tunlion receive <code>` or opens https://tunlion.autumated.com. Exit 0 means
every file was delivered and verified by the receiver's checksum.
Use `-` as the path to send stdin (add `--name <file name>`).

### Receive a file

```bash
tunlion receive <code> --dir <dir> --json
tunlion receive <code> --dir <dir> --timeout 300 --json   # give up after 5 min
```

A code is already consent; no prompt appears. `-o -` streams a single file to
stdout. `--timeout` bounds the wait for a sender: if nothing has arrived by the
deadline the command exits 6 (`unreachable`) with "nothing arrived within Ns",
which is different from a transfer that failed (1) or was refused (4). Use it in
scripts and CI so a missing peer cannot hang the job. `--timeout 0` waits
without limit, and `--timeout` conflicts with `--keep-open`.

### Keep a directory updated on another device

```bash
tunlion sync <local-dir> <device>:<remote-dir> --json
tunlion sync <local-dir> <device>:<remote-dir> --dry-run --json   # plan only
```

One-way, only changed chunks move. Files deleted locally stay on the device
unless `--delete` is passed; pass it only if the user asked.

### Run a command on another device

```bash
tunlion exec <device> -- <command> <args>...
```

Arguments cross exactly, with no shell. Add `--shell` only when the command
needs pipes or globbing, then pass one string: `tunlion exec <device> --shell -- 'ls | wc -l'`.
Other options: `--cwd <dir>`, `--env KEY=VALUE`. Exit 4 means the device has not
granted this one `shell`; tell the user, do not try to work around it.
Do not use `tunlion shell`; it is an interactive terminal for humans.

### Reach a port on another device

```bash
tunlion forward <device>:<port>              # local listener on the same port
tunlion forward <device>:<port> --lport <n>  # different local port
tunlion nc <device> <port>                   # stdin/stdout, e.g. ssh ProxyCommand
tunlion ssh <device>                         # your own ssh client over tunlion
```

`forward` runs until stopped; start it in the background and stop it by its
pid when done. A refusal is not permission to try another access path.
An explicitly published service may be a separate authorized path; use it only
when that access is within the user's request and the service's policy permits it.

### Publish a local port to the mesh

```bash
tunlion expose <port> [--to <host:port>] --peer <device>,...|mine
tunlion expose --list
tunlion expose <port> --off
```

`--peer` is required in a script: device names or keys, or `mine` (every device
the owner chose as their own, by a code or a join key, as the mesh counts them
when the peer connects, so one added later reaches it too; never a temporary
device). A device actually named `mine` is
`name:mine` (or its key).
Peers reach it at `<this-device>:<port>` (or `<this-device>.<mesh name>:<port>`),
over the IPv4 and the IPv6 overlay address alike. It persists across restarts.

### Run the receiver on this machine

```bash
tunlion up --detach     # background daemon, survives the terminal closing
tunlion restart -y      # stop and start it the way it runs; prints new pid and version
tunlion down -y         # stop it
```

After replacing the binary, `tunlion restart -y` stops and starts the daemon in
the mode it was running: an installed service through its service manager, a
`--detach` daemon with its flags. It waits until the new daemon is serving and
prints its pid and version. It does not stop an attached `tunlion up`: that
terminal owns starting it, and the command says so.
Do not add `--install` unless the user asked; it creates a login service.
Who may open a shell or run a command here is decided by the access engine
per open (a grant), never by an `up` flag.

### Pair a new device

On this machine:

```bash
tunlion add <name> --out <file> --json     # one of the user's devices
tunlion add --name <name> --json          # ordinary pairing, no fleet membership
tunlion add --for person --out <file> --json
```

Get the file to the other machine; there the user (or you) runs
`tunlion join <file> --json`. Pairing always needs consent on both ends; never
try to pair silently.

### Change what a device may do

Grants are signed objects. With owner proof:

Name devices by the names `tunlion devices` shows, and temporary devices by
their group; never by a typed key. The refusal that sent you here prints
the exact command, with the names filled in.

```bash
tunlion grant laptop shell --on studio --json     # owner proof: queued
tunlion grant laptop shell --on group:ci --json   # every device in group ci, now and later
tunlion pending confirm   # a person confirms; never sign for them
```

Withdrawing an invitation stops future claims, not devices already enrolled.
Never grant `shell` unless the user asked for exactly that. To cut a device off
on this machine, `tunlion devices forget <device> -y`.

### Diagnose a link

```bash
tunlion doctor <device> --json   # per-phase ladder and verdict
tunlion doctor --json            # environment preflight, no device
```

## Environment

- `TUNLION_CONFIG_DIR=<dir>` uses a separate identity and state (for tests or
  a second identity). Default is `~/.config/tunlion` on Linux, the platform's
  config directory elsewhere.
- `TUNLION_NONINTERACTIVE=1` is implied when stdin is not a TTY.
- `--relay` forces the relay; `--no-relay` fails instead of using one. Leave
  both off unless the user asked.
