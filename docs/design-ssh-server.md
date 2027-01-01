# The built-in ssh server

Status: built on `feat/ssh-server` (based on `feat/overlay-capture`). Not in a
release yet.

## What the user sees

`ssh mac`, `ssh alice@mac`, scp, sftp, rsync and VS Code Remote-SSH reach a
device with no key, no password and no ssh setup on either side, under the
same grants as `tunlion shell`. Plain ssh asks once to accept the host key;
`tunlion ssh mac` pins it from the device key it already holds and asks
nothing. A refused login prints one sentence (who, as which account, why, what
would allow it) and exits; it never hangs. No banner, no MOTD.

## Owner decisions it implements

1. Ships when reviewed (0.9.10 or the next release).
2. tunlion owns TCP 22 on the device's overlay addresses, in front of any
   sshd, which stays reachable on every other address
   (`docs/design-overlay-capture.md`).
3. The server is on wherever the device serves shells by grants. No new
   switch, verb or flag. Who may log in as which account is exactly the
   grant engine plus `login_account::resolve`.
4. Nothing is written in `~/.ssh` or `/etc/ssh` (guard:
   `cli/src/no_system_ssh_tests.rs`, which now also refuses any path into a
   user's `.ssh`).

## Decisions and where each lives

| Decision | Function | Guard |
|---|---|---|
| Who is connecting | `Gate::device_at` (the overlay source address is the proven key) | `l3::gate::tests::a_captured_port_is_reached_on_an_owner_device_and_its_server_decides` |
| May this key log in as this name | `ssh_server::admit` (shell_gate_for_key + ssh_login_for) | `ssh_server::tests::one_function_decides_an_ssh_login` |
| Which account an ssh login name asks for | `login_account::ssh_request` | `login_account::tests::an_ssh_login_name_is_a_request_only_when_the_machine_lends_it` (every combination against an oracle) |
| The account itself | `login_account::resolve` (unchanged) | existing guards |
| The refusal's words | the engine's `Refusal` (as `tunlion shell`), rendered by `cli::refusal::ssh_refusal_sentence` with the one grant spelling (`grant_shell_cmd`) | e2e `a_refused_login_says_one_sentence_and_never_hangs` |
| The host key | `ssh_server::host_key` (the device's own Ed25519 key) / `host_key_line` (what a client pins) | `the_host_key_is_the_devices_own_key_and_nothing_else` |
| Where a forward may go | `ssh_server::loopback_targets` (this device's loopback only) | `a_forward_reaches_only_this_devices_loopback` |
| The account switch per platform | `cli::platform::login_drop_argv` / `command_drop_argv` (runuser on Linux, su on macOS) | `account_switch_tests`, CI job `ssh server / macos` |

## The auth model

SSH authentication proves the peer; here the overlay already did. The filter
admits a peer's packets only from its own overlay addresses, which derive
from its device key, so the connection's source address names the key. The
server therefore accepts the `none` method (and any key offered, for clients
that never try `none`) from a known source, and refuses an unknown source
with no method to try. It then asks `admit` for every session, command,
subsystem and forward, and again on the revocation ticker and at once when
lockdown begins; a refusal mid-connection disconnects with the sentence.

The login name (owner decision 2027-01-01): an ssh client always sends one
(the local account when the person typed none). A name this machine lends, or
one that is an account on it (the platform's account database), is a request
for it, judged by both locks: a real account that is not lent is refused with
the sentence naming what is lent (`mac does not lend root: it lends only
builder`). A name that is no account here (usually the client's own local
name) asks for the default account, which the caller would get from `tunlion
shell` with no name, and the server says so once on stderr (`tunlion: logged
in as builder (mac has no account alice)`). An ssh login is never wider than
the same device's `tunlion shell`, and a real account is never silently
replaced. A connection keeps the account it started with: a recheck that
gives another account ends it.

Bounds (every linked peer reaches the server before any decision):
`LOGIN_GRACE` (30 s) for banner, key exchange and login: the server drives
the session itself and drops it at the deadline unless logged in, whatever the
client sends meanwhile. A source no peer device holds is closed at accept. At
most `CONNECTIONS_PER_KEY` (8) connections per peer key;
`CHANNELS_PER_CONNECTION` (10); `EARLY_INPUT` (32 KiB) held before a command
starts; each session and forward decided before it is accepted (the sentence
is the open's failure reason). The served stack budgets connections per peer
device from the first SYN and refuses one over budget with a reset before
answering (docs/design-overlay-capture.md). Under lockdown no SYN reaches the
server: a new connection gets a TCP reset from the gate.

A use that is withdrawn (revoked, locked down, its account changed) ends at
once on the server's side: every channel's process tree or forward ends on the
connection's withdrawal signal, the DISCONNECT gets `DISCONNECT_FLUSH` (2 s),
and then the session is dropped, whatever the client does. A refusal says an
account exists only after the gate let the caller through, so a peer with no
grant cannot learn which accounts this machine has.

Account lookup (a note): a transient failure of the account database (NSS,
SSSD, a directory) makes a real account look like none, so the login runs as
the default account with the notice, never wider than no name, and the next
recheck ends it when the account is back. On Windows the lookup also resolves
groups and well-known names and may wait on a domain controller; every such
answer ends in a refusal, because Windows never switches accounts.

## Host key (D3)

The host key is the device's own Ed25519 key. Every peer holds it, so
`tunlion ssh` pins it with no round trip and the pin cannot disagree with the
device. Risk reviewed: reusing one key across protocols is safe when no
message one protocol signs is valid in the other. The ssh host signature
covers the exchange hash H (32 bytes, SHA-256, over both sides' ephemeral
keys, the server's included, so no client can choose it). tunlion's own
signatures are over tagged, structured messages (possession tag, announce
domain, object encodings). Open item for the reviewer: confirm no tunlion
path signs a raw, peer-chosen 32-byte value with the device key.

## What is served

- pty-req + shell/exec: the native shell's PTY spawn (`spawn_shell`), the
  account's login shell through the same user drop; window changes; the
  program's exit code.
- exec without a PTY: the native exec path (`prepare_exec`): the account's
  login shell `-c`, argv exact, the account's environment; stdin EOF; signals
  to the process group; the exit code (128+signal).
- subsystem sftp: the system's `sftp-server` as the account (scp and sshfs
  ride it). None installed: refused in words (`scp -O` still works).
- direct-tcpip (`-L`, `-W`, VS Code): this device's loopback only, connected
  as the login account on Linux (the socket is made under the account's
  file-system uid and gid); on macOS and Windows as the daemon.
- Refused: `-R` (said on the session's stderr), agent forwarding, X11,
  streamlocal, env (the account's own environment only).

## Library

russh 0.67.1, pinned exactly, no default features: the `ring` backend the
workspace already ships and ML-KEM (OpenSSH 10 warns on a non-PQ kex); no
RSA/DSA/ECDSA/SHA-1/CBC/DH. RustSec (advisory-db, 2027-01-01) and the
first fixed version of each, all at or below 0.67.1: RUSTSEC-2024-0450
(>= 0.44.1), RUSTSEC-2026-0154 and russh-cryptovec RUSTSEC-2026-0153
(>= 0.60.3), RUSTSEC-2026-0492 (>= 0.63.1), RUSTSEC-2026-0493 (>= 0.61.1),
RUSTSEC-2026-0494 (>= 0.61.0), RUSTSEC-2026-0495 (>= 0.65.0),
RUSTSEC-2026-0496 (>= 0.60.1).
