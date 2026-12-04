//! The clap command surface: the version and help text and the whole CLI shape.
//!
//! `const VERSION`, `const EXAMPLES`, `struct Cli`, `enum Cmd` and the four
//! subcommand enums `Cmd`'s variants are built from (`IdAction`, `RequestsAction`, `DevicesAction`) -- moved as one group, verbatim
//! and in order, so every `#[command(...)]` attribute, every derive and every doc
//! comment that clap turns into help text travelled with the item it belongs to.
//!
//! The six names main.rs must keep reachable (everything except VERSION and
//! EXAMPLES, which clap uses only through this module's own attributes) are
//! `pub(crate)` and re-exported from the crate root, so existing imports such as
//! dispatch.rs's `use anyhow::{Context, Result, anyhow, bail};
use crate::DEFAULT_SERVER;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

const VERSION: &str = env!("TUNLION_BUILD_INFO"); // stamped by build.rs

pub(crate) const EXAMPLES: &str = "\
COMMANDS
  Start
    init                   create your Tunlion identity and first device
    setup                  set up your mesh access root, owner keys, and posture
    add                    offer: a code, or an invitation file with --out
    add --for device       ...and enrol them into your mesh (--for person to not)
    join                   accept: join <code>, or join --invite-file <path>
    id                     show your identity and certified devices
  Share
    send <file>            send files (mints a one-time code, or --to <device>)
    receive [code]         receive from a code or your nearby network
    shell <device>         open a shell on a device (native PTY; --ssh for real ssh)
    exec <device> [--] cmd run a command on a device (argv crosses exactly)
    sync <dir> <device>:<dir>  update a directory on a device (one-way; only changes move)
    reach <device>         check if a device is reachable (direct/relay + rtt)
    forward <device>:<port>  tunnel to a peer's port   (--socks for a local proxy)
    expose <port>          publish a local port on your mesh address
    mount <device> <dir> [local]  mount a remote folder over the mesh
  Serve
    up                     serve: receive, mount (run attached; shell with --shell)
    up --install           the same, always-on (autostart at logon)
    up --detach            the same, detached in the background (no service manager)
    down                   stop the daemon
    logs                   follow the daemon's log (-f follows, ctrl-c detaches)
    reset                  wipe this machine's state (destructive)
  Devices
    devices                list your known devices
    owner                  inspect or manage owner credentials (passkeys, phrase)
    pending                review and confirm queued owner changes
    key create             an auth key; a device joins with `up --auth-key <token>`
    keys                   list auth keys, their uses and the devices they joined
    requests               approve or deny access others asked for
    ask <device> <verb>    ask a device for access (it, or your passkey, answers)
    tag <device> <group>   put a device in a group (owner proof)
    allow <from> <verb> <target>  a rule: laptops may shell on servers
    block / unblock        a device's own never switch for a verb
    dashboard              devices, people, codes and asks in your browser
    promote / demote       move a device a step: cut off, paired, your device, + shell
    grant / revoke         give or take one capability on a device
    add --for runner       a temporary key for a CI or borrowed box; it runs `tunlion join <file>` (--reuse N for several)
    status                 what the daemon is doing / recently received
  Mesh
    addr                   show your overlay address (or a device's)
    doctor                 diagnose a link
  Agents
    skill install          teach your AI agent tunlion (opt-in; writes ~/.claude/skills)
    schema                 every command, flag and JSON shape, as JSON
  Learn
    demo                   a guided tour in this terminal, played offline

EXAMPLES
  tunlion video.mp4                 send it; mints a speakable one-time code + QR
  tunlion receive clever-lynx-63    claim a code and receive
  tunlion send big.iso --to laptop  send to a remembered device, no code
  tunlion add                       offer a code; the other device runs `tunlion join <code>`
  tunlion add --for person          bounded invitation; the other device runs `tunlion join`
  tunlion add --for runner --reuse 5 --out ci.key
                                    up to five boxes claim it, each runs `tunlion join ci.key`
  tunlion up --install              always-on receiver (the daemon, autostart)
  tunlion shell laptop              open a shell on a known device
  tunlion reach laptop              check if a device is reachable
  tunlion forward laptop:5432       tunnel to a peer's localhost port

  The other end never needs anything installed: https://tunlion.autumated.com
  Run `tunlion <command> --help` for details.

EXIT CODES
  0    success
  1    any other error
  2    usage: bad arguments or flags, or a missing local prerequisite (mount without FUSE)
  3    unknown device, or not paired with this one
  4    denied: refused by the peer, a capability, or the system
  5    reach --until-direct: the link is up but still on a relay
  6    the peer is offline, unreachable, or did not answer in time
       (status: the daemon runs but did not answer)
  7    can't reach the tunlion server (no internet or DNS)
  8    partial: some files moved and some did not
  9    this device has no identity yet (init, or join an invitation),
       or this device's own key could not be read
  10   up: a daemon is already running with different settings (not applied)
  11   status: no daemon is running for this config directory
  12   a resource on this machine ran out (disk full, quota, open files, memory)
  13   the tunlion server's TLS certificate was not trusted (a TLS-inspecting
       proxy, or a missing CA: set SSL_CERT_FILE to your CA bundle)
  14   up: the daemon exited because its event loop stalled past the limit
       (a service manager restarts it; otherwise run `tunlion up` again)
  15   up: a daemon is running but does not respond (it may be stalled;
       `tunlion down` stops it)
  16   up: a daemon is already running for this config directory; nothing
       was started (`tunlion status`, `tunlion down --yes`, `tunlion logs -f`)
  130  interrupted (SIGINT); 143 terminated (SIGTERM)
  exec passes the remote command's own exit status through; 127 when the
  command is not on the remote PATH, 126 when it cannot be executed there,
  141 when this side's output was closed before it finished (`| head`).
  Every command's own --help lists the codes it can return.
  With --json, a failure is one JSON object on stdout (an interrupt too):
  {\"ok\":false,\"error\":{\"code\":\"unknown_device\",\"exit\":3,\"message\":\"...\"}}";

/// Help colors from the design palette: headings and usage in the accent,
/// flags in bold, placeholders faint. Clap prints these only to a terminal
/// and honours NO_COLOR, so piped help stays plain. 256-color index 166 is
/// the accent (see `style.rs`); a 16-color terminal maps it to its nearest.
const HELP_STYLES: clap::builder::styling::Styles = {
    use clap::builder::styling::{Ansi256Color, AnsiColor, Color, Style, Styles};
    let accent = Style::new().bold().fg_color(Some(Color::Ansi256(Ansi256Color(166))));
    Styles::styled()
        .header(accent)
        .usage(accent)
        .literal(Style::new().bold())
        .placeholder(Style::new().dimmed())
        .error(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Red))))
        .valid(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green))))
        .invalid(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Yellow))))
};

#[derive(Parser)]
// Custom help template: clap has no native grouping for SUBCOMMANDS
// (next_help_heading groups args, not subcommands), so we omit the auto
// {subcommands} list entirely and present a curated, GROUPED command reference in
// the after-help (EXAMPLES). Every subcommand still exists, still works, and still
// has its own `tunlion <cmd> --help`; the top-level help just stops being a flat
// 27-item dump with deprecated + canonical names side by side.
#[command(
    name = "tunlion",
    version = VERSION,
    about = "One thread across your devices, end-to-end encrypted: send, receive, mount files, and open an authorized shell without an account or cloud upload.",
    after_help = EXAMPLES,
    styles = HELP_STYLES,
    help_template = "{about-with-newline}\n{usage-heading} {usage}\n\n{after-help}\n\nOptions:\n{options}"
)]
pub(crate) struct Cli {
    /// Signaling server (self-hosters: point at your own instance)
    #[arg(long, global = true, env = "TUNLION_SERVER", default_value = DEFAULT_SERVER)]
    pub(crate) server: String,
    /// Force TURN relay (testing/privacy; hides your IP from the peer)
    #[arg(long, global = true)]
    pub(crate) relay: bool,
    /// Forbid relay: keep a hard direct-only promise. The never-flaky guarantee
    /// is traded for "no middleman, ever", a path that can't go direct FAILS
    /// CLEANLY (a clear error, a kept partial) instead of falling back to a TURN
    /// relay. Conflicts with --relay (which forces relay).
    #[arg(long, global = true, conflicts_with = "relay")]
    pub(crate) no_relay: bool,
    /// Display name shown to peers (default: config file, then your platform username@hostname)
    #[arg(long, global = true)]
    pub(crate) name_as: Option<String>,
    /// Verbose output: -v shows resilience internals (stalls, repairs,
    /// reconnects, upgrade probes); -vv adds ICE/per-frame trace. The
    /// value-prop lines (route, relay banner) always print. Overridden by
    /// TUNLION_LOG=<critical|info|debug|trace>.
    #[arg(short = 'v', long = "verbose", global = true, action = clap::ArgAction::Count)]
    pub(crate) verbose: u8,
    /// Quiet: print only the must-see lines (route label, relay banner, P1/P5
    /// path changes, fatal errors). Conflicts with -v. Overridden by
    /// TUNLION_LOG.
    #[arg(short = 'q', long = "quiet", global = true, conflicts_with = "verbose")]
    pub(crate) quiet: bool,
    /// Never drop into the guided interactive code entry, fail fast instead.
    /// Use in scripts/automation. A non-TTY stdin is ALWAYS non-interactive even
    /// without this; the env var TUNLION_NONINTERACTIVE=1 does the same thing.
    #[arg(long, global = true)]
    pub(crate) no_interactive: bool,
    /// Open the guided human flow even when all command arguments were supplied.
    /// Requires a TTY. Conflicts with --no-interactive and --json (enforced in
    /// code, because subcommands shadow the global json arg).
    #[arg(long, global = true, conflicts_with = "no_interactive")]
    pub(crate) interactive: bool,
    /// Colorize output: auto (default; only at a TTY), always, or never. A flag
    /// overrides NO_COLOR/TERM. Equivalent to TUNLION_COLOR.
    #[arg(long, global = true, value_name = "WHEN", value_parser = ["auto", "always", "never"])]
    pub(crate) color: Option<String>,
    /// JSON output (structured, parseable) where a command supports it: init,
    /// add, join, id, status, set, reach, send, receive, sync, doctor, addr,
    /// devices, skill, dashboard, requests, setup, owner, pending, key, keys, tag, allow, block, unblock, ask, schema and update. Any other command refuses
    /// --json rather than mixing human text into it (update takes it with
    /// --check only).
    /// Independent of TTY: a pipe still gets human text unless --json is set.
    #[arg(long, global = true)]
    pub(crate) json: bool,
    /// Auto-confirm prompts: down, reset, revoke, demote, devices
    /// forget, unmount, unexpose, set --reset, add --for with remote
    /// authority, init, setup, owner remove, owner repair and pending. Required for these from a non-TTY; a TTY
    /// prompts instead.
    #[arg(short = 'y', long = "yes", global = true)]
    pub(crate) yes: bool,
    #[command(subcommand)]
    pub(crate) cmd: Option<Cmd>,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    // ── Start ───────────────────────────────────────────────────────
    /// Create your Tunlion identity and configure this first device.
    ///
    /// Without a terminal (a script, CI, or TUNLION_NONINTERACTIVE=1) it asks
    /// nothing, so it needs `--yes`, `--name <device>` and `--recovery-file
    /// <path>` (or `--recovery-fd <fd>`), and names every one that is missing
    /// in a single usage error (exit 2):
    ///   tunlion init --name ci-box --recovery-file ./recovery.txt --yes
    Init {
        /// Name this device (default: hostname).
        #[arg(long)]
        name: Option<String>,
        /// Directory where received files land (default: ~/Tunlion).
        #[arg(long)]
        inbox: Option<PathBuf>,
        /// Write the recovery phrase to a new owner-only file for automation.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_fd")]
        recovery_file: Option<PathBuf>,
        /// Write the recovery phrase to an already-open file descriptor.
        #[arg(long, value_name = "FD", conflicts_with = "recovery_file")]
        recovery_fd: Option<i32>,
        /// Install the always-on receive service without prompting.
        #[arg(long, conflicts_with = "no_background")]
        background: bool,
        /// Leave the always-on receive service off.
        #[arg(long, conflicts_with = "background")]
        no_background: bool,
    },
    /// Create your mesh access root, initial credentials, and sharing posture.
    ///
    /// Never stores the recovery phrase on disk. Without a terminal it asks
    /// nothing and needs `--yes` and `--phrase-out <path>` (or `--phrase-file -`
    /// with an existing phrase piped on stdin):
    ///   tunlion setup --posture files --phrase-out ./recovery-phrase.txt --yes
    Setup {
        /// Initial sharing posture between your devices: files, folders, or shell.
        #[arg(long, value_parser = ["files", "folders", "shell"])]
        posture: Option<String>,
        /// Optional device display name to record for this machine.
        #[arg(long)]
        name: Option<String>,
        /// Also add a rank-1 owner-device key held on this device.
        #[arg(long)]
        owner_device: bool,
        /// Fail-closed window for outside peers in seconds (default: 86400).
        #[arg(long, default_value_t = 86_400)]
        window_secs: u64,
        /// Write the generated 12-word recovery phrase to a new owner-only file
        /// outside the tunlion config directory.
        #[arg(long, value_name = "PATH", conflicts_with = "phrase_file")]
        phrase_out: Option<PathBuf>,
        /// Use an existing 12-word recovery phrase piped on stdin: only `-` is
        /// accepted, never a file path (the phrase is never stored).
        #[arg(
            long,
            value_name = "-",
            conflicts_with = "phrase_out",
            value_parser = crate::owner_proof::phrase_source_stdin_only
        )]
        phrase_file: Option<String>,
        /// Also add a P-256 passkey credential at setup (33-byte SEC1 compressed hex).
        #[arg(long, value_name = "HEX")]
        add_passkey: Option<String>,
        /// Optional label for the passkey added via --add-passkey.
        #[arg(long, default_value = "passkey")]
        passkey_label: String,
        /// Number of single-use join codes to generate (defaults to detected legacy devices).
        #[arg(long, value_name = "N")]
        join_codes: Option<usize>,
    },
    /// Inspect and manage owner credentials (passkeys, owner devices, recovery phrase).
    Owner {
        #[command(subcommand)]
        action: Option<OwnerAction>,
    },
    /// Queue and batch-confirm owner access changes (never credentials).
    Pending {
        #[command(subcommand)]
        action: Option<PendingAction>,
    },
    /// Create or revoke auth keys: a device presenting one joins your mesh
    /// into the key's groups only (`tunlion up --auth-key <token>`).
    ///
    ///   tunlion key create --group ci --reusable --ephemeral --expires 30d
    ///   tunlion key revoke <key-id>
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// List auth keys: groups, uses, expiry, and the devices each one joined.
    Keys,
    /// Put a device in a group (owner proof). Groups are made by using them.
    #[command(after_help = crate::schema::epilogue("tag"))]
    Tag {
        device: String,
        group: String,
        /// Queue it for `tunlion pending confirm` instead of signing now.
        #[arg(long)]
        queue: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Add a rule: <from> may <verb> on <target>. On this device it is yours
    /// to give; anything wider needs owner proof.
    #[command(after_help = crate::schema::epilogue("allow"))]
    Allow {
        /// everyone, a device, or a group
        from: String,
        /// files, folders, shell, connect or route:<cidr>
        verb: String,
        /// all, a device, <device>/<service>, or a group
        target: String,
        /// When it ends: 2h, 30d, "2026-12-21 08:27" (UTC) or revoked (default)
        #[arg(long, value_name = "WHEN")]
        until: Option<String>,
        /// A passkey exception past the target's never switch (default 1h).
        #[arg(long)]
        exception: bool,
        /// Queue it for `tunlion pending confirm` instead of signing now.
        #[arg(long)]
        queue: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Switch a verb off on a device (its never switch); no rule opens it.
    #[command(after_help = crate::schema::epilogue("block"))]
    Block {
        device: String,
        /// files, folders or shell
        verb: String,
        /// Queue a remote never for `tunlion pending confirm`.
        #[arg(long)]
        queue: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Switch a verb back on: only on the device itself.
    #[command(after_help = crate::schema::epilogue("unblock"))]
    Unblock {
        device: String,
        /// files, folders or shell
        verb: String,
    },
    /// Ask a device for access: a verb on it, or to connect to its service.
    #[command(after_help = crate::schema::epilogue("ask"))]
    Ask {
        /// A device, or <device>/<service>
        target: String,
        /// files, folders or shell (omit for a service)
        verb: Option<String>,
        /// How long: 2h, 1d, or a date (default 1h)
        #[arg(long = "for", value_name = "WHEN")]
        for_: Option<String>,
        /// One short line, shown quoted as your words.
        #[arg(long)]
        note: Option<String>,
    },
    /// Every command, flag, verb, target form, JSON shape and exit code, as JSON.
    #[command(after_help = crate::schema::epilogue("schema"))]
    Schema,
    // ── Share ───────────────────────────────────────────────────────
    /// Send files or directories to a peer (browser or CLI).
    ///
    /// A receiver that refuses a file it cannot store (out of disk space, a
    /// name its filesystem refuses, no permission) says why, and the send
    /// exits 4; one that neither accepts nor refuses an offer within 60s
    /// exits 6 (TUNLION_SEND_STALL_SECS changes the bound, 0 disables it).
    /// Every code send can return is listed under EXIT CODES below.
    #[command(next_help_heading = "Share")]
    Send {
        /// Files or directories to send; '-' reads stdin
        paths: Vec<String>,
        /// Mint a speakable one-time code the receiver claims
        #[arg(long)]
        code: bool,
        /// Choose the one-time code word yourself (implies --code); the number
        /// is assigned by the server, so claim the code that's printed
        #[arg(long)]
        word: Option<String>,
        /// After a code pairing, remember the other device under this name
        #[arg(long)]
        remember: Option<String>,
        /// Join an explicit room instead of the same-network auto room
        #[arg(long)]
        room: Option<String>,
        /// Send to the known device with exactly this name (case-insensitive);
        /// `tunlion devices` lists them
        #[arg(long)]
        to: Option<String>,
        /// Override the offered file name (for stdin '-', or a single file)
        #[arg(long)]
        name: Option<String>,
        /// Seconds to wait for the peer to connect (default 60, or
        /// TUNLION_SEND_TIMEOUT; 0 waits without limit). A known device that
        /// shows no presence at all fails sooner, with exit 6 (offline).
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Enroll as delegated principal using an auth key file before sending
        #[arg(long, hide = true)]
        auth_key: Option<PathBuf>,
    },
    /// Receive files from a peer (browser or CLI).
    ///
    /// In a terminal with no code this opens a guided code entry (or press enter
    /// for the local-network auto room). Scripts are safe by default: a non-TTY
    /// uses the auto room; under a TTY set TUNLION_NONINTERACTIVE=1 or pass
    /// --no-interactive to skip the prompt.
    #[command(next_help_heading = "Share")]
    Receive {
        /// One-time code spoken by the sender (omit to use the auto room)
        code: Option<String>,
        /// Directory to write received files into
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Accept offers in a room (no code) without asking. A code is
        /// already your consent: `receive <code>` never asks
        #[arg(long, short = 'y')]
        yes: bool,
        /// Join an explicit room instead of the same-network auto room
        #[arg(long)]
        room: Option<String>,
        /// Only accept a sender whose display name contains this (C13)
        #[arg(long)]
        to: Option<String>,
        /// Keep listening after a sender disconnects
        #[arg(long)]
        keep_open: bool,
        /// Seconds to wait for anything to arrive (default: wait without
        /// limit). Nothing received by the deadline exits 6, so a script can
        /// tell "nobody came" from "the transfer failed". 0 waits without
        /// limit. Conflicts with --keep-open.
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Accept only a file whose verified whole-file SHA-256 matches this hex digest
        #[arg(long, value_name = "HEX")]
        expect_sha256: Option<String>,
        /// After a code pairing, remember the other device under this name
        #[arg(long)]
        remember: Option<String>,
        /// Rename the (single) received file; '-' streams it to stdout
        #[arg(long, short = 'o')]
        output: Option<String>,
        /// Install the always-on receive service instead of listening once.
        #[arg(long)]
        background: bool,
    },
    /// Add a device or person with consent on both ends.
    ///
    /// `--reuse` makes a bounded invitation claimable by more than one machine
    /// (or by the same machine again): `--reuse 5` admits up to five, and
    /// `--reuse forever` keeps admitting until the invitation expires. Each
    /// claimer generates its own device key, so this is five devices, not five
    /// copies of one identity. The default is once, and a spoken pairing code
    /// is always single-use.
    #[command(
        next_help_heading = "Connect",
        after_help = "\x1b[1mExamples:\x1b[0m\n  \
        tunlion add --for runner --out ci.key             one CI box claims it, then it is spent\n  \
        tunlion add --for runner --reuse 5 --out ci.key   up to five boxes claim it\n  \
        tunlion add --for device --out laptop.key         a lasting device; one claim by default\n  \
        tunlion add --for person --reuse forever --out alice.key  claimable until it expires\n  \
        tunlion add --withdraw ci                         the ci invitation can never be claimed again\n\n\
        The claiming side always runs:  tunlion join <file>\n\
        Outstanding invitations are listed by:  tunlion devices"
    )]
    Add {
        /// Who you are adding: a name for the device or person. `tunlion add
        /// laptop` is the short way to say `--for laptop`, which means a device
        /// of yours called laptop.
        ///
        /// The name is the thing you always know, so it is the thing that does
        /// not need a flag. Everything else has a default or is asked.
        who: Option<String>,
        /// What to call them (asked interactively if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Choose your own pairing words instead of minting (the SPAKE2
        /// password; the connect number is still machine-assigned). Use at
        /// least two words, e.g. --word "gigantic element".
        #[arg(long)]
        word: Option<String>,
        /// Who is joining: `device` (one of yours, enrolled into your mesh),
        /// `person` (someone else, paired only), or `runner` (unattended: CI, a
        /// borrowed box; a temporary key, not a member). A device name is
        /// accepted and means `device`.
        ///
        /// With `--out` this is delivered as a bounded invitation file. Without
        /// it, at a terminal you get a pairing code to read out; from a script
        /// there is nobody to read it to, so it is written to a file instead.
        /// Either way the other side accepts with `join`. The transport
        /// differs; the question does not.
        ///
        /// Omit the value on a terminal to be asked. Omit the flag entirely for
        /// an ordinary pair, which confers no membership.
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        for_: Option<String>,
        /// Maximum capabilities for the bounded invitation. Defaults to
        /// transfer+mount for a device, transfer for a person.
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
        /// Invitation and joined certificate lifetime, such as 1h or 30d.
        #[arg(long)]
        expires: Option<String>,
        /// How many machines may claim this bounded invitation: a count from 1
        /// to 250, or `forever`. Default: once.
        ///
        /// Needs a bounded invitation (`--for ...`); a spoken pairing code is
        /// always single-use. Without --out the invitation is written to the
        /// default file, which is chosen from the invitee's name. Each machine
        /// generates its own device key, so they are separate devices, not one
        /// identity shared by several boxes.
        ///
        /// 250 is the format's limit, not a policy choice: the invitation
        /// stores the count in one byte (0 is once, 255 is forever).
        #[arg(long, value_name = "N|forever")]
        reuse: Option<String>,
        /// Write the invitation to a new owner-only file instead of displaying it.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// How they get it: `code` (spoken now, both of you present) or `file`
        /// (written, claimed later). Implied by --out when omitted. This is the
        /// SAME question the guided flow asks, spelled the same way, so the two
        /// modes do not diverge.
        #[arg(long, value_name = "WAY")]
        via: Option<String>,
        /// Use the local network only, with no server: a plain pairing, no
        /// owner certificate. Both devices must be on the same multicast or
        /// broadcast LAN.
        #[arg(long)]
        nearby: bool,
        /// Withdraw an outstanding invitation so it can never be claimed
        /// again, here or by the running receiver: the name it was made for,
        /// or its id from `tunlion devices --json`. At a terminal with no name,
        /// pick one. Devices that already joined with it keep their access;
        /// cut one off with `tunlion demote <device> --to cut`.
        #[arg(
            long,
            value_name = "NAME",
            num_args = 0..=1,
            default_missing_value = "",
            conflicts_with_all = ["who", "name", "word", "for_", "allow", "expires", "reuse", "out", "via"]
        )]
        withdraw: Option<String>,
    },
    /// Accept: claim a pairing code, or a bounded invitation file.
    ///
    /// `add` offers and `join` accepts. Which transport carried the offer (a
    /// code you read aloud, or a file you were handed) is an argument here, not
    /// a different verb: accepting used to be `add <code>` for one and `join`
    /// for the other, so the verb named the transport rather than what you were
    /// doing. `add <code>` still works.
    Join {
        /// A pairing code, or the PATH to an invitation file. Invitation
        /// material itself is never accepted in argv (it would land in `ps`
        /// output and shell history); a path is not material.
        code: Option<String>,
        /// Read the invitation from an owner-only regular file.
        #[arg(long, value_name = "PATH", conflicts_with = "invite_fd")]
        invite_file: Option<PathBuf>,
        /// Read the invitation from an already-open file descriptor.
        #[arg(long, value_name = "FD", conflicts_with = "invite_file")]
        invite_fd: Option<i32>,
        /// With an invitation file: the name proposed for this device (default:
        /// hostname). With a code: what to call the device that showed the code
        /// (default: the name it announces); that device names this one.
        #[arg(long)]
        name: Option<String>,
        /// Owner device display name when several owners are present.
        #[arg(long)]
        to: Option<String>,
        /// Use the local network only, with no server: a plain pairing, no
        /// owner certificate. Requires the code; never dials a nearby beacon
        /// without this flag when stdin is not a terminal.
        #[arg(long)]
        nearby: bool,
        /// Timeout in seconds when claiming a mesh join code (`tljoin1-...`).
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
    },
    /// Tell the owner you are shutting down so it frees your slot now.
    /// Advisory only: if the owner is unreachable, the offline budget still
    /// lapses you. A joined device's end-of-life verb.
    #[command(hide = true)]
    Depart,
    /// Read-only checks for an operator; not a stable interface.
    #[command(hide = true)]
    Debug {
        #[command(subcommand)]
        action: DebugAction,
    },
    // ── Devices ─────────────────────────────────────────────────────
    /// List known devices (trusted for --to and auto-accept)
    #[command(next_help_heading = "Devices")]
    #[command(after_help = crate::schema::epilogue("devices"))]
    Devices {
        /// One device's view: who may do what on it (needs `tunlion setup`).
        #[arg(value_name = "DEVICE")]
        device: Option<String>,
        #[command(subcommand)]
        action: Option<DevicesAction>,
        /// Machine-readable JSON (for scripts): [{name, channel, caps}].
        #[arg(long)]
        json: bool,
        /// What each device can do to this machine, and until when: one row per
        /// capability with its source, expiry and whether the gate honours it
        /// right now. Give a device name to show just that device. Read-only.
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DEVICE")]
        caps: Option<String>,
    },
    /// Always-on receiver: trusted known devices only, invisible to strangers
    Up {
        /// Install + start a per-user service instead of running attached
        /// (systemd --user on Linux, a LaunchAgent on macOS, a logon entry on
        /// Windows). Every other `up` flag given here is carried into it. Add
        /// --system for a machine-wide service instead.
        #[arg(long)]
        install: bool,
        /// Run the daemon detached from this terminal (background). For
        /// machines without a service manager, this is the middle between
        /// attached-now and service-forever; the daemon survives closing the
        /// terminal. Its output goes to {config}/daemon.log. Every other `up`
        /// flag given here is carried into the detached daemon. Exactly one
        /// daemon runs per config directory: when one is already running with
        /// these settings (or another `up --detach` starts it at the same
        /// moment) this says so and exits 0. A plain `up` (no --detach) over a
        /// running daemon says so and exits 16 instead of following its log;
        /// `tunlion logs -f` follows it.
        #[arg(long)]
        detach: bool,
        /// With --install: install a machine-wide service instead of a per-user
        /// one. On Linux, a system unit (one-time sudo) that runs as you and gets
        /// CAP_NET_ADMIN from systemd via AmbientCapabilities, so the overlay's
        /// kernel TUN needs NO setcap on the binary and `tunlion update` never
        /// prompts for a password again. On macOS, a LaunchDaemon (administrator
        /// prompt). Not available on Windows yet.
        #[arg(long, requires = "install")]
        system: bool,
        /// Force the ZERO-PRIVILEGE userspace overlay (an in-process smoltcp netstack
        /// instead of a kernel TUN): no CAP_NET_ADMIN, no /dev/net/tun, works in a
        /// container. Note: host firewall rules do not apply and native tools reach
        /// <peer>.mesh only via `tunlion forward <peer>:<port> --socks`. Default is auto (kernel TUN
        /// when available, userspace otherwise).
        #[arg(long)]
        userspace: bool,
        /// Drop directory (default: `tunlion config dir`, else ~/Tunlion)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Auth key to join with when this machine has no identity yet, then
        /// serve in the same command. Read from this file (`-` for stdin), or
        /// from TUNLION_AUTHKEY / TUNLION_INVITE when the flag is absent. The
        /// key itself is never accepted on the command line: argv lands in
        /// `ps` output and shell history. With an identity already present the
        /// flag is ignored.
        #[arg(long, value_name = "PATH")]
        authkey_file: Option<PathBuf>,
        /// Join a mesh with an auth key (a tlk_ token from `tunlion key
        /// create`) when this device is in none, then serve. Also read from
        /// --auth-key-file (`-` for stdin) or TUNLION_AUTH_KEY. Never printed
        /// and never passed on to the daemon.
        #[arg(long, value_name = "TOKEN", conflicts_with = "auth_key_file")]
        auth_key: Option<String>,
        /// Read the auth key (tlk_ token) from this file, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_key_file: Option<PathBuf>,
        /// Serve a shell to ANY paired (proof-verified) device, with no per-device
        /// `grant`: `tunlion shell <this>` (interactive), `tunlion exec <this> -- cmd`
        /// (one command) and `tunlion shell <this> --ssh` (real ssh). Enables the
        /// tunnel acceptor too (forward/netcat), so TUNLION_L2=1 is not needed.
        /// Strangers still can't get in (pairing is required). On Unix, without
        /// --shell-user the shell runs as you, so this also needs --i-know. On
        /// Windows, this serves the linked medium token (never the Administrator
        /// token, and never a fallback when there is no linked token); add
        /// --i-know to allow an owner-equivalent fallback. --shell-user is
        /// refused there.
        /// To allow single devices instead: `tunlion grant <device> shell`.
        #[arg(long)]
        shell: bool,
        /// Like --shell but ONLY for these devices (comma-separated petnames);
        /// every other device still needs an explicit `grant <dev> shell`.
        #[arg(long, value_name = "DEVICES")]
        shell_only: Option<String>,
        /// The shell program to spawn for PTY sessions (overrides platform default).
        /// Can carry args: `--shell-program "bash -l"`, `"pwsh -NoLogo"`.
        /// Persistent: use `tunlion set shell-program "<program>"` for the daemon.
        /// Env: `TUNLION_SHELL`.
        #[arg(long, value_name = "PROGRAM")]
        shell_program: Option<String>,
        /// Drop the web-shell / ssh PTY and `exec` commands to this non-root
        /// account (via `runuser`). STRONGLY recommended when `up` runs as root:
        /// without it, a granted device gets a shell as the up-process user
        /// (often root). Requires `up` to run as root (runuser is setuid).
        /// Exec uses this account's own HOME/USER/SHELL/XDG defaults; PATH
        /// remains the daemon's search path unless overridden per exec.
        /// Not implemented on Windows: `up` refuses it rather than serving the
        /// shell as the current account and calling it this user.
        #[arg(long, value_name = "USER")]
        shell_user: Option<String>,
        /// Serve the shell as yourself, knowingly: any device let in can do
        /// anything you can, including act as you with your tunlion keys.
        /// On Windows this waives the linked-medium-token requirement, allowing
        /// owner-equivalent (current-token) sessions; plain --shell stays on the
        /// linked medium token.
        #[arg(long)]
        i_know: bool,
        /// Internal: re-invoked after elevation to do the system-level install.
        #[arg(long, hide = true)]
        install_system: bool,
        /// When kernel TUN is unavailable, auto-start a SOCKS5 proxy on port
        /// 1080 so native tools (curl, ssh) can reach <peer>.mesh. Opt out
        /// with --no-proxy-fallback or `tunlion set auto-proxy off`.
        #[arg(long)]
        no_proxy_fallback: bool,
    },
    /// Show whether the daemon runs and what it received recently.
    ///
    /// Exits 0 when the daemon serving this config dir answers, 11 when no
    /// daemon serves it, 6 when one runs but does not answer in time, and 9
    /// when it answers but this device has no identity yet. `--json` exits
    /// with the same code, `ok` true exactly when it is 0.
    Status {
        /// Machine-readable JSON (for scripts), one line on stdout:
        /// {running, pid, devices, exposed, recent, ...}.
        #[arg(long)]
        json: bool,
    },
    // ── Advanced ────────────────────────────────────────────────────
    /// Stop the daemon
    ///
    /// It asks first. Without a terminal (a script, CI, or
    /// TUNLION_NONINTERACTIVE=1) there is nobody to ask, so pass `--yes`:
    ///   tunlion down --yes
    Down,
    /// Show the daemon's output: the journal when it runs as a systemd
    /// service, else {config}/daemon.log (written by `up --detach`), else the
    /// diagnostic timeline diag.jsonl as raw JSON lines.
    Logs {
        /// Follow the log as new lines arrive (like docker logs -f).
        #[arg(short = 'f', long)]
        follow: bool,
        /// Show only the last N lines before following/stopping (default 20;
        /// 0 = live only, never replay history). The log goes to stdout.
        #[arg(short = 'n', long, visible_alias = "lines", default_value_t = 20)]
        tail: usize,
    },
    ///
    /// No args at a terminal opens the settings menu; otherwise it prints all
    /// settings with their value, scope, and where each came from
    /// (env > peer > config > default). Strictly imperative: `set` only
    /// changes the key you name.
    #[command(
        hide = true,
        after_help = "\x1b[1mExamples:\x1b[0m\n  \
        tunlion set                          the settings menu (piped: every setting + where it came from)\n  \
        tunlion set auto-extract on          change one setting (partial, never resets others)\n  \
        tunlion set shell on --peer laptop   per-device override\n  \
        tunlion set drop-dir                 read one value (bare value on stdout when piped)\n  \
        tunlion set relay --unset            reset one setting to its default\n  \
        tunlion set --reset --yes            reset ALL settings to their defaults\n\n\
        Some keys: name, server, drop-dir, relay, auto-extract, shell, shell-user (`tunlion set` lists all)"
    )]
    Set {
        /// Setting name (run `tunlion set` to list them all)
        key: Option<String>,
        /// New value. `tunlion set` with no arguments opens the settings menu
        /// at a terminal and lists every setting otherwise; `tunlion set <key>`
        /// edits one at a terminal and reads it otherwise.
        value: Option<String>,
        /// Scope this change to one or more known devices (per-peer settings
        /// only). Comma-separated or repeatable: --peer a,b  or  --peer a --peer b
        #[arg(long, value_name = "DEVICE", value_delimiter = ',')]
        peer: Vec<String>,
        /// Show what would change without writing
        #[arg(long)]
        dry_run: bool,
        /// With a key: reset that one setting to its default (same as --unset).
        /// Without a key: reset ALL settings (global and per-device); asks
        /// first, and needs the global --yes from a pipe or CI.
        #[arg(long, conflicts_with = "value")]
        reset: bool,
        /// Reset this one setting to its default; with --peer, remove just that
        /// device's override.
        #[arg(long, requires = "key", conflicts_with_all = ["value", "reset"])]
        unset: bool,
        /// Prefer strength: hard (always prefer, even if slower). `prefer` only.
        #[arg(long, conflicts_with = "soft")]
        hard: bool,
        /// Prefer strength: soft (prefer unless much faster), the default.
        /// `prefer` only.
        #[arg(long, conflicts_with = "hard")]
        soft: bool,
    },
    // ── Mesh ────────────────────────────────────────────────────────
    /// Show this machine's overlay address, or a device's info
    #[command(next_help_heading = "Mesh")]
    Addr {
        /// Device name to show info for (omit for this machine's address).
        device: Option<String>,
        /// Print the IPv4 overlay address (dual-stack) instead of the IPv6 one.
        #[arg(long)]
        v4: bool,
    },
    // ── Identity ────────────────────────────────────────────────────
    /// Manage your user identity (key + device certs)
    ///
    /// `tunlion id --json` reports this device's `name`, its identity
    /// `fingerprint` and `role` (owner or joined device), and on the owner
    /// the devices it certified.
    #[command(next_help_heading = "Identity")]
    Id {
        #[command(subcommand)]
        action: Option<IdAction>,
    },
    /// Raw config escape hatch (key value lines in ~/.config/tunlion/config).
    /// Prefer `tunlion set`; this is kept for scripts that wrote it directly.
    #[command(hide = true)]
    Config {
        key: Option<String>,
        value: Option<String>,
    },
    /// Update tunlion to the latest release
    #[command(hide = true)]
    Update {
        /// Check only; don't install
        #[arg(long)]
        check: bool,
        /// Include prerelease (beta) builds
        #[arg(long)]
        beta: bool,
    },
    /// Generate shell completions (bash, zsh, fish, elvish, powershell)
    #[command(hide = true)]
    Completions { shell: clap_complete::Shell },
    /// Print the manual. On a TTY, shows readable help; piped, emits roff
    /// (for `tunlion man > tunlion.1`). `tunlion man routing` shows the
    /// connection & interface selection model.
    #[command(hide = true)]
    Man {
        /// Manual page: routing, or omit for the full man page
        page: Option<String>,
    },
    /// Forward a local port to a known peer's port.
    ///
    /// Local TCP listener; each connection becomes one stream to the peer's
    /// localhost:<rport>.
    Forward {
        /// `<device>:<port>` to tunnel to (e.g. laptop:5432); the local port is
        /// the same as the remote one unless --lport says otherwise.
        target: String,
        /// Override the local listen port.
        #[arg(long)]
        lport: Option<u16>,
        /// Pipe instead of listen: attach stdin/stdout to the peer's port (the
        /// `netcat` shape, used as an ssh ProxyCommand). This is the transport
        /// an external process expects on its own stdio.
        #[arg(long)]
        stdio: bool,
        /// Run a local SOCKS5 proxy for mesh access from any app.
        #[arg(long)]
        socks: bool,
        /// SOCKS5 proxy port (default: 1080)
        #[arg(long, default_value_t = 1080)]
        port: u16,
        /// Proxy bind address (default: 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// HTTP CONNECT proxy port (0 = disabled)
        #[arg(long, default_value_t = 0)]
        http_port: u16,
        /// Allow --bind to a non-loopback address (the proxy is then reachable
        /// from the network, guarded only by its password). Refused without it.
        #[arg(long)]
        allow_remote: bool,
    },
    /// Internal Windows pseudoconsole relay. Runs under the target user token.
    #[command(hide = true, name = "__win-pty-relay")]
    WinPtyRelay {
        #[arg(long)]
        cols: u16,
        #[arg(long)]
        rows: u16,
        #[arg(long)]
        resize: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Internal Windows relay smoke test. Only exists in test-hooks builds;
    /// refuses off Windows (platform::win_pty_smoke).
    #[cfg(feature = "test-hooks")]
    #[command(hide = true, name = "__win-pty-smoke")]
    WinPtySmoke {
        /// `owner-equivalent` (always available) or `standard` (needs a linked token when elevated).
        #[arg(long, default_value = "owner-equivalent")]
        mode: String,
    },
    /// (hidden for one release) The netcat shape moved into `forward --stdio`.
    #[command(hide = true)]
    Netcat {
        /// Known device (petname) whose port to reach
        peer: String,
        /// Remote port on the peer's localhost
        rport: u16,
    },
    /// Publish a local port on this device's mesh address (peers reach it at
    /// <this-device>.mesh:<port>), like a Tailscale-served port.
    ///
    /// The daemon binds the overlay address (a private ULA, reachable only over
    /// the mesh) and forwards each connection to a local target. Needs L3 up
    /// (`tunlion set tun-addr auto`). Persists across restarts.
    ///
    /// Use `tunlion expose <port> --off` to stop exposing a port.
    Expose {
        /// Port to publish on the overlay. Omit together with --list or --off.
        port: Option<u16>,
        /// Local target: host:port, a bare port (127.0.0.1:PORT), or a bare host
        #[arg(long, value_name = "HOST:PORT")]
        to: Option<String>,
        /// Restrict to these paired devices (petnames, comma-separated). Default: any.
        #[arg(long, value_name = "DEVICE", value_delimiter = ',')]
        peer: Vec<String>,
        /// List exposed ports and exit.
        #[arg(long)]
        list: bool,
        /// Stop exposing the given port (replaces `tunlion unexpose`).
        #[arg(long)]
        off: bool,
    },
    /// Reach a peer: check whether it is reachable, and how (direct/relay + rtt).
    ///
    /// To TUNNEL to a peer's port, use `tunlion forward <device>:<port>`.
    #[command(next_help_heading = "Mesh")]
    Reach {
        /// Device to probe (omit for the environment preflight).
        dev: Option<String>,
        /// Keep probing (one line a second) until the link is direct: exit 0 on
        /// the first direct path, exit 5 if it is still on a relay at --timeout,
        /// exit 6 if there is no link at all (the peer is offline).
        #[arg(long)]
        until_direct: bool,
        /// Seconds to wait (default 30): for the peer to answer, or with
        /// --until-direct for a direct path. An unreachable peer exits 6.
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Moved to `forward --socks`. Kept hidden so the old form teaches.
        #[arg(long, hide = true)]
        socks: bool,
    },
    /// Diagnose connect health: where SSH/L2 establishment is slow or stalls.
    ///
    /// With a device: run an "establish then drop" probe and print the per-phase
    /// ladder + verdict. Without a device: environment preflight.
    Doctor {
        /// Known device (petname) to probe; omit for environment preflight
        device: Option<String>,
        /// Repeat the probe until interrupted-ish (a bounded default count)
        #[arg(long)]
        watch: bool,
        #[arg(long)]
        repeat: Option<u32>,
        /// Seconds to wait for the device's probe (default 30). An offline
        /// device exits 6, an unreachable tunlion server 7.
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Machine-readable JSON output (for scripting)
        #[arg(long)]
        json: bool,
    },
    /// Grant a known device a capability (deny-by-default). `shell` permits
    /// seamless `tunlion shell --ssh` into THIS machine, a separate consent from
    /// file transfer; pairing alone never yields a shell.
    ///
    /// `tunlion grant <device> <capability>`, or `tunlion grant --tag <tag>
    /// <capability>` to grant every device carrying that tag. `--for 7d` sets
    /// when it ends (`--for never` for no end).
    Grant {
        /// Known device (petname). Omit it when --tag is given.
        #[arg(value_name = "DEVICE")]
        device: Option<String>,
        /// Capability to grant (e.g. `shell`, or `route:10.0.0.0/24`)
        #[arg(value_name = "CAPABILITY")]
        capability: Option<String>,
        /// Target a tag instead of a device
        #[arg(long)]
        tag: Option<String>,
        /// Grant to the device's USER key instead: every device that user has
        /// certified receives it (for your own fleet, that is every device).
        #[arg(long, conflicts_with = "tag")]
        user: bool,
        /// Owner device only: grant it on ANOTHER of your devices instead of
        /// this one. Signed by your owner key and delivered to that device; it
        /// applies there to DEVICE as a device of yours, and a deny recorded on
        /// that device still wins. `tunlion grant laptop shell --on server`.
        #[arg(long, value_name = "DEVICE", conflicts_with_all = ["tag", "user"])]
        on: Option<String>,
        /// When this access ends: a duration from now (30m, 1h, 7d) or
        /// `never`. An earlier end applies at once. A later end, or never,
        /// applies when the access is to this device; with --on it is that
        /// device's to give, so it is refused and nothing changes. On an
        /// invited device this moves its invitation end. Known limit: a
        /// daemon run with blanket `up --shell` admits every device to shell
        /// whatever end is set (#244); give shell per device instead.
        #[arg(long = "for", value_name = "DURATION", conflicts_with_all = ["tag", "user"])]
        for_: Option<String>,
    },
    /// Revoke one capability from a known device. To move a device a whole
    /// step (cut off, paired, your device, your device + shell), use
    /// `tunlion demote` / `tunlion promote`.
    Revoke {
        /// Known device (petname)
        device: String,
        /// Capability to revoke (e.g. `shell`)
        capability: Option<String>,
        /// Revoke a user-wide grant (one made with `grant --user`), which
        /// removes it from every device of that user.
        #[arg(long)]
        user: bool,
        /// Owner device only: withdraw a grant made with `grant --on DEVICE`.
        #[arg(long, value_name = "DEVICE", conflicts_with = "user")]
        on: Option<String>,
    },
    /// Move a device one step up its ladder: cut off > paired > your device >
    /// your device + shell. `--to` jumps. At a terminal with no device, pick
    /// one. Someone else's device moves through capability presets instead.
    Promote {
        /// Known device (petname); omit at a terminal to pick one
        device: Option<String>,
        /// Jump to a rung: cut, paired, device or shell
        #[arg(long, value_name = "RUNG")]
        to: Option<String>,
        /// Machine-readable JSON result
        #[arg(long)]
        json: bool,
    },
    /// Move a device one step down its ladder: your device + shell > your
    /// device > paired > cut off. `--to cut` cuts it off now.
    Demote {
        /// Known device (petname); omit at a terminal to pick one
        device: Option<String>,
        /// Jump to a rung: cut, paired, device or shell
        #[arg(long, value_name = "RUNG")]
        to: Option<String>,
        /// Machine-readable JSON result
        #[arg(long)]
        json: bool,
    },
    /// Mount a remote directory over Tunlion's native filesystem protocol.
    /// Read-only is the default; the remote share root and grant remain authoritative.
    Mount {
        /// Known device (petname) to mount from
        peer: Option<String>,
        /// Remote directory path
        remote: Option<String>,
        /// Local mount point (default: ~/Tunlion Mounts/<device>/<remote>)
        local: Option<String>,
        /// Permit writes when the remote grant also allows them. Read-only is the default.
        #[arg(long)]
        read_write: bool,
        /// Extra sshfs options (comma-separated)
        #[arg(long, hide = true)]
        options: Option<String>,
        /// Run sshfs in the foreground (blocks terminal)
        #[arg(long, hide = true)]
        foreground: bool,
        /// Auto-restore this mount on daemon start (off by default)
        #[arg(long, hide = true)]
        save_auto: bool,
        /// List all tunlion mounts and their status
        #[arg(long)]
        list: bool,
        /// Check if a mount is healthy
        #[arg(long, value_name = "PATH")]
        check: Option<String>,
        /// Save current mounts as a named profile
        #[arg(
            long = "save-profile",
            alias = "save",
            value_name = "NAME",
            hide = true
        )]
        save_profile: Option<String>,
        /// Apply a saved mount profile
        #[arg(
            long = "apply-profile",
            alias = "apply",
            value_name = "NAME",
            hide = true
        )]
        apply_profile: Option<String>,
        /// List saved mount profiles
        #[arg(long, hide = true)]
        profiles: bool,
        /// Delete a saved mount profile
        #[arg(long, value_name = "NAME", hide = true)]
        delete_profile: Option<String>,
        /// Unmount a tunlion mount point (replaces `tunlion unmount`).
        #[arg(long, value_name = "PATH")]
        off: Option<String>,
    },
    /// Sync files to/from a peer via rsync over the mesh.
    ///
    /// Requires rsync on both ends. Uses `tunlion shell --ssh` as the remote shell,
    /// so the same transport and bootstrap logic applies.
    #[command(hide = true)]
    Backup {
        /// Known device (petname) to back up from/to
        peer: String,
        /// Source path (local or remote as peer:path)
        source: String,
        /// Destination path (local or remote as peer:path)
        dest: String,
        /// Exclude files matching pattern (repeatable)
        #[arg(long)]
        exclude: Vec<String>,
        /// Show what would be transferred without doing it
        #[arg(long)]
        dry_run: bool,
        /// Delete extraneous files in destination
        #[arg(long)]
        delete: bool,
        /// Extra rsync options (space-separated)
        #[arg(long)]
        options: Option<String>,
    },
    /// Run a command on a device. The argument vector crosses exactly;
    /// opt into a shell explicitly with --shell (never implied).
    Exec {
        /// Known device (petname) to run on
        peer: Option<String>,
        /// Run under `/bin/sh -c` (cmd /C on Windows) instead of direct spawn
        #[arg(long)]
        shell: bool,
        /// Allocate a pty instead of pipes (refused loudly until supported)
        #[arg(long)]
        tty: bool,
        /// Working directory on the remote (default: the account's home)
        #[arg(long, value_name = "DIR")]
        cwd: Option<PathBuf>,
        /// Extra environment as KEY=VALUE (repeatable; account/platform
        /// essentials already pass, but secret/session variables do not).
        /// PATH stays the daemon's search path unless overridden here.
        #[arg(long, value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// If refused, ask the device's owner for shell access and wait up to
        /// 2 minutes for the answer (a terminal offers this as a menu)
        #[arg(long)]
        request: bool,
        /// With --request: how long to ask for. 30m, 3h, 2d, 2w, never, or
        /// "until 2026-12-15" / "until fri 18:00" (UTC). Default 1h
        #[arg(long = "for", value_name = "WINDOW", requires = "request")]
        for_: Option<String>,
        /// The command and its arguments, passed exactly (trailing)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Update a directory on a paired device from a local one; only changed chunks move.
    ///
    /// One-way: new and changed files go to the device. A file deleted here is
    /// NOT deleted there unless you pass --delete; without it, the summary
    /// counts the files that exist only on the device. The receiver's `tunlion up` writes under its drop directory, so
    /// <remote-dir> is relative to (or absolute within) that directory. The
    /// receiver's consent is the existing pairing and transfer grant: there is
    /// no prompt on either end. Re-running after an interruption moves only
    /// what is still missing.
    Sync {
        /// Local directory to copy from
        local: PathBuf,
        /// Destination as <device>:<remote-dir>
        dest: String,
        /// Remove files on the device that are not in the local directory
        #[arg(long)]
        delete: bool,
        /// Print the plan (what would move) and move nothing
        #[arg(long, short = 'n')]
        dry_run: bool,
        /// Machine output as NDJSON: one record per file as it happens, then
        /// the summary. (`--json` prints one document with the files listed.)
        #[arg(long)]
        json_lines: bool,
    },
    /// Open a shell on a device.
    ///
    // #234: this said "The peer must explicitly authorize shell", which reads as
    // per-device and is why `up --shell` surprised people: one flag on the
    // acceptor admits every paired device, present and future. The behaviour is
    // deliberate (see ShellPolicy::All); the sentence describing it was not.
    // Rationale lives here, in a comment. The doc line below is what a user
    // reads, so it states the two ways in and nothing else.
    /// Default: Tunlion's native PTY. The peer must authorize shell, either
    /// per-device with `grant <device> shell`, or for every paired device at
    /// once by serving `up --shell` (use `up --shell-only a,b` to scope it).
    /// With `--ssh`: runs your real ssh over the data channel via ProxyCommand
    /// (reuses your keys, known_hosts, and ~/.ssh/config).
    Shell {
        /// Known device (petname) to open a shell on
        peer: Option<String>,
        /// Use real ssh (ProxyCommand over tunlion) instead of the native PTY
        #[arg(long, hide = true)]
        ssh: bool,
        /// If refused, ask the device's owner for shell access and wait up to
        /// 2 minutes for the answer (a terminal offers this as a menu)
        #[arg(long)]
        request: bool,
        /// With --request: how long to ask for. 30m, 3h, 2d, 2w, never, or
        /// "until 2026-12-15" / "until fri 18:00" (UTC). Default 1h
        #[arg(long = "for", value_name = "WINDOW", requires = "request")]
        for_: Option<String>,
        /// Extra args passed through to ssh (only with --ssh)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List, approve, or deny pending consent requests from peers.
    ///
    /// `tunlion requests --json` prints one line for a program to read: the
    /// asks waiting on you, devices online and total (online is null when no
    /// daemon answers), and whose access here ends within 7 days. It reads
    /// this device's stores directly, so it needs no daemon, and writes
    /// nothing.
    Requests {
        #[command(subcommand)]
        action: Option<RequestsAction>,
    },
    /// Wipe this machine's tunlion state (clean slate). DESTRUCTIVE.
    ///
    /// Removes the local identity + overlay keys, the paired-device store, the
    /// capability store, pending consent requests, and the managed ssh material
    /// (private key, known_hosts, bootstrap cache), and strips the
    /// tunlion-managed blocks it installed in ~/.ssh/authorized_keys. Your own
    /// ssh keys and any non-tunlion lines in authorized_keys are left untouched.
    /// Stop the daemon first (`tunlion down`); reset refuses while it runs.
    ///
    /// Pass the global `-y`/`--yes` to skip the confirmation prompt (required
    /// from a non-TTY / scripts).
    Reset,
    // ── Agents ──────────────────────────────────────────────────────
    /// Teach your AI agent tunlion: install the bundled agent skill (opt-in).
    ///
    /// The skill is a SKILL.md that tells an agent (Claude Code, or any tool
    /// reading ~/.agents/skills) which tunlion commands to run and how to read
    /// their exit codes. This binary carries the copy that matches it. Nothing
    /// installs it but this command: not init, not up, not the install scripts.
    #[command(next_help_heading = "Agents")]
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
    /// Open the dashboard: this device's devices, people, codes and asks on
    /// one screen in your browser.
    ///
    /// It is served by this device, on 127.0.0.1 only, through a link that
    /// works once. Every change it makes is a local
    /// write on this machine, the same as running the command here.
    ///
    /// On macOS and Windows the browser is given an owner-only page that
    /// forwards to the link, deleted once it is used; on Linux the link is
    /// opened directly. The link expires 30 seconds after it is opened for
    /// you, or 10 minutes after it is printed for you to copy. Signing in
    /// from another user's account on this machine is refused.
    ///
    /// With --json (for a program that starts it, such as a desktop app) it
    /// opens no browser and prints one line on stdout once it listens,
    /// {"api_version":N,"port":P,"url":"http://127.0.0.1:P/#k=<secret>"}, and
    /// nothing else on stdout. The secret is only in that line's URL fragment
    /// and works once. Then it serves until stopped, or, when its stdin is
    /// not a terminal, until stdin closes (the program that started it
    /// exited): then it cancels a waiting code and closes its port.
    Dashboard {
        /// Print the link instead of opening a browser.
        #[arg(long)]
        no_open: bool,
        /// Listen on this port instead of a random one.
        #[arg(long)]
        port: Option<u16>,
    },
    // ── Learn ───────────────────────────────────────────────────────
    /// A guided tour you follow in this terminal: sample commands, played offline.
    ///
    /// Each step shows a real tunlion command (send by code, pair, shell, forward,
    /// an invitation that expires on time, cutting a device off). Type it, or
    /// press Enter and it is typed for you. Every peer and output line is
    /// simulated: nothing touches the network, an account, or this machine's
    /// tunlion identity and settings.
    ///
    /// Needs a terminal. --auto plays the whole tour without input, for a
    /// recording or a pipe.
    Demo {
        /// Play the whole tour without input (for recordings and pipes).
        #[arg(long)]
        auto: bool,
        /// Start at this step (1 is the first).
        #[arg(long, value_name = "N")]
        step: Option<usize>,
        /// Pace: 1 is normal, 2 twice as fast, 0 plays without pauses.
        #[arg(long, value_name = "X", default_value_t = 1.0)]
        speed: f64,
        /// No animation (also TUNLION_REDUCED_MOTION=1).
        #[arg(long)]
        reduced_motion: bool,
    },
}

/// `tunlion skill` actions.
#[derive(Subcommand)]
pub(crate) enum SkillAction {
    /// Print the bundled SKILL.md to stdout.
    Show,
    /// Write <skills>/tunlion/SKILL.md plus a `.tunlion-skill` marker.
    ///
    /// With no target flag: into each of ~/.claude/skills and ~/.agents/skills
    /// whose parent (~/.claude, ~/.agents) exists. A directory this command
    /// installed before is replaced (an update); any other existing
    /// <skills>/tunlion is refused unless --force.
    Install {
        #[command(flatten)]
        target: SkillTargets,
        /// Overwrite an existing <skills>/tunlion that tunlion did not install.
        #[arg(long)]
        force: bool,
    },
    /// Remove the skill, only where this command installed it (the marker).
    ///
    /// With no target flag: looks in both ~/.claude/skills and ~/.agents/skills.
    Uninstall {
        #[command(flatten)]
        target: SkillTargets,
    },
}

/// Where `tunlion skill install` / `uninstall` act. Combinable.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct SkillTargets {
    /// Claude Code's skills directory, ~/.claude/skills.
    #[arg(long)]
    pub(crate) claude: bool,
    /// The shared agents skills directory, ~/.agents/skills.
    #[arg(long)]
    pub(crate) agents: bool,
    /// Any skills directory (the skill goes in <PATH>/tunlion).
    #[arg(long, value_name = "PATH")]
    pub(crate) dir: Option<PathBuf>,
}

/// User identity management: generate the identity key, show the fingerprint,
/// certify a known device so peers can verify it belongs to the same person.
#[derive(Subcommand)]
pub(crate) enum IdAction {
    /// Show the user identity fingerprint + certified devices.
    Show,
    /// Restore an identity from its 12-word recovery phrase.
    Recover {
        /// Read recovery words from an owner-only regular file.
        #[arg(long, value_name = "PATH", conflicts_with = "words_fd")]
        words_file: Option<PathBuf>,
        /// Read recovery words from an already-open file descriptor.
        #[arg(long, value_name = "FD", conflicts_with = "words_file")]
        words_fd: Option<i32>,
    },
}

/// `tunlion debug ...`: read-only operator checks.
#[derive(Subcommand)]
pub(crate) enum DebugAction {
    /// For every device and capability, what the gates allow now under the
    /// earliest-end rule and under the rule before it, and each side's end.
    /// Reads devices.json and caps.json; writes nothing.
    GateDiff {
        /// One JSON line instead of the text report
        #[arg(long)]
        json: bool,
    },
}

/// Consent request management: list, approve, or deny pending requests.
#[derive(Subcommand)]
pub(crate) enum RequestsAction {
    /// List pending requests (default: pending-only; --all for full history).
    List {
        /// Show all requests including approved/denied/expired
        #[arg(long)]
        all: bool,
    },
    /// Approve a pending request by id and grant the capability.
    ///
    /// With no flags it grants exactly what was asked, for the window the
    /// asker asked for (1h when it named none), and says which window it
    /// chose. An ask for NO END is never granted by a bare approve: a terminal
    /// asks to confirm, and anything else needs `--for never`.
    #[command(after_help = crate::schema::epilogue("requests approve"))]
    Approve {
        /// Request id (the number, or the signed request's hex id, `tunlion requests` shows)
        id: String,
        /// A signed request: grant longer than it asked.
        #[arg(long)]
        widen: bool,
        /// A signed request for another device: queue the answer for `tunlion pending confirm`.
        #[arg(long)]
        queue: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
        /// Capability to grant (default: the one asked for; must match it)
        #[arg(long)]
        allow: Option<String>,
        /// How long: 30m, 1h, 2d, 2w, never, "until fri 18:00" (default: what
        /// was asked, else 1h)
        #[arg(long = "for")]
        duration: Option<String>,
    },
    /// Deny a pending request by id.
    #[command(alias = "decline")]
    Deny {
        /// Request id
        id: String,
        /// A signed request for another device: queue the answer.
        #[arg(long)]
        queue: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
}

/// Petname management (C12): names are LOCAL aliases for pair secrets, the
/// secret is the identity, the name is yours to fix when you mislabel one.
#[derive(Subcommand)]
pub(crate) enum DevicesAction {
    /// Forget a device: deletes the secret; it can no longer find you
    Forget { name: String },
    /// Rename your local alias (the other side is unaffected)
    Rename { old: String, new: String },
    /// Vouch between two known devices: mints a fresh secret and delivers it
    /// to both over verified channels (run on the device that knows both)
    Vouch { a: String, b: String },
}

/// Shared owner-proof authentication flags for `owner` and `pending confirm`.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct OwnerAuthArgs {
    /// Read the 12-word recovery phrase piped on stdin: only `-` is accepted,
    /// never a file path (the phrase is never stored).
    #[arg(long, value_name = "-", value_parser = crate::owner_proof::phrase_source_stdin_only)]
    pub(crate) phrase_file: Option<String>,
    /// Sign using this device's rank-1 owner-device key.
    #[arg(long, conflicts_with_all = ["phrase_file", "assertion_file"])]
    pub(crate) owner_device: bool,
    /// Sign using a WebAuthn P-256 assertion JSON file.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["phrase_file", "owner_device"])]
    pub(crate) assertion_file: Option<PathBuf>,
    /// WebAuthn relying-party domain (self-hosters; default: tunlion.autumated.com).
    #[arg(long, value_name = "HOST")]
    pub(crate) rp_id: Option<String>,
    /// Additional allowed WebAuthn origin URL.
    #[arg(long, value_name = "URL")]
    pub(crate) origin: Option<String>,
    /// Require WebAuthn user verification (PIN/biometric) in addition to touch.
    #[arg(long)]
    pub(crate) require_uv: bool,
    /// Print the WebAuthn challenge for this action without modifying the store.
    #[arg(long)]
    pub(crate) challenge: bool,
    /// Passkey P-256 public key (33-byte SEC1 compressed hex) when computing --challenge.
    #[arg(long, value_name = "HEX")]
    pub(crate) passkey: Option<String>,
}

/// `tunlion key ...`: auth keys (owner proof).
#[derive(Subcommand, Clone, Debug)]
pub(crate) enum KeyAction {
    /// Create an auth key with owner proof. Prints its tlk_ token once.
    Create {
        /// A group the joining devices go into (repeatable). Key-joined
        /// devices are in these groups only, never in Everyone.
        #[arg(long = "group", value_name = "NAME")]
        groups: Vec<String>,
        /// How many devices may join with it (default 1).
        #[arg(long, value_name = "N")]
        uses: Option<u64>,
        /// Any number of devices may join with it until it expires.
        #[arg(long)]
        reusable: bool,
        /// When it stops admitting: a duration (30d, 12h) or a UTC date
        /// (2026-12-31). Default 90d.
        #[arg(long, value_name = "WHEN")]
        expires: Option<String>,
        /// A joined device's membership ends on `tunlion down`, or after 30
        /// minutes in which no owner-enrolled member hears from it.
        #[arg(long)]
        ephemeral: bool,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Revoke an auth key: no new device can join with it. Devices it already
    /// joined stay until you remove them.
    Revoke {
        /// The key ID (16 hex characters, from `tunlion keys`).
        #[arg(value_name = "KEY_ID")]
        key_id: String,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
}

/// `tunlion owner ...`: credential management (never batched).
#[derive(Subcommand, Clone, Debug)]
pub(crate) enum OwnerAction {
    /// List owner credentials and whether the recovery phrase can be removed.
    List,
    /// Show access store status, credentials summary, and history capacity.
    Status,
    /// Scan and rewrite the local access object log, dropping corrupt frames.
    Repair,
    /// Add a rank-2 P-256 passkey or security key credential (requires rank-2 proof).
    AddPasskey {
        /// 33-byte SEC1 compressed P-256 public key in hex (66 hex chars).
        #[arg(value_name = "HEX")]
        public_key: String,
        /// Human label for this passkey or security key.
        #[arg(long, default_value = "passkey")]
        label: String,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Add a rank-1 owner-device credential.
    AddDevice {
        /// Human label for this owner device.
        #[arg(long, default_value = "owner-device")]
        label: String,
        /// Target device Ed25519 key (64 hex chars; defaults to this device).
        #[arg(long, value_name = "HEX")]
        device_key: Option<String>,
        /// Existing Ed25519 public key (64 hex chars) for a remote device.
        #[arg(long, value_name = "HEX")]
        public_key: Option<String>,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Remove an owner credential (requires another rank-2 owner key).
    Remove {
        /// Credential public key hex (64 hex Ed25519 or 66 hex compressed P-256).
        #[arg(value_name = "HEX")]
        key: String,
        #[command(flatten)]
        auth: OwnerAuthArgs,
    },
    /// Generate a single-use per-device join code (`tljoin1-...`) for this mesh.
    JoinCode {
        /// Human label for the device joining with this code.
        #[arg(long = "for")]
        label: Option<String>,
        /// Validity period in seconds (default: 300).
        #[arg(long, default_value_t = 300)]
        expires_secs: u64,
    },
    /// Wait for devices running `tunlion join <code>`, enrol them, and deliver the mesh bundle.
    ///
    /// At a terminal it shows each device's name and full key and signs the
    /// Enrol(s) once you confirm. Without the prompt (no terminal, --json or
    /// --yes) it signs nothing: it needs --expect-key for every device, queues
    /// the Enrol(s) for `tunlion pending confirm`, and delivers the bundle on a
    /// later run once the enrolment is confirmed.
    AcceptJoin {
        #[command(flatten)]
        auth: OwnerAuthArgs,
        /// Wait until N devices verify (defaults to all currently active codes).
        #[arg(long, value_name = "N")]
        expect: Option<usize>,
        /// Expected joining device key fingerprint (64-hex, repeatable), as
        /// `tunlion join` prints it. Required whenever the confirmation prompt
        /// is not shown, including with --yes (which skips only the prompt).
        #[arg(long = "expect-key", value_name = "HEX")]
        expect_keys: Vec<String>,
        /// Seconds to listen before timing out (default: 300).
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
}

/// `tunlion pending ...`: queued owner changes signed together as a batch.
#[derive(Subcommand, Clone, Debug)]
pub(crate) enum PendingAction {
    /// List queued owner changes and whether remote review is default.
    List,
    /// Queue an owner-proof change (credentials are refused).
    Add {
        #[command(subcommand)]
        action: PendingAddAction,
    },
    /// Review and confirm queued changes together as one signed batch.
    Confirm {
        #[command(flatten)]
        auth: OwnerAuthArgs,
        /// Inspect every item individually before confirming.
        #[arg(long)]
        review: bool,
    },
    /// Discard all queued pending changes.
    Clear,
}

/// Operations that may be placed in the pending batch queue.
#[derive(Subcommand, Clone, Debug)]
pub(crate) enum PendingAddAction {
    /// Queue a grant (`all`, `group:<name>`, `device:<hex>`, or `mesh:<hex>`).
    Grant {
        #[arg(long)]
        from: String,
        #[arg(long)]
        verb: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        until: Option<u64>,
    },
    /// Queue tagging a device into a group.
    Tag {
        #[arg(value_name = "DEVICE_HEX")]
        device_key: String,
        #[arg(value_name = "GROUP")]
        group: String,
    },
    /// Queue enrolling a device into the mesh with owner proof.
    Enrol {
        #[arg(value_name = "DEVICE_HEX")]
        device_key: String,
        #[arg(long)]
        until: Option<u64>,
    },
    /// Queue freezing a device.
    Freeze {
        #[arg(value_name = "DEVICE_HEX")]
        device_key: String,
    },
    /// Queue a remote `never` switch for a device and verb (`files`, `folders`, `shell`).
    Never {
        #[arg(value_name = "DEVICE_HEX")]
        device_key: String,
        #[arg(value_name = "VERB")]
        verb: String,
    },
    /// Queue revoking a grant by its 64-hex object hash.
    Revoke {
        #[arg(value_name = "HASH_HEX")]
        grant_hash: String,
    },
    /// Queue any batchable object by kind and canonical CBOR body hex.
    Object {
        #[arg(value_name = "KIND")]
        kind: String,
        #[arg(value_name = "BODY_CBOR_HEX")]
        body_cbor_hex: String,
    },
}

#[cfg(test)]
mod tests {
    use crate::{Cli, EXAMPLES};

    #[test]
    fn help_banner_agrees_with_clap_visibility() {
        // 0.8.5 (rec 5): the help COMMANDS banner is a hand-written list and a
        // second source of truth. This test is the enforcement: every clap-
        // visible subcommand appears in the banner, and every leading verb in
        // the banner's COMMANDS section is a clap-visible subcommand. A command
        // hidden from clap must not appear as discoverable, and a visible one
        // must be listed. (Deriving the banner from clap outright is awkward
        // because it is a grouped static const; the agreement test is the
        // accepted second best.)
        use clap::CommandFactory;
        let cmd = Cli::command();
        let visible: std::collections::HashSet<String> = cmd
            .get_subcommands()
            .filter(|sc| !sc.is_hide_set())
            .map(|sc| sc.get_name().to_string())
            .collect();
        // Every visible subcommand is in the banner.
        for name in &visible {
            assert!(
                EXAMPLES.contains(name.as_str()),
                "visible command '{name}' must appear in the help banner"
            );
        }
        // Every leading verb in the banner's COMMANDS section is visible.
        let section = EXAMPLES.split("\nEXAMPLES").next().unwrap_or(EXAMPLES);
        for line in section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("COMMANDS") {
                continue;
            }
            let first = trimmed.split_whitespace().next().unwrap_or("");
            let verb = first.trim_end_matches(':');
            // Group headings in the banner (Start/Share/Serve/Devices/Mesh/
            // Agents/Learn) are not commands.
            if matches!(verb, "Start" | "Share" | "Serve" | "Devices" | "Mesh" | "Agents" | "Learn") {
                continue;
            }
            if verb.is_empty() || verb.starts_with("add") || verb.starts_with("up") {
                continue; // `add --for`, `add <code>`, `up --install` all key off add/up
            }
            assert!(
                visible.contains(verb),
                "banner lists '{verb}' but clap hides it; a command that works must be discoverable or deliberately removed"
            );
        }
    }

    fn parse(words: &[&str]) -> Result<Cli, clap::Error> {
        use clap::Parser;
        Cli::try_parse_from(std::iter::once("tunlion").chain(words.iter().copied()))
    }

    /// Every `tunlion ...` line in README.md's fenced blocks is a command this
    /// build accepts, and does what its comment says where that is checkable.
    /// The README had `tunlion forward 5432 dovm:5432` (does not parse),
    /// `tunlion mount dovm:~/data ./data` (parses, mounts the wrong thing) and
    /// `tunlion up  # receive in the background` (runs attached).
    #[test]
    fn readme_commands_parse_and_mean_what_they_say() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../README.md");
        let readme = std::fs::read_to_string(&path).expect("README.md next to cli/");
        let mut in_fence = false;
        let mut checked = 0;
        for line in readme.lines() {
            let t = line.trim();
            if t.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if !in_fence || !t.starts_with("tunlion ") {
                continue;
            }
            let (cmd, comment) = match t.split_once(" #") {
                Some((c, rest)) => (c.trim(), rest),
                None => (t, ""),
            };
            if cmd.contains('<') {
                continue; // a placeholder, not a runnable command
            }
            let words: Vec<&str> = cmd.split_whitespace().skip(1).collect();
            let cli = parse(&words)
                .unwrap_or_else(|e| panic!("README command does not parse: `{cmd}`\n{e}"));
            match cli.cmd {
                Some(crate::Cmd::Up { install, detach, .. }) if comment.contains("background") => {
                    assert!(
                        install || detach,
                        "README says `{cmd}` runs in the background, but plain `up` runs attached"
                    );
                }
                // `<device>:<path>` is only split when no remote is given; with
                // one, the whole `dev:path` would be taken as the device name.
                Some(crate::Cmd::Mount { peer: Some(ref p), remote: Some(_), .. }) => {
                    assert!(!p.contains(':'), "README `{cmd}`: device '{p}' is not a device name");
                }
                _ => {}
            }
            checked += 1;
        }
        assert!(checked >= 8, "found only {checked} README commands; did the fences move?");
    }

    /// The global --json help names exactly the commands that honour it.
    #[test]
    fn json_help_lists_exactly_the_supported_commands() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let help = cmd
            .get_arguments()
            .find(|a| a.get_id() == "json")
            .and_then(|a| a.get_long_help().or(a.get_help()))
            .expect("--json has help")
            .to_string();
        let list = help
            .split("supports it:")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .expect("the --json help lists the supporting commands");
        let names: Vec<String> = list
            .replace(" and ", ", ")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(names.len() >= 5, "parsed {names:?} from {help:?}");
        fn sample<'a>(name: &'a str) -> Vec<&'a str> {
            match name {
                "sync" => vec!["sync", ".", "laptop:dir"],
                "skill" => vec!["skill", "show"],
                "update" => vec!["update", "--check"],
                "key" => vec!["key", "revoke", "0011223344556677"],
                "tag" => vec!["tag", "pop-os", "servers"],
                "allow" => vec!["allow", "laptops", "shell", "servers"],
                "block" | "unblock" => vec![name, "pop-os", "shell"],
                "ask" => vec!["ask", "pop-os", "shell"],
                other => vec![other],
            }
        }
        for name in &names {
            let cli = parse(&sample(name))
                .unwrap_or_else(|e| panic!("--json help names `{name}`, which does not parse: {e}"));
            let c = cli.cmd.expect("a subcommand");
            assert!(
                crate::dispatch::json_supported(&c),
                "--json help names `{name}` but dispatch refuses --json for it"
            );
        }
        let down = parse(&["down"]).unwrap().cmd.unwrap();
        assert!(!crate::dispatch::json_supported(&down));
        assert!(!names.iter().any(|n| n == "down"));
    }

    /// `grant --tag <tag> <capability>` works as the help says: the device is
    /// optional with --tag (it was a required positional, so the documented
    /// form was a parse error).
    #[test]
    fn grant_takes_a_tag_instead_of_a_device() {
        use crate::dispatch::grant_operands;
        let get = |words: &[&str]| match parse(words).expect("parses").cmd {
            Some(crate::Cmd::Grant { device, capability, tag, .. }) => (device, capability, tag),
            _ => unreachable!(),
        };
        let (d, c, t) = get(&["grant", "--tag", "ci", "shell"]);
        assert_eq!(grant_operands(d, c, t.as_deref()).unwrap(), (None, "shell".to_string()));
        let (d, c, t) = get(&["grant", "laptop", "shell"]);
        assert_eq!(
            grant_operands(d, c, t.as_deref()).unwrap(),
            (Some("laptop".to_string()), "shell".to_string())
        );
        let (d, c, t) = get(&["grant", "laptop"]);
        assert!(grant_operands(d, c, t.as_deref()).is_err(), "a device grant needs a capability");
        let (d, c, t) = get(&["grant", "--tag", "ci", "laptop", "shell"]);
        assert!(grant_operands(d, c, t.as_deref()).is_err(), "--tag with a device is ambiguous");
    }

    /// `grant hostA port:8000` gets one answer on every device: `port` is not a
    /// capability, and the fix is `expose 8000`. Valid specs still pass, so
    /// the joined-device advice (which runs after this check) only ever names a
    /// spec the owner's machine will accept.
    #[test]
    fn grant_spec_is_checked_before_any_advice() {
        use crate::dispatch::validate_grant_spec;
        let e = validate_grant_spec("port:8000").unwrap_err().to_string();
        assert!(e.contains("not a capability"), "{e}");
        assert!(e.contains("tunlion expose 8000"), "{e}");
        assert!(!e.contains("tunlion grant"), "never suggest the refused spec: {e}");
        for valid in crate::capability::CANONICAL_CAPABILITIES {
            assert!(e.contains(valid), "the valid list must name {valid}: {e}");
        }
        let e = validate_grant_spec("port").unwrap_err().to_string();
        assert!(e.contains("tunlion expose <port>"), "{e}");
        assert!(validate_grant_spec("bogus").unwrap_err().to_string().contains("unknown capability"));
        assert!(validate_grant_spec("route").is_err(), "route needs a prefix");
        for ok in ["shell", "transfer", "mount", "route:10.0.0.0/24"] {
            assert!(validate_grant_spec(ok).is_ok(), "{ok} must stay valid");
        }
    }

    /// The global -y help names `down`, which refuses without it from a pipe.
    #[test]
    fn yes_help_names_the_commands_that_need_it() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let help = cmd
            .get_arguments()
            .find(|a| a.get_id() == "yes")
            .and_then(|a| a.get_long_help().or(a.get_help()))
            .expect("--yes has help")
            .to_string();
        for verb in ["down", "reset", "revoke", "unmount", "unexpose", "set --reset"] {
            assert!(help.contains(verb), "-y help does not mention {verb}: {help}");
        }
    }

    /// The pairing-timeout hint names the verbs the two sides actually run.
    #[test]
    fn pairing_timeout_hint_names_add_and_join() {
        let src = include_str!("pair_cmd.rs");
        assert!(!src.contains("make sure both run `tunlion add`"));
        assert!(src.contains("while the other runs `tunlion join <code>`"));
    }

    /// Eval item 8: --help said a runner key is claimed with `ephemeral
    /// enroll` while `add --for runner` printed `tunlion join <file>`. One
    /// claim verb: the help, the add output and the parser all name `join`,
    /// and the second spelling no longer parses.
    #[test]
    fn runner_keys_are_claimed_with_join_everywhere() {
        use clap::Parser;
        let runner_row = EXAMPLES
            .lines()
            .find(|l| l.trim_start().starts_with("add --for runner"))
            .expect("the banner lists add --for runner");
        assert!(runner_row.contains("tunlion join <file>"), "{runner_row}");
        assert!(!EXAMPLES.contains("ephemeral enroll"), "the banner still names ephemeral enroll");
        let step = crate::add_for::join_next_step("runner-invite.txt", None);
        assert!(step.ends_with("tunlion join runner-invite.txt"), "{step}");
        assert!(Cli::try_parse_from(["tunlion", "join", "runner-invite.txt"]).is_ok());
        assert!(
            Cli::try_parse_from(["tunlion", "ephemeral", "enroll", "--auth-key-file", "k"]).is_err(),
            "a second claim verb for the same file must not exist"
        );
    }

    /// The hidden relay is the wire format `win_pty::spawn` builds: its flags,
    /// then `--`, then the shell argv verbatim. Shell argv routinely starts with
    /// a hyphen (`-l`, `-NoLogo`), so those must stay values and never be read as
    /// tunlion flags. The command stays hidden: it is an internal transport, not
    /// something a person should discover and hand their own argv to.
    #[test]
    fn hidden_win_pty_relay_parses_the_spawn_wire_argv() {
        use clap::CommandFactory;
        let shell = ["pwsh", "-NoLogo", "-NoProfile", "-Command", "Get-Location"];
        let mut words = vec![
            "__win-pty-relay",
            "--cols",
            "120",
            "--rows",
            "40",
            "--resize",
            "0x1a4",
            "--",
        ];
        words.extend(shell);
        match parse(&words).expect("the relay's wire argv parses").cmd {
            Some(crate::Cmd::WinPtyRelay { cols, rows, resize, argv }) => {
                assert_eq!((cols, rows), (120, 40));
                assert_eq!(resize, "0x1a4");
                // `--` is the delimiter, not part of the shell command.
                assert_eq!(argv, shell);
            }
            _ => panic!("`__win-pty-relay` did not parse as the relay"),
        }
        // The size and resize pipe are required: a missing one must not become a
        // silent 0x0 PTY or an empty handle.
        assert!(parse(&["__win-pty-relay", "--", "pwsh"]).is_err());

        // Hidden surface: registered, not discoverable, absent from --help.
        let mut cmd = Cli::command();
        let relay = cmd
            .get_subcommands()
            .find(|c| c.get_name() == "__win-pty-relay")
            .expect("the relay is registered");
        assert!(relay.is_hide_set(), "the relay must stay hidden");
        let help = cmd.render_help().to_string();
        assert!(!help.contains("__win-pty-relay"), "--help exposes the relay:\n{help}");
        // And an ordinary command still parses with the relay in the enum.
        assert!(parse(&["status"]).is_ok());
    }
}
