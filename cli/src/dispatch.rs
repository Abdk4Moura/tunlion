//! CLI dispatch: `main` parses the options, this decides what runs.
//!
//! Moved out of `main.rs` as one unit -- the `Cli` parse and the `Cmd` match
//! table, arm for arm, in the same order. `Cli`, `Cmd` and `BareTarget` stay
//! defined in the crate root and are imported here; they are private there, which
//! is already visible to this module, so none of them was promoted.
//!
//! The single cfg pair inside the body is the local-mount adapter: the active
//! half calls `mount_fuse_cmd` and the inactive half bails. Both halves travel
//! verbatim, and `mount_fuse_cmd`'s import carries the identical cfg because anyhow::{ Result, anyhow, bail };
use crate::BareTarget;
use crate::Cli;
use crate::Cmd;
use crate::DEFAULT_SERVER;
use crate::DevicesAction;
use crate::FORCE_INTERACTIVE;
use crate::IdAction;
use crate::NO_INTERACTIVE;
use crate::NO_RELAY;
use crate::UiCapability;
use crate::add_for::add_for_cmd;
use crate::backup;
use crate::cancelled;
use crate::capability_list_summary;
use crate::enrolled_device_names;
use crate::channel_of;
use crate::classify_bare_token;
use crate::codeentry;
use crate::command_arg;
use crate::config_get;
use crate::config_set;
use crate::ctl;
use crate::daemon_alive;
use crate::device_access::effective_device_caps;
use crate::device_countdown;
use crate::device_entries;
use crate::doctor;
use crate::down_cmd;
use crate::drop_dir;
use crate::enrollment::enroll_and_send_cmd;
use crate::expose;
use crate::first_screen_actions;
use crate::fleet_ui;
use crate::format_approval_expiry;
use crate::identity;
use crate::install_transport_hooks;
use crate::interactive_requested;
use crate::invite_path_for;
use crate::join_cmd;
use crate::l2;
use crate::l3;
use crate::local_device_cert;
use crate::local_device_cert_path;
use crate::membership::{depart_cmd, introduce_cmd};
use crate::mount;
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "mount-macos"),
    all(target_os = "windows", feature = "mount-windows")
))]
use crate::mount_fuse_cmd;
use crate::overlay;
use crate::pair_cmd::pair_cmd;
use crate::pending_request_count;
use crate::platform;
use crate::principal_ceiling_for;
use crate::prompt_line;
use crate::recover_identity;
use crate::recv_cmd::recv_cmd;
use crate::requests_cmd;
use crate::require_known_device;
use crate::reset_cmd;
use crate::resolve_for_kind;
use crate::resolve_mount_plan;
use crate::send_cmd::send_cmd;
use crate::settings;
use crate::status_cmd;
use crate::token_is_pairing_code;
use crate::tour_cmd;
use crate::ui;
use crate::up_logs::{logs_cmd, up_cmd};
use crate::update_cmd;
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::io::IsTerminal;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod devices_view;
mod gating;
pub(crate) mod read_verbs;
pub(crate) use devices_view::{devices_json_envelope, devices_json_rows_in};
#[cfg(test)]
pub(crate) use devices_view::devices_json_rows_from;
pub(crate) use gating::json_supported;
use gating::state_check_exempt;

/// Whether picking "Another device I own" on THIS device can be honoured:
/// it holds the owner key, or it holds no joined certificate file yet (the
/// ceremony bootstraps its identity on first use). A joined-only device
/// refuses loudly instead of silently pairing: the inviter's choice
/// decides, and this device cannot honour it. The joined test is the
/// certificate FILE, never `local_device_cert()`, which mints a self-cert
/// on demand and would refuse even a blank device that could bootstrap.
/// Pure.
/// Whether picking "Another device I own" on THIS device can be honoured,
/// using the single `filament_peerloop::owner_authority::OwnerAuthority` from the owner-key registry.
/// Pure.
pub(crate) fn own_device_choice_for_authority(auth: &filament_peerloop::owner_authority::OwnerAuthority) -> Result<(), String> {
    use filament_peerloop::owner_authority::OwnerAuthority as A;
    match auth {
        A::OwnerDevice | A::PasskeyHere | A::Bootstrap => Ok(()),
        A::Elsewhere(holders) => {
            let list = crate::owner_proof::and_list(holders);
            Err(format!(
                "This device cannot make another device one of yours: your owner key is on {list}, \
                 not here. Run `tunlion add` on {list}, and choose Another device I own there."
            ))
        }
        A::None => Err(
            "This device cannot make another device one of yours: it holds no owner key \
             (it joined through another device). Run `tunlion add` on the device that \
             holds your owner key, and choose Another device I own there."
                .to_string(),
        ),
    }
}

/// The menu's "Turn lockdown off on <device>" entries: one per own device
/// whose last word was that it is locked down. Pure.
pub(crate) fn lockdown_off_actions(warm: Option<&serde_json::Value>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = warm
        .and_then(|w| w.get("sibling_lockdown"))
        .and_then(|m| m.as_object())
        .map(|m| {
            m.iter()
                .filter(|(_, on)| on.as_bool() == Some(true))
                .map(|(name, _)| {
                    (format!("Turn lockdown off on {name}"), format!("set lockdown off --device {}", crate::refusal::word(name)))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// The commands that only look at this device. They must leave a fresh
/// directory empty (guard `a_look_leaves_a_fresh_directory_empty`).
fn is_a_look(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Status { .. } | Cmd::Grants { action: None } | Cmd::Rules | Cmd::Groups | Cmd::History { .. } | Cmd::Addr { .. } | Cmd::Id { action: None } => true,
        Cmd::Devices { action, .. } => action.is_none(),
        Cmd::Pending { action } => action.is_none(),
        Cmd::Owner { action } => action.is_none(),
        Cmd::Expose { list, port, off, .. } => *list || (port.is_none() && !*off),
        Cmd::Set { value, .. } => value.is_none(),
        _ => false,
    }
}

pub(crate) async fn async_main() -> Result<()> {
    filament_peerloop::test_latmark("exec cli-main");
    // Pick the provider explicitly before anything touches TLS: ring with the
    // hybrid X25519MLKEM768 group preferred, the same one tunlion's server
    // clients use. Kept UNCONDITIONAL on purpose: skipping it for local-only
    // commands was tried and measured at exactly zero (6.7ms either way).
    // Transport HTTP, filament-signal and the QUIC links build explicit TLS
    // configs; this remains for unrelated CLI dependencies (see #506).
    filament_signal::hybrid_kx::server_provider()
        .install_default()
        .ok();
    // Install shared diagnostics and descriptive probes only. Configuration,
    // membership and discovery state are passed explicitly as a
    // `TransportContext` by each command/daemon bootstrap.
    install_transport_hooks();
    // `tunlion demo` plays a scripted tour: point it away from the real config
    // directory, and skip the housekeeping below.
    if crate::demo::invoked(&std::env::args().collect::<Vec<_>>()) {
        crate::demo::isolate();
    }
    if !crate::demo::isolated() {
        platform::tighten_config_dir(&platform::Paths::config_dir());
    }
    // Every process that serves anything decides with this device's lockdown:
    // name the settings file it lives in; the gates read it again whenever it
    // changes.
    filament_peerloop::access_gate::set_lockdown_file(crate::settings::global_config_file());
    // Bare-arg comfort dispatch: `tunlion <path>` sends it with a code;
    // `tunlion <something-like-a-code>` claims it. Subcommands still win.
    let mut argv: Vec<String> = std::env::args().collect();
    if let Some(first) = argv.get(1) {
        // The real subcommand set, derived from clap so it can NEVER go stale. A
        // hardcoded list drifted (it missed proxy/expose/pair/set/pty/... and the
        // unknown-token branch below then wrongly rejected them). Includes hidden
        // commands + aliases, so every real verb is recognized.
        use clap::CommandFactory;
        let cmd_names: std::collections::HashSet<String> = {
            let c = Cli::command();
            let mut s = std::collections::HashSet::new();
            for sc in c.get_subcommands() {
                s.insert(sc.get_name().to_string());
                s.extend(sc.get_all_aliases().map(str::to_string));
            }
            s
        };
        if !first.starts_with('-') && !cmd_names.contains(first.as_str()) {
            // The router is pure argv transformation: it never escalates
            // privilege, prompts, or mutates capability state. It only decides what
            // a bare token most likely means; the actual command enforces grants.
            let first = first.clone();
            match classify_bare_token(
                &first,
                &|t| std::path::Path::new(t).exists(),
                &|t| crate::device_names::pairing_key_for(t).is_some(),
                crate::l3::mesh_name().as_deref(),
            ) {
                BareTarget::Help => {
                    // `help` / `help <sub>` as an alias for `--help`. clap's built-in
                    // `help` subcommand is not surfaced by `get_subcommands()` on the
                    // un-built command, so it never lands in `cmd_names` and the
                    // unknown-token guard would otherwise reject it. Rewrite it
                    // to the long-help flag: `help` -> `--help`, `help ssh` ->
                    // `ssh --help`.
                    argv.remove(1); // drop the "help" token
                    argv.push("--help".into());
                }
                BareTarget::Send => {
                    // `tunlion <path> <device>`: the device name is the destination,
                    // the same way `tunlion <device>` opens a shell there. Only when
                    // the second word is a known device and NOT also a path, so
                    // `tunlion a.txt b.txt` stays a two-file send by code.
                    let to_device = argv.len() == 3
                        && !argv[2].starts_with('-')
                        && !std::path::Path::new(&argv[2]).exists()
                        && crate::device_names::pairing_key_for(&argv[2]).is_some();
                    if to_device {
                        let device = argv.remove(2);
                        argv.insert(1, "send".into());
                        argv.push("--to".into());
                        argv.push(device);
                    } else {
                        // `tunlion <path>` mints a one-time code so the other side
                        // can claim it without having been paired first.
                        argv.insert(1, "send".into());
                        argv.push("--code".into());
                    }
                }
                BareTarget::Add => {
                    // L1-a unification: a `word-word-NNNN` (4-digit) code now drives
                    // the SAME ephemeral SPAKE2 ceremony whether the verb is `pair`
                    // or `recv`; a bare code is ambiguous. We keep routing it to
                    // `pair` (the long-standing bare-code behavior, 4-digit codes
                    // were always pairing codes), so existing muscle memory is
                    // preserved. To RECEIVE a transfer code, run `tunlion recv
                    // <code>` explicitly (the `send --code` output prints exactly
                    // that hint), or `tunlion pair <code>` to remember the device.
                    argv.insert(1, "add".into());
                }
                BareTarget::Receive => {
                    // A legacy `word-word-NNN` (2-3 digit) transfer code from an old
                    // sender, receive it (no v2 ceremony; the recv path fails loudly
                    // if the peer can't run the handshake).
                    argv.insert(1, "receive".into());
                }
                BareTarget::Forward { lport, peer, rport } => {
                    // `tunlion device:port` -> `tunlion forward device:port`.
                    // The local and remote ports are the same number.
                    argv.remove(1);
                    argv.insert(1, "forward".into());
                    argv.insert(2, format!("{peer}:{rport}", peer = crate::device_names::address_form(&peer)));
                    if lport != rport {
                        argv.insert(3, "--lport".into());
                        argv.insert(4, lport);
                    }
                }
                BareTarget::Reach(dev_port) => {
                    // `tunlion <device>.<mesh>[:port]` -> `tunlion reach ...`.
                    argv.remove(1);
                    argv.insert(1, "reach".into());
                    argv.insert(2, dev_port);
                }
                BareTarget::Shell => {
                    // Bare device name = shell in. `tunlion dvps` opens an interactive
                    // PTY. `tunlion dvps <cmd...>` runs a one-shot command over PTY
                    // (no sshd needed; the PTY protocol handles it).
                    argv.insert(1, "shell".into());
                }
                BareTarget::AmbiguousFileDevice => {
                    // The token is both a file and a known device. Refuse to guess
                    // which the user meant; naming both readings lets them pick.
                    let send_cmd = format!("tunlion send {}", crate::refusal::word(&first));
                    let shell_cmd = format!("tunlion shell {}", crate::refusal::word(&first));
                    let width = send_cmd.len().max(shell_cmd.len());
                    eprintln!(
                        "{} \"{first}\" is both a file here and a device you know. Say which:",
                        ui::paint(ui::Tone::Err, ui::glyph_err())
                    );
                    eprintln!(
                        "  {}  send the file",
                        ui::paint(ui::Tone::Dim, &format!("{send_cmd:width$}"))
                    );
                    eprintln!(
                        "  {}  open a shell on the device",
                        ui::paint(ui::Tone::Dim, &format!("{shell_cmd:width$}"))
                    );
                    return Err(crate::exit_codes::exit_with(2));
                }
                BareTarget::Unknown => {
                    // Not a command, path, code, or paired device. Give a tunlion-native
                    // error with a did-you-mean over BOTH commands and device names,
                    // instead of clap's bare "unrecognized subcommand" (smart errors).
                    let mut cands: Vec<String> = cmd_names.iter().cloned().collect();
                    cands.extend(crate::devices_store::paired_labels());
                    let hint = cands
                        .iter()
                        .map(|c| (settings::levenshtein(&first, c), c))
                        .filter(|(d, _)| *d <= 2)
                        .min_by_key(|(d, _)| *d)
                        .map(|(_, c)| c.clone());
                    eprintln!("tunlion: unknown command or device '{first}'");
                    if let Some(h) = hint {
                        eprintln!("  did you mean '{h}'?");
                    }
                    eprintln!(
                        "  see what you can do:  tunlion  ·  tunlion --help  ·  tunlion devices"
                    );
                    return Err(crate::exit_codes::exit_with(2));
                }
            }
        }
    }
    // Papercut: `devices remove <x>` — `remove` is not a `devices` subcommand.
    // clap's own did-you-mean points at `rename` (nearest by edit distance), but
    // the semantic match for "remove a device" is `forget`. Intercept and say so
    // before clap emits its less-helpful suggestion.
    if argv.get(1).map(String::as_str) == Some("devices")
        && argv.get(2).map(String::as_str) == Some("remove")
    {
        eprintln!("tunlion: `devices remove` is not a command");
        match argv.get(3) {
            Some(name) => eprintln!("  did you mean `tunlion devices forget {}`?", crate::refusal::word(name)),
            None => eprintln!("  did you mean to forget a device? `tunlion devices` lists their names"),
        }
        return Err(crate::exit_codes::exit_with(2));
    }
    if argv.len() == 1 && std::io::stdin().is_terminal() {
        let device_count = read_verbs::device_count().await;
        // Say the state in words. "PAUSED" on a fresh install read as an error
        // when it only meant "not running in the background", which is normal.
        let devices = match device_count {
            0 => "no devices yet".to_string(),
            1 => "1 device".to_string(),
            n => format!("{n} devices"),
        };
        let header = if crate::daemon_health::check().await.is_serving() {
            format!("TUNLION  /  {devices}  /  ready")
        } else {
            format!("TUNLION  /  {devices}")
        };
        let role = crate::identity_role::Role::current();
        let (owner, joined) = (role.is_owner(), role.is_joined());
        // Connect to signaling while the person reads the menu, so a pairing
        // code is ready the moment they ask for one (see preconnect.rs).
        crate::preconnect::start(crate::preconnect::default_server());
        // ONE list: everyday actions first, the rarer ones after; the picker
        // scrolls it in place. The last interactive shell, if its device is
        // still known, leads it: Enter repeats it.
        let recent = crate::first_screen::recent_action(&crate::devices_store::paired_labels());
        let chosen = {
            let mut actions: Vec<(String, String)> = first_screen_actions(owner, joined, device_count)
                .into_iter()
                .map(|(l, v)| (l.to_string(), v.to_string()))
                .collect();
            // An own device that says it is locked down gets its way back on
            // the same list, after the everyday actions.
            if owner || joined {
                // Data only: devices whose links say they are locked down.
                let warm = crate::ctl::try_list_warm().await;
                let at = actions.len().min(3);
                for (i, (label, verb)) in lockdown_off_actions(warm.answered()).into_iter().enumerate() {
                    actions.insert(at + i, (label, verb));
                }
            }
            if let Some(recent) = &recent {
                actions.insert(0, recent.clone());
            }
            let labels = actions
                .iter()
                .map(|(label, _)| label.clone())
                .collect::<Vec<_>>();
            let collapse = Some(codeentry::Collapse::Erase);
            match codeentry::pick_opts(&header, &labels, codeentry::PickOpts { collapse, ..Default::default() })? {
                codeentry::Picked::Item(index) => {
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  {}", codeentry::summary_line(&actions[index].0))));
                    Some(actions[index].1.clone())
                }
                // Esc / Ctrl-C: there is no submenu to go back to, so quit.
                _ => None,
            }
        };
        match chosen {
            Some(verb) => argv.extend(verb.split_whitespace().map(str::to_string)),
            // #209: Ctrl-C means stop. Answering it with the full
            // status-and-help screen reads as "I picked the first item and got a
            // help page", which is what the owner reported on Windows. Exit
            // quietly, status 0, printing nothing.
            //
            // This arm was mostly unreachable until #203 made cancelling work,
            // so fixing cancel is what turned a bad destination into a live one.
            // Every other `None =>` on a picker deserves the same second look.
            None => {
                // Under the Start Menu launcher, tell it the menu was closed (not
                // an action finished), so it closes instead of offering "back".
                if std::env::var_os(crate::first_screen::HOME_CHILD_ENV).is_some() {
                    return Err(crate::exit_codes::exit_with(i32::from(crate::first_screen::HOME_CLOSED)));
                }
                return Ok(());
            }
        }
    }
    // `add <code>` was how you accepted a code until the verbs split by role.
    // Clap answers it with "unexpected argument", which tells someone with the
    // old habit nothing about where the verb went. Name the replacement instead:
    // a removed spelling should point at its successor, once, and then be gone.
    // Global flags precede the verb (`tunlion --no-interactive add <code>`), so
    // find `add` rather than assuming argv[1], and inspect the token after it.
    if let Some(i) = argv.iter().position(|a| a == "add") {
        if let Some(next) = argv.get(i + 1).cloned() {
            // A code is WORD-WORD-NNNN or WORD-WORD-WORD-NNNN: at least two
            // dashes, and a LAST segment of exactly four digits (the machine
            // assigned connect number).
            //
            // The old rule was "contains a dash and any digit", justified by
            // "a device name may contain dashes but no digits". That held while
            // the name only arrived via --for. `add <name>` is positional now,
            // so the same token is a legitimate name and the loose rule refuses
            // it: `add my-laptop-2` was answered with "run tunlion join
            // my-laptop-2". Tightened against the format codes actually have.
            //
            //   brave-otter-ruby-3141  3 dashes, last 4 digits  -> code
            //   my-laptop-2            2 dashes, last 1 digit   -> name
            //   macbook-2019           1 dash                   -> name
            let looks_like_code = token_is_pairing_code(&next);
            if looks_like_code {
                bail!(
                    "`add` offers, `join` accepts. To claim that code run:  tunlion join {next}"
                );
            }
        }
    }
    // The verb's name, for the --json failure envelope. The first argv token
    // that names a subcommand (aliases resolve to the canonical name).
    let verb_name: Option<String> = {
        use clap::CommandFactory;
        let c = Cli::command();
        argv.iter().skip(1).find_map(|t| {
            c.get_subcommands()
                .find(|sc| sc.get_name() == t || sc.get_all_aliases().any(|a| a == t))
                .map(|sc| sc.get_name().to_string())
        })
    };
    // Parsed through the same derive, with every subcommand's --help ending in
    // the exit codes that verb can return (exit_codes::with_exit_code_help).
    let cli = {
        use clap::{CommandFactory, FromArgMatches};
        let matches = crate::exit_codes::with_exit_code_help(Cli::command()).get_matches_from(argv);
        Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
    };
    // From here every failure under --json is reported as the JSON envelope on
    // stdout (exit_codes::report). Subcommands with their own `json` flag
    // (reach, doctor) shadow the global one and set it again in their arm.
    crate::exit_codes::set_json_mode(cli.json, verb_name.as_deref());
    let ui_caps = UiCapability::from_cli(&cli);
    // Resolve the global output verbosity ONCE, before any worker spawns:
    // TUNLION_LOG (if set) overrides the -v/-q flags. Default = info.
    ui::init_verbosity(cli.verbose, cli.quiet);
    // Once per process, now that the level is known (main_inner raised it).
    if let Some(r) = filament_peerloop::fd_limit::result() {
        ui::debug(&r.describe());
    }
    if let Some(n) = &cli.name_as {
        // single-threaded at this point (before the runtime spawns workers)
        unsafe { std::env::set_var("TUNLION_NAME", n) };
    }
    // A --color flag overrides the NO_COLOR/TERM env contract (flags win); record
    // it before any output so both stdout (readout) and stderr (caps) honor it.
    if let Some(when) = &cli.color {
        unsafe { std::env::set_var("TUNLION_COLOR", when) };
    }
    // P1 (GAP-4): record the hard direct-only choice before any worker spawns.
    // Precedence: an explicit --relay/--no-relay flag always wins; otherwise the
    // persistent `relay` setting (always|never|auto) decides.
    let relay = if cli.no_relay {
        NO_RELAY.store(true, std::sync::atomic::Ordering::Relaxed);
        false
    } else if cli.relay {
        true
    } else {
        match settings::get_str("relay", None).as_deref() {
            Some("always") => true,
            Some("never") => {
                NO_RELAY.store(true, std::sync::atomic::Ordering::Relaxed);
                false
            }
            _ => false,
        }
    };
    // Record the global --no-interactive opt-out before any command runs (the
    // gate also honors TUNLION_NONINTERACTIVE and a non-TTY stdin).
    if cli.interactive && !std::io::stdin().is_terminal() {
        crate::bail_usage!("--interactive requires a terminal; remove it or provide every required option");
    }
    if cli.interactive && crate::opts_out_of_prompts(&cli) {
        crate::bail_usage!("--interactive conflicts with --no-interactive, --json and join --yes; pick one mode");
    }
    if crate::opts_out_of_prompts(&cli) {
        NO_INTERACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if cli.interactive {
        FORCE_INTERACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let server = if cli.server == DEFAULT_SERVER {
        config_get("server").unwrap_or(cli.server.clone())
    } else {
        cli.server.clone()
    };
    let server = server.trim_end_matches('/').to_string();
    // `up`'s daemon flags exactly as typed, for the paths that start a second
    // process (--install, --detach): taken before `cli.cmd` is moved below.
    let up_daemon = crate::up_logs::DaemonOpts::from_cli(&cli);
    // Bare `tunlion` (no subcommand): a short, state-aware tour of what you'd do
    // next, instead of clap's wall of subcommands. Power users still get --help.
    // A command that only looks makes nothing: no key, no certificate, no
    // file. Only `setup`, `join` and the verbs that sign create identity.
    if cli.cmd.as_ref().is_none_or(is_a_look) {
        filament_peerloop::recv::store::forbid_key_mint();
    }
    let Some(cmd) = cli.cmd else {
        return tour_cmd().await;
    };
    if cli.json && !json_supported(&cmd) {
        return Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::Usage,
            "--json is not implemented for this operation; refusing to mix human output with machine data",
        ));
    }
    // A corrupt state file is an error naming it, never an empty store
    // (state_files.rs). The verbs that stop, repair or only print are exempt.
    let exempt = state_check_exempt(&cmd);
    // A verb with its own --json flag must still answer in JSON, whether or
    // not it is exempt from the state-file check below (the doctor preflight
    // is exempt and still has to fail in JSON).
    let own_json = match &cmd {
        Cmd::Devices { json, .. } => Some((*json, "devices")),
        Cmd::Status { json } => Some((*json, "status")),
        Cmd::Reach { json, .. } => Some((*json, "reach")),
        Cmd::Doctor { json, .. } => Some((*json, "doctor")),
        _ => None,
    };
    if let Some((true, verb)) = own_json {
        crate::exit_codes::set_json_mode(true, Some(verb));
    }
    if !exempt {
        crate::state_files::check_all(gating::state_check_depth(&cmd))?;
    }
    // Device names: a name given to a device takes the label rule, and a name
    // that selects a device resolves to its stored spelling (device_names.rs).
    let links = crate::device_names::links_for(&cmd).await;
    let cmd = crate::device_names::canonicalize_cmd_with(cmd, links)?;
    match cmd {
        Cmd::Setup {
            posture,
            name,
            owner_device,
            window_secs,
            phrase_out,
            phrase_file,
            add_passkey,
            passkey_label,
        } => {
            crate::owner_proof::setup_cmd(
                posture,
                name,
                owner_device,
                window_secs,
                phrase_out,
                phrase_file,
                add_passkey,
                passkey_label,
                ui_caps.json || cli.json,
                cli.yes,
            )
            .await
        }
        Cmd::Owner { action } => {
            crate::owner_proof::owner_cmd(action, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Pending { action } => {
            crate::owner_proof::pending_cmd(action, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Key { action } => match action {
            crate::cli_def::KeyAction::Create { groups, own_devices, name, uses, reusable, expires, ephemeral, auth } => {
                crate::auth_keys::key_create_cmd(
                    groups,
                    own_devices.then_some(name.unwrap_or_default()),
                    uses,
                    reusable,
                    expires,
                    ephemeral,
                    auth,
                    ui_caps.json || cli.json,
                )
                .await
            }
            crate::cli_def::KeyAction::Revoke { key_id, auth } => {
                crate::auth_keys::key_revoke_cmd(key_id, auth, ui_caps.json || cli.json).await
            }
        },
        Cmd::Keys => crate::auth_keys::keys_cmd(ui_caps.json || cli.json),
        Cmd::Send {
            paths,
            code,
            word,
            room,
            to,
            name,
            remember,
            auth_key,
            timeout,
        } => {
            let json_out = ui_caps.json || cli.json;
            // Eval item 5: `--remember` was silently a no-op wherever it could
            // not apply. It names the device met over a CODE; without one there
            // is nobody to remember, so refuse rather than ignore it.
            if let Some(r) = remember.as_deref() {
                if auth_key.is_none() && !code && word.is_none() {
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Usage,
                        format!(
                            "--remember {r} names the device you pair with over a code, and this send has none. \
                             Add --code (the receiver passes --remember too), or pair for good with:  tunlion add {}",
                            crate::refusal::word(r)
                        ),
                    ));
                }
            }
            let remember_name = remember.clone();
            // The result and the history name the device; the send itself goes
            // under its address (`to`, as resolved).
            let peer = to.as_deref().map(crate::device_names::address_shown);
            crate::send_report::arm_history(
                peer.as_deref(),
                crate::send_report::source_labels(&paths, name.as_deref()),
            );
            let res = if let Some(ak_path) = auth_key {
                enroll_and_send_cmd(&server, ak_path, to, paths, relay, remember).await
            } else {
                send_cmd(
                    &server,
                    paths,
                    code || word.is_some(),
                    word,
                    room,
                    to.map(crate::device_names::DeviceAddr::new),
                    name,
                    relay,
                    remember,
                    timeout,
                )
                .await
            };
            if let (Ok(()), Some(r)) = (&res, remember_name.as_deref()) {
                use crate::shared_defs::RememberEnd;
                use std::sync::atomic::Ordering::Relaxed;
                let end = crate::shared_defs::remember_end(
                    crate::shared_defs::REMEMBER_STORED.load(Relaxed),
                    crate::shared_defs::REMEMBER_ANSWERED.load(Relaxed),
                    crate::shared_defs::REMEMBER_INTRODUCED.load(Relaxed),
                );
                let stored_as = || crate::shared_defs::REMEMBER_STORED_AS.lock().ok().and_then(|g| g.clone());
                // The true final outcome only. "remembered this device as"
                // is no longer printed before the receiver answers, so a
                // decline ("declined to be remembered, nothing stored") is
                // never contradicted; this adds only what to do about it.
                match end {
                    RememberEnd::Kept => {}
                    RememberEnd::Undo => {
                        if let Some(as_name) = stored_as() {
                            let _ = crate::devices_store::store().devices_remove(&as_name);
                        }
                        ui::caution(
                            "not remembered: the receiver did not prove its device key on this link, so this device recorded no introduction and kept nothing",
                            None,
                            &[],
                        );
                    }
                    RememberEnd::NotStored => ui::caution(
                        &crate::shared_defs::remember_not_stored_msg(r, true, crate::identity_flow::has_identity()),
                        None,
                        &[],
                    ),
                    RememberEnd::Unanswered => {
                        if let Some(as_name) = stored_as() {
                            let _ = crate::devices_store::store().devices_remove(&as_name);
                        }
                        ui::caution(
                            &format!("not remembered: the receiver did not answer the offer to remember it as '{r}', so this device kept nothing"),
                            None,
                            &[],
                        );
                    }
                }
            }
            // Both ends keep a structured history; this is the sender's half.
            crate::send_report::persist_outcome(res.as_ref().err().map(|e| format!("{e:#}")).as_deref());
            if json_out {
                // One result object on stdout, success or failure.
                return crate::send_report::emit(res, peer.as_deref());
            }
            res
        }
        Cmd::Receive {
            code,
            dir,
            yes,
            room,
            to,
            keep_open,
            timeout,
            expect_sha256,
            remember,
            output,
            background,
        } => {
            let dir = drop_dir(dir);
            // A deadline and "keep listening" ask for opposite things. Refuse
            // before opening anything rather than let one silently win.
            if timeout.is_some() && keep_open {
                return Err(crate::exit_codes::err(
                    crate::exit_codes::ExitKind::Usage,
                    "--timeout and --keep-open conflict: a deadline ends the receive, --keep-open keeps it alive. Drop one",
                ));
            }
            if background {
                // 0.8.5: receive --background was a second name for `up --install`
                // (the same call), created because `up` was hidden. `up` is now
                // visible, so the alias is gone. Teach, do not silently route.
                bail!(
                    "`receive --background` was renamed: the always-on receiver is the daemon. Run `up --install` instead"
                );
            } else {
                let json_out = ui_caps.json || cli.json;
                if json_out && output.as_deref() == Some("-") {
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Usage,
                        "--json and -o - both write to stdout; pick one",
                    ));
                }
                let shown_dir = dir.display().to_string();
                // Eval item 5: never a silent no-op. With no code and no
                // terminal to type one into, there is no sender to remember.
                if let Some(r) = remember.as_deref() {
                    if code.is_none() && !crate::interactive_allowed() {
                        return Err(crate::exit_codes::err(
                            crate::exit_codes::ExitKind::Usage,
                            format!(
                                "--remember {r} names the sender of a CODE transfer, and no code was given: \
                                 tunlion receive <code> --remember {r}"
                            ),
                        ));
                    }
                }
                let remember_name = remember.clone();
                let transport_context =
                    crate::transport_context::for_root(&settings::config_dir())?;
                // One report per invocation: concurrent receives never share
                // files, refusals or their sender-gone clock.
                let report = crate::recv_report::RecvReport::new();
                let res = recv_cmd(
                    &server,
                    code,
                    dir,
                    yes,
                    room,
                    to,
                    keep_open,
                    timeout,
                    expect_sha256,
                    relay,
                    remember,
                    false,
                    output,
                    None,
                    false,
                    transport_context,
                    crate::host_impl::cli_log(),
                    crate::host_impl::cli_host(),
                    &report,
                )
                .await;
                let res = match res {
                    Ok(crate::recv_cmd::ReceiveExit::Finished) => Ok(()),
                    Ok(crate::recv_cmd::ReceiveExit::Interrupted(code)) => {
                        crate::exit_codes::interrupted_exit(code);
                    }
                    Err(error) => Err(error),
                };
                // Refused files decide the outcome: all refused is the
                // refusal's own code, some refused is partial.
                let res = crate::recv_report::finish(&report, res);
                if let (Ok(()), Some(r)) = (&res, remember_name.as_deref()) {
                    if !crate::shared_defs::REMEMBER_STORED.load(std::sync::atomic::Ordering::Relaxed) {
                        ui::caution(
                            &crate::shared_defs::remember_not_stored_msg(r, false, crate::identity_flow::has_identity()),
                            None,
                            &[],
                        );
                    }
                }
                if json_out {
                    return crate::recv_report::emit(&report, res, &shown_dir);
                }
                res
            }
        }
        // Every field is named: a `..` here is how `set --yes`, `--json` and
        // `--out` were once accepted and then dropped on the floor (the local
        // --yes even shadowed the global one, so `set --reset --yes` refused).
        Cmd::Set { key, value, device: Some(device), .. } => {
            if key.as_deref() != Some("lockdown") || !value.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
                crate::bail_usage!(
                    "--device turns lockdown off on another device of yours: tunlion set lockdown off --device {}",
                    crate::refusal::word(&device)
                );
            }
            crate::lockdown_off::run_remote(&crate::device_names::DeviceAddr::new(device.as_str()), ui_caps.json || cli.json).await
        }
        Cmd::Set {
            key,
            value,
            peer,
            dry_run,
            reset,
            unset,
            hard,
            soft,
            ..
        } if key.as_deref() == Some("mesh-name") => {
            if !peer.is_empty() || dry_run || reset || unset || hard || soft {
                crate::bail_usage!("`set mesh-name <name>` takes only the name: it is one owner-signed name for the whole mesh");
            }
            let Some(name) = value else {
                match (crate::l3::local_mesh_name(), crate::l3::mesh_names().first()) {
                    (Some(m), _) => crate::outln!("{m}"),
                    (None, Some(label)) => ui::say(&format!(
                        "no local mesh name set: devices answer locally as <device>.{label}; add a friendlier local name with `tunlion set mesh-name <new-name>` (gossiped in this mesh, never published)"
                    )),
                    (None, None) => ui::say(crate::names_doctor::BEFORE_SETUP),
                }
                return Ok(());
            };
            let queued = crate::mesh_name::set_cmd(&name, ui_caps.json || cli.json).await?;
            crate::render::mesh_name_queued(queued.as_deref());
            Ok(())
        }
        Cmd::Set {
            key,
            value,
            peer,
            dry_run,
            reset,
            unset,
            hard,
            soft,
            ..
        } => {
            settings::run_set(
                key.as_deref(),
                value.as_deref(),
                &peer,
                dry_run,
                reset,
                unset,
                hard,
                soft,
                ui_caps.yes,
                ui_caps.json || cli.json,
            )
            .await
        }
        Cmd::Addr { device, v4 } => {
            let json_output = ui_caps.json || cli.json;
            // The one read path (`read_verbs`), for the text as for the JSON:
            // the running daemon answers, this process builds only when none
            // does.
            let a = read_verbs::answer(&read_verbs::ReadVerb::Addr(device.clone())).await?;
            if json_output {
                crate::outln!("{}", serde_json::to_string_pretty(&a)?);
                return Ok(());
            }
            let l3_status = a["l3"].clone();
            let s = |k: &str| a[k].as_str().map(str::to_string);
            let shown = s("name").unwrap_or_default();
            if device.is_some() {
                // How it is reached now, in the words `devices` uses.
                let channel = s("channel").unwrap_or_else(|| "not linked now".to_string());
                let caps: Vec<String> = a["caps"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect();
                crate::outln!("  {}", ui::paint(ui::Tone::Bold, &shown));
                crate::outln!("  channel:  {channel}");
                // Show overlay addresses if we have them.
                if let Some(v6) = s("overlayV6") {
                    let v4_str = s("overlayV4").map(|a| format!(" / {a}")).unwrap_or_default();
                    crate::outln!("  overlay:  {v6}{v4_str}");
                    crate::outln!("  host:     {}", s("host").unwrap_or_default());
                    if let Some(note) = crate::l3_state::not_ready_note(&l3_status) {
                        ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, &note)));
                    }
                    if let Some(p) = crate::proxy_state::current() {
                        ui::say(&crate::proxy_state::mesh_hint(&p));
                    }
                }
                // "granted" (not "caps") makes clear this is the LOCAL GRANT RECORD
                // (what THIS machine authorized the peer to do), NOT what the peer offers.
                crate::outln!("  granted:  {}", capability_list_summary(&caps));
                crate::outln!("  last seen: {}", s("lastSeenLabel").unwrap_or_default());
            } else if v4 {
                // Keep the bare address for scripts, but never let the
                // exit status or stderr imply it is routable.
                crate::outln!("{}", s("overlayV4").unwrap_or_default());
                if let Some(note) = crate::l3_state::not_ready_note(&l3_status) {
                    // ui::say writes to stderr, so the bare address on stdout
                    // stays machine-clean while a person still sees why it is
                    // not routable.
                    ui::say(&crate::ui::paint(crate::ui::Tone::Warn, &note));
                }
                for note in crate::l3_state::native_notes(&l3_status) {
                    ui::say(&crate::ui::paint(crate::ui::Tone::Warn, &note));
                }
            } else {
                crate::outln!("  {}", ui::paint(ui::Tone::Bold, &shown));
                crate::outln!("  overlay:  {} (v4) / {} (v6)", s("overlayV4").unwrap_or_default(), s("overlayV6").unwrap_or_default());
                crate::outln!("  host:     {}", s("host").unwrap_or_default());
                if let Some(note) = crate::l3_state::not_ready_note(&l3_status) {
                    ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, &note)));
                }
                for note in crate::l3_state::native_notes(&l3_status) {
                    ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, &note)));
                }
                if let Some(p) = crate::proxy_state::current() {
                    ui::say(&crate::proxy_state::mesh_hint(&p));
                }
            }
            Ok(())
        }
        Cmd::Id { action } => {
            match action.unwrap_or(IdAction::Show) {
                IdAction::Show => {
                    // `id` LOOKS; it never mints. It used to (U1, "the identity
                    // is its subject"), and a first-time user who ran `tunlion
                    // id` to see where they stood then found `tunlion join`
                    // refusing the machine for already having an identity.
                    // A keyless device gets the answer every read-only verb
                    // gives: no identity yet, exit 9 (exit_codes::NoIdentity).
                    let role = crate::identity_role::Role::current();
                    let owner_pub = match &role {
                        crate::identity_role::Role::Owner(p) => Some(*p),
                        _ => None,
                    };
                    match owner_pub {
                        None => {
                            if let crate::identity_role::Role::Joined { cert: Some(cert) } = &role {
                                {
                                    {
                                        let fingerprint = role.fingerprint().unwrap_or_default();
                                        if ui_caps.json {
                                            crate::outln!(
                                                "{}",
                                                serde_json::to_string_pretty(&json!({
                                                    "ok": true,
                                                    "verb": "id",
                                                    // This device's own name, as `tunlion devices` on another
                                                    // device and the window call it.
                                                    "name": crate::display_name(),
                                                    "configured": true,
                                                    "identity": fingerprint,
                                                    "fingerprint": fingerprint,
                                                    "role": role.word(),
                                                    "holdsOwnerSigningKey": false,
                                                    "certificateExpires": cert.expires,
                                                }))?
                                            );
                                        } else {
                                            crate::outln!(
                                                "  identity:          {}",
                                                ui::paint(ui::Tone::Bold, &fingerprint)
                                            );
                                            crate::outln!(
                                                "  role:              {}",
                                                crate::identity_role::Role::joined_line()
                                            );
                                            // #275: this printed the raw epoch, on the one
                                            // surface where a temporary guest's expiry is the
                                            // most important fact on the screen. Routed through
                                            // `device_countdown`, the same helper `devices`
                                            // renders from, so the two cannot drift and #236's
                                            // wording rules (nothing renews) apply here too.
                                            crate::outln!(
                                                "  local certificate: {}  ({})",
                                                device_countdown(
                                                    fleet_ui::devices::DeviceTier::Fleet,
                                                    Some(&cert)
                                                ),
                                                format_approval_expiry(cert.expires)
                                            );
                                        }
                                        return Ok(());
                                    }
                                }
                            }
                            if role.is_joined() {
                                if ui_caps.json {
                                    crate::outln!(
                                        "{}",
                                        serde_json::to_string_pretty(&json!({
                                            "ok": true,
                                            "verb": "id",
                                            // This device's own name, as `tunlion devices` on another
                                            // device and the window call it.
                                            "name": crate::display_name(),
                                            "configured": false,
                                            "identity": Value::Null,
                                            "role": role.word(),
                                        }))?
                                    );
                                } else {
                                    crate::ui::say(&format!(
                                        "this device holds a joined certificate that could not be read; `tunlion join` again from a clean device."
                                    ));
                                }
                            } else if let Some(view) = crate::status_cmd::id_key_member_view(
                                crate::auth_keys::self_membership().as_ref(),
                                crate::auth_keys::store_owner_key().as_ref(),
                                crate::overlay::existing_pubkey_bytes().as_ref(),
                                &crate::display_name(),
                                ui_caps.json,
                            ) {
                                // Joined with a join key: a mesh member with no
                                // owner key and no certificate. Say what it is.
                                crate::outln!("{view}");
                            } else {
                                return Err(crate::identity_flow::no_identity(ui_caps.json));
                            }
                        }
                        Some(uk_pub) => {
                            let fp = hex::encode(&uk_pub[..4]);
                            let pub_hex = hex::encode(uk_pub);
                            let enrolled = enrolled_device_names();
                            if ui_caps.json {
                                let devices = enrolled
                                    .iter()
                                    .map(|(name, key)| {
                                        json!({
                                            "name": name,
                                            "devicePub": hex::encode(key),
                                        })
                                    })
                                    .collect::<Vec<_>>();
                                crate::outln!(
                                    "{}",
                                    serde_json::to_string_pretty(&json!({
                                        "ok": true,
                                        "verb": "id",
                                        // This device's own name, as `tunlion devices` on another
                                        // device and the window call it.
                                        "name": crate::display_name(),
                                        "configured": true,
                                        "identity": fp,
                                        "fingerprint": fp,
                                        "publicKey": pub_hex,
                                        "role": role.word(),
                                        "holdsOwnerSigningKey": true,
                                        "devices": devices,
                                    }))?
                                );
                                return Ok(());
                            }
                            crate::outln!(
                                "  user fingerprint: {}",
                                ui::paint(ui::Tone::Bold, &fp)
                            );
                            crate::outln!(
                                "  public key:       {}",
                                ui::paint(ui::Tone::Dim, &pub_hex)
                            );
                            let mut found = 0usize;
                            for (name, _) in enrolled {
                                crate::outln!("  {}", ui::paint(ui::Tone::Bold, &name));
                                found += 1;
                            }
                            if found == 0 {
                                crate::outln!(
                                    "  {}",
                                    ui::paint(
                                        ui::Tone::Warn,
                                        "no other device is enrolled yet"
                                    )
                                );
                            }
                        }
                    }
                    Ok(())
                }
                IdAction::Recover {
                    words_file,
                    words_fd,
                } => recover_identity(&ui_caps, words_file, words_fd),
            }
        }
        Cmd::Config { key, value } => {
            match (key, value) {
                (Some(k), Some(v)) => {
                    config_set(&k, &v)?;
                    crate::outln!("{k} = {v}");
                }
                (Some(k), None) => crate::outln!("{}", config_get(&k).unwrap_or_default()),
                (None, _) => {
                    for k in ["name", "server", "dir"] {
                        if let Some(v) = config_get(k) {
                            crate::outln!("{k} {v}");
                        }
                    }
                }
            }
            Ok(())
        }
        Cmd::Up {
            install,
            system,
            detach,
            userspace,
            dir,
            auth_key,
            auth_key_file,
            shell_program,
            shell_user,
            install_system,
            no_proxy_fallback,
        } => {
            // The daemon's log is written by one writer thread (`queue_stderr`):
            // its loop never waits on the log's destination. A log file waits
            // on the filesystem's journal while fsyncs are committed (the
            // link-latency gate saw a daemon's loop stall 40-82 ms on a line,
            // and an admission 58 ms on its `login:` line, on a CI runner).
            crate::ui::queue_stderr();
            // The daemon holds its state files in memory and re-reads one
            // only on a change event (filament_peerloop::state_watch).
            filament_peerloop::state_watch::enable();
            // `--userspace` forces the netstack backend; L3::start reads this env, so
            // set it before the daemon brings L3 up (same process). Safe: single
            // threaded at this point (the daemon's tasks are not spawned yet).
            if userspace {
                unsafe { std::env::set_var("TUNLION_L3_USERSPACE", "1") };
            }
            // Flags win; otherwise fall back to persistent settings.
            let shell_user = shell_user.or_else(|| settings::get_str("shell-user", None));
            let daemon = up_daemon.unwrap_or_default();
            // The environment no longer holds the key: main_inner took it
            // before the runtime started (authkey::take_from_env_before_threads).
            let key = crate::auth_keys::up_token(auth_key.as_deref(), auth_key_file.as_deref())?;
            up_cmd(
                &server,
                crate::up_logs::UpMode {
                    install,
                    system,
                    detach,
                    install_system,
                },
                &daemon,
                dir,
                &ui_caps,
                key,
                relay,
                shell_program,
                shell_user,
                no_proxy_fallback,
            )
            .await
        }
        Cmd::Status { json } => status_cmd(json || ui_caps.json).await,
        Cmd::Down => {
            ui_caps.confirm("shut down the daemon")?;
            // An ephemeral box (joined with a runner invitation) that stops is
            // gone for good: its daemon tells the owner first, over the link
            // it already holds, so the owner removes it now rather than when
            // the offline budget runs out. Asked over the control socket
            // because a stop signal drops the daemon loop at once. Advisory:
            // a box that cannot say goodbye still stops.
            let key_ephemeral = crate::auth_keys::self_ephemeral();
            if crate::enrollment::joined_ephemeral() || key_ephemeral {
                match crate::ctl::try_depart().await {
                    crate::ctl::DaemonReply::Answered(reply) if reply["told"].as_u64().unwrap_or(0) > 0 => {
                        crate::ui::say("  told the owner this ephemeral device is leaving");
                        // Let the goodbye leave before the links close.
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    crate::ctl::DaemonReply::Answered(_) | crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => {}
                    crate::ctl::DaemonReply::Refused(why) => {
                        crate::ui::say(&format!("  the owner was not told this device is leaving: {why}"))
                    }
                    crate::ctl::DaemonReply::NoAnswer(why) => {
                        crate::ui::say(&format!("  the owner was not told this device is leaving: {why}"))
                    }
                }
            }
            // Gone for good in its own view too, told or not: a daemon started
            // again on this config directory serves nobody under that key.
            if key_ephemeral {
                // Best effort: a store that cannot be written must not leave
                // the daemon running. Said, and the stop goes ahead.
                if let Err(e) = crate::auth_keys::record_own_departure() {
                    crate::ui::critical(&format!("  could not record this device's departure in its store: {e:#}"));
                }
            }
            down_cmd()
        }
        Cmd::Restart => {
            ui_caps.confirm("restart the daemon")?;
            crate::restart_cmd().await
        }
        Cmd::Uninstall => {
            crate::platform::ServiceHost::detect().uninstall();
            crate::platform::retire_stale_system_service(&ui_caps);
            crate::platform::network_helper_remove(&ui_caps)?;
            // Device names: what outlives the daemon goes with the autostart.
            if let Err(e) = filament_peerloop::l3::withdraw_os_names() {
                crate::ui::say(&format!("  device names are still registered with the system: {e}"));
            }
            crate::ui::say("  autostart removed");
            Ok(())
        }
        Cmd::Logs { follow, tail } => logs_cmd(follow, tail).await,
        Cmd::Reset => reset_cmd(&ui_caps),
        Cmd::Add {
            who,
            name,
            word,
            for_,
            allow,
            expires,
            reuse,
            out,
            via,
            withdraw,
            nearby,
            expect_key,
            groups,
        } => {
            // The inverse of minting lives on the verb that mints: `add` hands
            // out an invitation, `add --withdraw` takes it back.
            if let Some(selector) = withdraw {
                return crate::add_for::withdraw_cmd(&ui_caps, &selector);
            }
            // `--reuse` only means something for a bounded invitation artifact.
            // The first question is the relationship, as in the prototype: whose
            // device is it, or is this temporary access. Each answer goes
            // straight to its code; HOW (file vs code) is a hint on the code
            // screen, not another question.
            // The README's line: a scope and a time limit, and nothing about
            // who or how, is temporary access, the same thing the picker's
            // third choice builds. `<who>` only labels the guest.
            //
            // Here `add <name>` is no longer `--for <name>`: with --allow and
            // no other answer, the name only labels the temporary guest.
            let args = crate::add_for::AddArgs {
                who: who.as_deref(), for_: for_.as_deref(), name: name.as_deref(), word: word.as_deref(),
                allow: &allow, expires: expires.as_deref(), reuse: reuse.as_deref(), out: out.is_some(),
                via: via.as_deref(), nearby,
            };
            if let crate::add_for::AddPlan::Temporary(mut spec, lifetime) =
                crate::add_for::add_plan(args, crate::identity::now_secs())?
            {
                // Whose account the shell runs as is settled (or refused)
                // before the review, so the review shows the signed answer.
                crate::access_ui::settle_shell_account(&mut spec)?;
                for line in crate::access_ui::flag_review(&spec, lifetime, who.as_deref())? {
                    crate::ui::say(&format!("  {line}"));
                }
                return crate::pair_cmd::temporary_cmd(&server, spec, lifetime, relay).await;
            }
            let mut for_ = for_;
            if ui_caps.interactive && who.is_none() && name.is_none() && word.is_none()
                && for_.is_none() && allow.is_empty() && expires.is_none()
                && reuse.is_none() && out.is_none() && via.is_none()
            {
                let choices = vec![
                    "Another device I own \u{b7} it becomes one of your devices".to_string(),
                    "Someone else's device \u{b7} you send each other files".to_string(),
                    "Temporary access (folders, ports or a shell)".to_string(),
                ];
                match codeentry::pick("CONNECT", &choices)? {
                    // Own device = membership (`--for device`), which bootstraps
                    // this device's identity on first use and never replaces an
                    // existing one. A device that only JOINED someone's identity
                    // holds no owner key to enrol with, so it keeps the ordinary
                    // pair it always had here.
                    Some(0) => {
                        let auth = filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir());
                        own_device_choice_for_authority(&auth).map_err(|msg| {
                            crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, msg)
                        })?;
                        for_ = Some("device".to_string());
                    }
                    Some(1) => for_ = Some("person".to_string()),
                    Some(_) => {
                        let spec = crate::access_ui::temporary_access()?;
                        let lifetime = filament_peerloop::access::Lifetime::UntilEnded;
                        return crate::pair_cmd::temporary_cmd(&server, spec, lifetime, relay).await;
                    }
                    None => return Err(cancelled()),
                }
            }
            // Parse it before any prompt or mint so a typo, 0 or an
            // unrepresentable count fails with exit 2 and nothing on disk.
            let reuse = reuse
                .as_deref()
                .map(crate::add_for::parse_reuse)
                .transpose()?;
            // `tunlion add laptop` == `tunlion add --for laptop`. `--for`
            // already accepts a device NAME (that is how --for my-laptop works),
            // so the positional needs no new meaning, only a shorter spelling of
            // the one thing the operator always knows.
            //
            // Naming it twice is a contradiction, not a precedence puzzle, so it
            // is refused rather than silently resolved.
            let for_ = match (who, for_) {
                (Some(w), None) => Some(w),
                (Some(w), Some(f)) => {
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Usage,
                        format!("you named the invitee twice: `add {w}` and `--for {f}`. Use one."),
                    ));
                }
                (None, f) => f,
            };
            // Groups at join: only a device of yours is enrolled, so only it
            // joins groups with its enrolment.
            if !groups.is_empty() {
                if matches!(for_.as_deref(), None | Some("person") | Some("runner") | Some("")) {
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Usage,
                        "--group puts one of your devices in groups as it joins: give it with --for device and the group's name",
                    ));
                }
                let groups = groups.iter().map(|g| crate::access_target::group_name(g)).collect::<Result<Vec<_>>>()?;
                crate::pair_cmd::set_enrol_groups(groups);
            }
            // A bare `add` offers an ordinary pair, which confers no lasting
            // access: there is no invitation to reuse. Refuse rather than
            // ignore the flag, because a silently single-use artifact is the
            // exact failure this flag exists to remove.
            crate::add_for::check_reuse_target(for_.is_some(), reuse.is_some())?;
            // `add` OFFERS. Accepting is `join`, which is the only spelling now:
            // `add <code>` was the second one, and per WORK-STATE's no-backward-
            // compat rule (no real users yet, clean breaks everywhere) a second
            // spelling of one action is exactly what that rule exists to remove.
            let code: Option<String> = None;
            // THREE ORTHOGONAL AXES, three spellings, no overlap:
            //   who   --for device|person   (the same question on both transports)
            //   how   --out                 (a file instead of a spoken code)
            //   what  --allow               (the ceiling)
            //
            // `--for` used to reach only the invitation path, so the code path
            // grew `--internal` meaning exactly the same thing. Two spellings of
            // one question is what made this confusing, so `--for` now answers it
            // everywhere and `--internal` is gone.
            if out.is_some() {
                // Delivering as a file is the invitation ceremony, unchanged.
                add_for_cmd(&ui_caps, for_, name, allow, expires, reuse, out).await
            } else if for_.is_some() {
                // Same question, spoken-code transport. Resolving here (rather
                // than inside the ceremony) means a script that omits the answer
                // is refused before anything is minted.
                // WHO can be said two ways, a name (`add laptop`) or a kind
                // (`add --for device`). Either one is enough to skip straight to
                // the code; a first-time-user test typed `--for device`, the
                // form --help leads with, and still met both prompts.
                let for_given = for_.is_some();
                let (kind, named) = resolve_for_kind(&ui_caps, for_)?;
                // Eval item 3: `add --for person --name u2-a` on a device that
                // is already one of yours silently re-enrolled it as fleet, and
                // the two sides were told opposite things. A device holding
                // your identity's certificate cannot be filed as someone
                // else's, so refuse before any code is minted, with the reason.
                if kind == "person" {
                    if let Some(who) = name.as_deref().or(named.as_deref()) {
                        if let Some(msg) = crate::pair_cmd::person_names_own_device(who) {
                            return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, msg));
                        }
                    }
                }
                let who_given = named.is_some() || for_given;
                // ASK "how", not only "who". The comment above names three
                // orthogonal axes and the guided flow asked exactly one of them,
                // so from the first screen the ONLY reachable delivery was a
                // spoken code, which needs both people present at the same
                // moment. `--out` (a bounded invitation they claim later) was
                // reachable only by knowing to type it.
                //
                // Reported as "why can't I mint a key for a regular device or
                // person": you could, but only from the command line. Third time
                // on this branch that a path existed and its interactive surface
                // did not (see `join` in the no-identity menu, and `ephemeral
                // mint` on the first screen).
                // HOW, resolved ONCE for both modes. `--via` is the flag, the
                // picker below is the prompt, and they are the same question:
                // a script and a person answer it the same way and get the same
                // thing. Before this, HOW was inferred from whether --out
                // happened to be present, and the guided flow never asked at
                // all, so the file path was reachable only by knowing to type a
                // flag nobody was told about.
                // Nothing about HOW was said: no --via, no --out, no --word. Only then
                // is skipping the questions safe, because only then were they going
                // to be asked. Captured before `via` is shadowed below.
                let via_defaulted = via.is_none() && out.is_none() && word.is_none();
                // --word chooses the SPAKE2 words for a spoken code, and a code
                // is a one-time ceremony. A caller who asked for both is
                // contradicting themselves, not asking for one of them to win.
                if reuse.is_some() && word.is_some() {
                    crate::bail_usage!(
                        "`--word` makes a spoken pairing code, which is used once; `--reuse` needs a bounded invitation file. Drop --word, or write the invitation with --out <path>."
                    );
                }
                let via = match via.as_deref() {
                    Some("code") => Some("code".to_string()),
                    Some("file") => Some("file".to_string()),
                    Some(other) => crate::bail_usage!("--via takes `code` or `file`, not '{other}'"),
                    // --out names a file, so it answers HOW by itself.
                    None if out.is_some() => Some("file".to_string()),
                    // Another device I own joins only with a code: the code
                    // ceremony is where the owner's yes signs its `Enrol`
                    // (`add_for::own_device_file_refusal`).
                    None if crate::add_for::own_device_file_refusal(&kind, named.as_deref()).is_some() => Some("code".to_string()),
                    // An unattended runner is never present to hear a code read
                    // out, so the question does not arise: it is always a file.
                    None if kind == "runner" => Some("file".to_string()),
                    // `--reuse` is a property of an invitation artifact. A code
                    // cannot carry it, so asking HOW would offer an answer that
                    // then has to be refused. Answer it: file.
                    None if reuse.is_some() => Some("file".to_string()),
                    // `add <name>` on a terminal: they are almost always both
                    // present, the code is the fast path, and the question only
                    // confirmed its default. Straight to the code; the file
                    // option is printed on the code screen (pair_cmd `quick`).
                    // Measured: this and the words entry were two Enter presses
                    // standing between the command and a code to read out.
                    None if ui_caps.interactive && who_given => Some("code".to_string()),
                    None if ui_caps.interactive => {
                        let who = if kind == "device" {
                            "that device"
                        } else {
                            "them"
                        };
                        let choices = vec![
                            "Show a code now (you are both here)".to_string(),
                            format!("Write a file {who} can claim later"),
                        ];
                        match codeentry::pick("HOW SHOULD THEY GET IT", &choices)? {
                            Some(0) => Some("code".to_string()),
                            Some(_) => Some("file".to_string()),
                            None => return Err(cancelled()),
                        }
                    }
                    // --word IS the code transport. It chooses the SPAKE2
                    // password for a spoken code, and means nothing to a file,
                    // so supplying it has already answered this question.
                    //
                    // Defaulting to file regardless broke exactly that: a
                    // scripted `add --for device --word "..."`, which is how the
                    // acceptance rig pairs, silently wrote an invitation file
                    // instead of minting the code the caller had just chosen
                    // words for. Caught by running the pairing, not by tests.
                    None if word.is_some() => Some("code".to_string()),
                    // Otherwise nobody is present to hear a code read out, so
                    // `code` is not a possible answer here, only a slower way to
                    // fail: `add laptop` used to default to code and then bail
                    // with the message for a bare `add`, telling an operator who
                    // HAD named a device that they had named nothing.
                    None => Some("file".to_string()),
                };

                // What is left is an explicit --via code (or an interactive
                // answer of "code" that --reuse could not suppress). Refuse
                // before minting anything: the code ceremony has no place to
                // carry a use count.
                if reuse.is_some() && via.as_deref() != Some("file") {
                    crate::bail_usage!(
                        "a spoken pairing code is used once. `--reuse` needs a bounded invitation file: add --out <path>, or use --via file."
                    );
                }

                // A runner is not a member: it gets a temporary KEY, which is
                // what `ephemeral mint` was a separate verb for. Same two
                // questions, third answer to the first one.
                if via.as_deref() == Some("file") {
                    let invitee = crate::add_for::invitee_name(named, name)?;
                    let path = out.unwrap_or_else(|| invite_path_for(invitee.as_deref(), &kind));
                    // The kind is settled; the name rides along. --name used to
                    // be dropped here, so `add --for device --name b` made a
                    // device named after the joiner's hostname.
                    return add_for_cmd(&ui_caps, Some(kind), invitee, allow, expires, reuse, Some(path)).await;
                }
                // A name a member already goes by is not given to a new device
                // on the code path either (the file path asks the same, in
                // `add_for_cmd`): one name, one device.
                if kind == "device" {
                    if let Some(who) = name.as_deref().or(named.as_deref()) {
                        // Data only: the names the daemon's links carry, when it answered.
                        let warm = crate::ctl::try_list_warm().await;
                        if let Some(why) = crate::device_names::member_named_refusal(who, warm.answered()) {
                            return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, why));
                        }
                    }
                }
                let internal = kind == "device";
                if internal {
                    let auth = filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir());
                    own_device_choice_for_authority(&auth).map_err(|msg| {
                        crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, msg)
                    })?;
                }
                crate::pair_cmd::FOR_PERSON
                    .store(kind == "person", std::sync::atomic::Ordering::Relaxed);
                // The ceremony securely bootstraps only when it is ready to
                // mutate. Existing/joined identities are never replaced.
                // `--expires` is the certificate lifetime here, parsed and
                // bounded the same way as the invitation path above. Resolved
                // before the ceremony so a bad value fails before a code shows.
                let enrol_ttl = crate::pair_cmd::code_pair_ttl(expires.as_deref())?;
                let quick = ui_caps.interactive && who_given && via_defaulted;
                // Under --json the code is one event line for a program to
                // show (the desktop app's Make a code), so no terminal is
                // needed. Only this `--for` pairing: temporary access and a
                // plain pair keep their refusal.
                let for_program = crate::exit_codes::json_mode();
                crate::pair_cmd::FOR_PROGRAM.store(for_program, std::sync::atomic::Ordering::Relaxed);
                if code.is_none() && word.is_none() && !crate::interactive_allowed() && !for_program {
                    return Err(add_code_needs_people(named.as_deref()));
                }
                let expected = crate::pair_cmd::expected_keys(&expect_key)?;
                pair_cmd(
                    &server,
                    code,
                    name.or(named),
                    word,
                    relay,
                    internal,
                    allow,
                    enrol_ttl,
                    quick,
                    nearby,
                    expected,
                )
                .await
            } else {
                // No answer given and none required: an ordinary pair, which
                // confers no membership. This is the safe default and the
                // pre-existing behaviour. `--expires` bounds the pairing.
                let pair_ttl = crate::pair_cmd::code_pair_ttl(expires.as_deref())?;
                // `pair_cmd` refuses a non-terminal with the message for a BARE
                // `add`. If arguments were given, answer what was typed instead.
                let args_given = via.is_some() || name.is_some() || !allow.is_empty() || expires.is_some();
                if args_given && code.is_none() && word.is_none() && !crate::interactive_allowed() {
                    return Err(add_code_needs_people(name.as_deref()));
                }
                pair_cmd(&server, code, name, word, relay, false, allow, pair_ttl, false, nearby, Vec::new()).await
            }
        }
        Cmd::Join {
            code,
            invite_file,
            invite_fd,
            name,
            to,
            nearby,
        } => {
            // ONE VERB FOR THE PERSON HOLDING THE THING. They were handed a code
            // or a file; making them know WHICH, and then pick between `join
            // <code>`, `join --invite-file` and `ephemeral enroll
            // --join-key-file`, puts the most spellings in front of the person
            // with the least information.
            //
            // A PATH is safe as a positional; the invitation MATERIAL is not,
            // and still is not accepted here, because argv lands in `ps` output
            // and shell history. So the test is "does this name a file that
            // exists", not "does this look like a token".
            let (code, invite_file) = match code {
                Some(arg)
                    if invite_file.is_none()
                        && invite_fd.is_none()
                        && std::path::Path::new(&arg).is_file() =>
                {
                    (None, Some(std::path::PathBuf::from(arg)))
                }
                other => (other, invite_file),
            };
            // A path that does not exist used to fall through to the code
            // ceremony and come back as "that code doesn't look right", which
            // sends the person hunting for a typo in a code they never typed.
            if let Some(arg) = code.as_deref() {
                if let Some(msg) = crate::identity_flow::join_missing_file_msg(arg, invite_file.is_some() || invite_fd.is_some()) {
                    crate::bail_usage!("{msg}");
                }
            }
            if nearby && (invite_file.is_some() || invite_fd.is_some()) {
                crate::bail_usage!("--nearby takes a pairing code; an invitation is claimed on the server path");
            }
            if let Some(code) = code {
                if invite_file.is_some() || invite_fd.is_some() {
                    crate::bail_usage!("give a code or an invitation file, not both");
                }
                // Same ceremony `add <code>` runs: accepting a code confers no
                // membership by itself, the offering side decides that.
                pair_cmd(&server, Some(code), name, None, relay, false, Vec::new(), None, false, nearby, Vec::new()).await
            } else if invite_file.is_none() && invite_fd.is_none() && ui_caps.interactive {
                // Nothing given at a terminal: ONE prompt that takes a code, an
                // invitation, or a file path, and runs whichever it is. The
                // menu's single accept entry lands here; it used to open the
                // invitation reader, which answered a code with "invitation
                // has an unknown format".
                crate::identity_flow::join_guided(&ui_caps, &server, relay, name, to).await
            } else {
                // No code, no file, nothing to prompt at: the key may be in the
                // environment. `TUNLION_JOIN_KEY=... tunlion join` is the
                // scripted spelling, and it keeps the material out of argv.
                let material = if invite_file.is_none() && invite_fd.is_none() {
                    crate::authkey::from_env_or_file(None)?
                } else {
                    None
                };
                join_cmd(&ui_caps, &server, relay, invite_file, invite_fd, name, to, material).await
            }
        }
        Cmd::Depart => depart_cmd(&server, relay).await,
        Cmd::Devices { action, json } => {
            crate::exit_codes::set_json_mode(json || ui_caps.json, Some("devices"));
            match action {
                None if json || ui_caps.json => {
                    // The one read path (`read_verbs`): the running daemon
                    // answers every caller, and nothing here opens a store
                    // first; this process builds the rows itself only when no
                    // daemon answers.
                    let envelope = read_verbs::answer(&read_verbs::ReadVerb::Devices).await?;
                    ui::json_out(&envelope);
                }
                None => {
                    let listing = crate::listing_snapshot::Listing::new();
                    let nothing_to_list = listing.run(|| {
                        crate::identity_flow::devices_has_nothing_to_list(
                            crate::identity_flow::has_identity_or_membership(),
                            crate::device_view::device_entries(None).len(),
                        )
                    });
                    {
                        // "online" on this screen means what it means in
                        // --json (device_view::presence): the daemon lists
                        // an Up link to the device right now. Seen recently
                        // is shown as lastSeen, never as online.
                        let warm = ctl::try_list_warm().await;
                        let pending = ctl::try_list_pending().await;
                        let now = identity::now_secs();
                        // One name column for the whole screen: the device
                        // list and the key-joined block line up.
                        let (entries, key_rows) = listing.run(|| {
                            (device_entries(warm.answered()), devices_view::key_member_rows_here(warm.answered()))
                        });
                        // The owner's signed name is the name shown, even where a
                        // pairing record still holds the name it paired under.
                        let renamed = crate::device_names::given_over_record_names(
                            &listing.run(crate::listing_snapshot::device_records),
                            &crate::device_names::given_names_here(),
                        );
                        let entries: Vec<_> = entries
                            .into_iter()
                            .map(|mut e| {
                                if let Some(g) = renamed.get(&e.name) {
                                    e.name = g.clone();
                                }
                                e
                            })
                            .collect();
                        let w = fleet_ui::devices::name_width(
                            entries
                                .iter()
                                .map(|d| d.name.as_str())
                                .chain(key_rows.iter().filter_map(|r| r["name"].as_str())),
                        );
                        let rendered = fleet_ui::devices::render_devices_for(
                            &entries,
                            pending_request_count(pending.answered()),
                            crate::identity_role::Role::current().is_owner(),
                            w,
                        );
                        // Outstanding invitations, beside the devices they may
                        // yet become: an invitation is access already handed
                        // out, so it is listed where access is listed.
                        let rendered = match fleet_ui::devices::render_invitations(
                            &crate::armed::outstanding(),
                            now,
                        ) {
                            Some(block) => fleet_ui::devices::with_invitations(&rendered, &block),
                            None => rendered,
                        };
                        crate::outln!("{rendered}");
                        // A daemon that runs but gave no answer: nothing is
                        // known to be online, and that is said, not implied.
                        if let Some(why) = devices_view::links_unknown(&warm) {
                            crate::outln!("\n  {why}");
                        }
                        // THIS device was cut by its owner: say so, in the words
                        // `status` and every refusal use.
                        if let Some((_, text)) = crate::device_names::own_standing_here() {
                            crate::outln!("\n  {text}");
                        }
                        if !key_rows.is_empty() {
                            crate::outln!("\n{}", devices_view::key_members_text(&key_rows, w));
                        }
                        // Read only: a device with no identity is told how to
                        // get one, and nothing is minted by looking.
                        if !crate::identity_flow::has_identity_or_membership() {
                            // Paired by code with no identity of its own: `init`
                            // would make this device its OWN owner, the wrong
                            // thing for a device that belongs to someone here.
                            let line = if nothing_to_list {
                                crate::identity_flow::NO_IDENTITY_MSG.to_string()
                            } else {
                                crate::identity_flow::paired_only_hint(&crate::display_name())
                            };
                            ui::say(&format!("  {line}"));
                        }
                        // The screen keeps its shape (the empty list on
                        // stdout, the hint above); the exit says why.
                        if nothing_to_list {
                            return Err(crate::exit_codes::reported(
                                crate::exit_codes::ExitKind::NoIdentity,
                            ));
                        }
                    }
                }
                Some(DevicesAction::Forget { name }) => {
                    // A live fleet certificate outlives its record, so a forget
                    // records its KEY as revoked before dropping the record, and
                    // a revoked record carries its revocation over the same way
                    // (fleet_support::forget_device). The name is then free.
                    //
                    // Destructive, so it asks like `down`, `reset` and `devices
                    // revoke` do: a prompt at a terminal, `-y` from a script.
                    // It was the one destructive verb that did neither.
                    let Some(key) = crate::device_names::key_named(&crate::device_names::known_devices(), &crate::device_names::given_names_here(), &name) else {
                        bail!("no device named '{name}', see `tunlion devices`");
                    };
                    // A device the owner already removed keeps only its record
                    // here (the REMOVED section): forgetting it drops that
                    // record on THIS device, with no owner proof and no second
                    // Remove, on any device that holds one.
                    let already_removed = crate::device_names::standing_here(&key).listed_apart();
                    // Forgetting one of the owner's devices IS removing it: the
                    // one owner-removal path (a signed Remove with owner proof,
                    // as `remove`), then its record, its key refused for good.
                    // A device without owner authority cannot remove one.
                    let removed = !already_removed && crate::freeze_cmd::names_an_enrolled_device(&name);
                    if removed {
                        if !filament_peerloop::owner_authority::owner_authority(&crate::settings::config_dir())
                            .holds_authority_here()
                        {
                            return Err(crate::exit_codes::err(
                                crate::exit_codes::ExitKind::Denied,
                                format!("'{name}' is one of the owner's devices: remove it from a primary device (`tunlion remove {name}` there)"),
                            ));
                        }
                    }
                    ui_caps.confirm(&format!(
                        "forget {name} (delete its record; its key stays refused)"
                    ))?;
                    // Without a person at the owner device the Remove is queued for
                    // `pending confirm` (one consent, F35), as `remove` queues it:
                    // the record and the key go here now, and the exit says the
                    // removal still waits on owner proof.
                    let mut removal_queued = None;
                    if removed {
                        if let Err(e) = crate::freeze_cmd::remove_cmd(name.clone(), Vec::new(), Default::default(), false, true).await {
                            let queued = e
                                .downcast_ref::<crate::exit_codes::Reported>()
                                .is_some_and(|r| r.0 == crate::exit_codes::ExitKind::Queued);
                            if !queued {
                                return Err(e);
                            }
                            removal_queued = Some(e);
                        }
                    }
                    let outcome = crate::fleet_support::forget_device_as(&name, identity::now_secs(), removed || already_removed)?;
                    // Its pending access requests cannot be approved into
                    // anything any more; drop them with the record.
                    crate::withdraw_requests_for(&name);
                    // The store is written; the RUNNING daemon must act on it too
                    // (revocation_live.rs). Render only after it answers, so an
                    // unconfirmed daemon never leaves a success line behind.
                    let answer = crate::revocation_live::tell_daemon().await;
                    match crate::revocation_live::forget_line(&outcome, &answer) {
                        Ok(line) => crate::outln!("{line}"),
                        Err(e) => return Err(crate::revocation_live::unconfirmed_exit(e)),
                    }
                    if let Some(queued) = removal_queued {
                        return Err(queued);
                    }
                }
                Some(DevicesAction::Rename { old, new }) => {
                    if crate::freeze_cmd::names_an_enrolled_device(&old) {
                        crate::freeze_cmd::rename_cmd(old, new, Default::default(), ui_caps.json || cli.json, cli.yes).await?;
                    } else {
                        // A pairing record with no enrolment: only a local alias.
                        crate::fleet_support::rename_device(&old, &new)?;
                        crate::outln!(
                            "renamed '{old}' -> '{new}' (local alias only, the secret, and the other side, are unchanged)"
                        );
                    }
                }
                Some(DevicesAction::Vouch { a, b }) => {
                    introduce_cmd(&server, &a, &b, relay).await?;
                }
            }
            Ok(())
        }
        Cmd::Update { check, beta } => update_cmd(check, beta).await,
        Cmd::Completions { shell } => {
            use clap::CommandFactory;
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "tunlion",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Cmd::Man { page } => {
            if let Some(p) = page {
                if p == "routing" {
                    crate::outln!("{}", include_str!("../docs/tunlion-routing.md"));
                    return Ok(());
                }
                // Unknown page: print clear message instead of falling through to roff
                if std::io::stdout().is_terminal() {
                    eprintln!("no manual page '{p}'; available: routing");
                    eprintln!(
                        "try `tunlion man` for the full help, or `tunlion man routing` for the connection model."
                    );
                } else {
                    // Piped: still emit roff for backward compatibility
                    use clap::CommandFactory;
                    clap_mangen::Man::new(Cli::command()).render(&mut std::io::stdout())?;
                }
                return Ok(());
            }
            // Bare `tunlion man`: readable on TTY, roff when piped
            if std::io::stdout().is_terminal() {
                use clap::CommandFactory;
                Cli::command().print_long_help()?;
            } else {
                use clap::CommandFactory;
                clap_mangen::Man::new(Cli::command()).render(&mut std::io::stdout())?;
            }
            Ok(())
        }
        Cmd::Ssh { peer, args } => {
            require_known_device(&peer)?;
            // #219: a device whose invitation ceiling excludes shell can never
            // serve one, and the denial was surfacing as a silent hang (the
            // acceptor's l2-close is only sent when the acceptor is ON). Say so
            // before opening anything, matching the #206 mount pre-check.
            if let Some(caps) = principal_ceiling_for(&crate::device_names::DeviceAddr::new(peer.as_str())) {
                if !filament_peerloop::recv::store::ceiling_covers(Some(&caps), "shell") {
                    bail!("{}", crate::identity_state::ceiling_refusal_here("shell", &crate::device_names::DeviceAddr::new(peer.as_str()), "shell", &caps));
                }
            }
            l2::ssh_cmd(&server, &crate::device_names::DeviceAddr::new(peer.as_str()), &args, relay).await
        }
        Cmd::Shell { peer, request, for_, args } => {
            let opened_flow = ui_caps.interactive && (peer.is_none() || interactive_requested());
            let peer = match peer {
                Some(peer) => peer,
                None if ui_caps.interactive => {
                    let labels = crate::devices_store::paired_labels();
                    if labels.is_empty() {
                        bail!("no devices are connected; start with `tunlion add`");
                    }
                    let selected = codeentry::pick("OPEN A TERMINAL ON", &labels)?
                        .ok_or_else(|| anyhow!("cancelled"))?;
                    labels[selected].clone()
                }
                None => {
                    crate::bail_usage!("shell needs a device in non-interactive mode: name one after `tunlion shell` (`tunlion devices` lists them)")
                }
            };
            require_known_device(&peer)?;
            // The home screen offers the last interactive shell first, so the
            // thing you do most is one Enter away (first_screen::recent_action).
            if ui_caps.interactive && args.is_empty() {
                crate::first_screen::remember_shell(&peer);
            }
            // #219: a device whose invitation ceiling excludes shell can never
            // serve one, and the denial was surfacing as a silent hang (the
            // acceptor's l2-close is only sent when the acceptor is ON). Say so
            // before opening anything, matching the #206 mount pre-check.
            if let Some(caps) = principal_ceiling_for(&crate::device_names::DeviceAddr::new(peer.as_str())) {
                if !filament_peerloop::recv::store::ceiling_covers(Some(&caps), "shell") {
                    bail!("{}", crate::identity_state::ceiling_refusal_here("shell", &crate::device_names::DeviceAddr::new(peer.as_str()), "shell", &caps));
                }
            }
            if opened_flow {
                eprintln!();
                eprintln!("  {}", ui::paint(ui::Tone::Brand, "REMOTE TERMINAL"));
                eprintln!("  device   {peer}", peer = crate::device_names::shown(&peer));
                eprintln!("  channel  native encrypted PTY");
                eprintln!("  access   the remote device enforces its shell grant and OS account");
                eprintln!("  command  tunlion shell {}", command_arg(&peer));
                let confirmation = prompt_line("\n  Press Enter to open it, or type cancel: ")?;
                if confirmation.eq_ignore_ascii_case("cancel") {
                    bail!("cancelled");
                }
            }
            let ctx = crate::access_ask::AskCtx {
                peer: peer.clone(),
                verb: "shell",
                request: request_window(request, for_.as_deref())?,
                interactive: ui_caps.interactive && std::io::IsTerminal::is_terminal(&std::io::stderr()),
            };
            let (server, addr) = (server.as_str(), crate::device_names::DeviceAddr::new(peer.as_str()));
            crate::access_ask::with_ask(&ctx, move |_ask| {
                let (addr, args) = (addr.clone(), args.clone());
                async move { l2::pty_cmd(server, &addr, relay, args).await }
            })
            .await
        }
        Cmd::Exec {
            peer,
            shell,
            tty,
            cwd,
            env,
            request,
            for_,
            argv,
        } => {
            let peer = match peer {
                Some(peer) => peer,
                None if ui_caps.interactive => {
                    let labels = crate::devices_store::paired_labels();
                    if labels.is_empty() {
                        bail!("no devices are connected; start with `tunlion add`");
                    }
                    let selected = codeentry::pick("RUN COMMAND ON", &labels)?
                        .ok_or_else(|| anyhow!("cancelled"))?;
                    labels[selected].clone()
                }
                None => {
                    crate::bail_usage!(
                        "exec needs a device in non-interactive mode: name one after `tunlion exec` (`tunlion devices` lists them)"
                    )
                }
            };
            require_known_device(&peer)?;
            // Same ceiling pre-check as a shell: exec rides the shell grant,
            // so a device whose invitation ceiling excludes shell can never
            // serve one. Say so before opening anything, like #219 did.
            if let Some(caps) = principal_ceiling_for(&crate::device_names::DeviceAddr::new(peer.as_str())) {
                if !filament_peerloop::recv::store::ceiling_covers(Some(&caps), "shell") {
                    bail!("{}", crate::identity_state::ceiling_refusal_here("exec", &crate::device_names::DeviceAddr::new(peer.as_str()), "shell", &caps));
                }
            }
            if argv.is_empty() {
                crate::bail_usage!("exec needs a command: tunlion exec {} -- <command>", crate::refusal::word(&peer));
            }
            // --shell wraps here, visibly, on the initiator side: the receiver
            // never invokes a shell on its own.
            let final_argv = crate::exec_send::build_argv(&argv, shell);
            let mut pairs = Vec::new();
            for e in &env {
                pairs.push(crate::exec_send::parse_env_pair(e)?);
            }
            let ctx = crate::access_ask::AskCtx {
                peer: peer.clone(),
                verb: "exec",
                request: request_window(request, for_.as_deref())?,
                interactive: ui_caps.interactive && std::io::IsTerminal::is_terminal(&std::io::stderr()),
            };
            let opts = crate::exec_send::ExecOpts {
                argv: final_argv,
                tty,
                cwd,
                env: pairs,
                ask: None,
            };
            // The remote status becomes our own exit code (backup.rs precedent).
            // Refusals and link failures bail with the reason instead; one an
            // approval could lift offers to ask (access_ask).
            let (server_s, addr) = (server.as_str(), crate::device_names::DeviceAddr::new(peer.as_str()));
            let code = crate::access_ask::with_ask(&ctx, move |ask| {
                let mut o = opts.clone();
                o.ask = ask;
                let addr = addr.clone();
                async move { crate::exec_send::exec_cmd(server_s, &addr, relay, o).await }
            })
            .await?;
            match code {
                0 => Ok(()),
                code => Err(crate::exit_codes::exit_with(code)),
            }
        }
        Cmd::Sync {
            local,
            dest,
            delete,
            dry_run,
            json_lines,
        } => {
            if json_lines {
                // NDJSON is still machine output: failures and interrupts
                // answer in JSON too.
                crate::exit_codes::set_json_mode(true, Some("sync"));
            }
            // `<device>:<remote-dir>`; the remote dir may be empty (the drop root).
            let Some((peer, remote_dir)) = dest.split_once(':') else {
                ui::problem(
                    "sync needs a destination",
                    "the destination is <device>:<remote-dir>",
                    &["tunlion sync ./photos laptop:photos".to_string()],
                );
                return Err(crate::exit_codes::exit_with(2));
            };
            let opts = crate::sync_cmd::SyncOpts {
                delete,
                dry_run,
                json: cli.json && !json_lines,
                json_lines,
            };
            match crate::sync_cmd::run(&server, &local, &crate::device_names::DeviceAddr::new(peer), remote_dir, relay, opts).await {
                0 => Ok(()),
                code => Err(crate::exit_codes::exit_with(code)),
            }
        }
        Cmd::Reach { dev, until_direct, timeout, json, socks } => {
            if socks {
                match dev.as_deref() {
                    Some(d) => crate::bail_usage!(
                        "`reach --socks` moved to `forward --socks`: reach now probes only. Run `tunlion forward {}:<port> --socks`",
                        crate::refusal::word(d)
                    ),
                    None => crate::bail_usage!(
                        "`reach --socks` moved to `forward --socks`: reach now probes only. `tunlion forward` takes the device and port, then --socks"
                    ),
                }
            }
            let json = json || ui_caps.json;
            crate::exit_codes::set_json_mode(json, Some("reach"));
            match dev {
                Some(d) if d.contains(':') => crate::bail_usage!(
                    "`reach <device>:<port>` moved to `forward <device>:<port>`: reach probes only, forward tunnels. Run `tunlion forward {d}`"
                ),
                Some(d) => {
                    require_known_device(&d)?;
                    // A mesh sibling (certified by the same owner key, never
                    // paired here) has no pair channel to dial: its link is the
                    // one the daemon formed on the fleet channel, admitted on
                    // its certificate. So reach asks the daemon about THAT link
                    // instead of attempting a cold dial that cannot work.
                    let sibling = crate::device_names::pairing_key_for(&d).is_none()
                        && crate::fleet_indexed_name(&d);
                    if sibling && !until_direct {
                        // `--until-direct` already watches the daemon's link,
                        // which is the sibling's link, so it needs no branch.
                        return crate::ping::reach_sibling(&crate::device_names::DeviceAddr::new(d.as_str()), json, timeout).await;
                    }
                    if until_direct {
                        crate::ping::reach_until_direct(&crate::device_names::DeviceAddr::new(d.as_str()), timeout.unwrap_or(30), json, relay).await
                    } else {
                        crate::ping::ping_cmd(&server, &crate::device_names::DeviceAddr::new(d.as_str()), 1, json, relay, timeout).await
                    }
                }
                None => crate::bail_usage!(
                    "reach needs a device to probe: name one after `tunlion reach` (`tunlion devices` lists them). To tunnel a port, `tunlion forward` takes the device and port."
                ),
            }
        }
        Cmd::Forward {
            target,
            lport,
            socks,
            port,
            bind,
            http_port,
            allow_remote,
        } => {
            // Reduced builds compile no forward/proxy server, so the client
            // entry points are absent; refuse by name instead of compiling a
            // command that could never work.
            #[cfg(not(feature = "forward-server"))]
            {
                let _ = (target, lport, socks, port, bind, http_port, allow_remote);
                crate::bail_usage!(
                    "this build has no forward/proxy server (compiled without the `forward-server` feature)"
                );
            }
            #[cfg(feature = "forward-server")]
            {
                let (peer, rport) = match target.split_once(':') {
                    Some((p, r)) => (
                        p.to_string(),
                        r.parse().map_err(|_| {
                            crate::exit_codes::err(
                                crate::exit_codes::ExitKind::Usage,
                                format!("invalid port in '{target}'; expected <device>:<port>"),
                            )
                        })?,
                    ),
                    None => crate::bail_usage!("forward needs <device>:<port>, e.g. `tunlion forward laptop:5432`"),
                };
                if socks {
                    l2::proxy_cmd(&server, &bind, port, http_port, relay, allow_remote).await
                } else {
                    require_known_device(&peer)?;
                    let lport = lport.unwrap_or(rport);
                    l2::forward_cmd(&server, lport, &crate::device_names::DeviceAddr::new(peer.as_str()), rport, relay).await
                }
            }
        }
        Cmd::WinPtyRelay {
            cols,
            rows,
            resize,
            argv,
        } => crate::platform::win_pty::relay(cols, rows, &resize, &argv),
        #[cfg(feature = "test-hooks")]
        Cmd::WinPtySmoke { mode } => crate::platform::win_pty_smoke(&mode),
        Cmd::Nc { peer, port } => {
            #[cfg(not(feature = "forward-server"))]
            {
                let _ = (peer, port);
                crate::bail_usage!(
                    "this build has no forward/proxy server (compiled without the `forward-server` feature)"
                );
            }
            #[cfg(feature = "forward-server")]
            {
                require_known_device(&peer)?;
                l2::nc_cmd(&server, &crate::device_names::DeviceAddr::new(peer.as_str()), port, relay).await
            }
        }
        Cmd::Expose {
            port,
            name,
            to,
            peer,
            list,
            off,
        } => {
            if off {
                if let Some(p) = port {
                    ui_caps.confirm("unexpose a port")?;
                    expose::unexpose_cmd(p).await
                } else {
                    crate::bail_usage!("expose --off requires a port number");
                }
            } else {
                expose::expose_cmd(port, name, to, peer, list, &ui_caps).await
            }
        }
        Cmd::Doctor {
            device,
            watch,
            repeat,
            timeout,
            json,
        } => {
            crate::exit_codes::set_json_mode(json || ui_caps.json, Some("doctor"));
            if let Some(d) = &device {
                require_known_device(d)?;
            }
            doctor::doctor_cmd(&server, device.map(crate::device_names::DeviceAddr::new), watch, repeat, json || ui_caps.json, relay, timeout)
                .await
        }
        Cmd::Grant { from, verb, more, on, until, preview, auth } => {
            let json = ui_caps.json || cli.json;
            let (from, verb, on) = match (from, verb) {
                (Some(from), Some(verb)) => (from, verb, on),
                (from, _) if ui_caps.interactive && !json => match crate::grant_pick::pick(from, on).await? {
                    Some(words) => words,
                    None => return Err(crate::cancelled()),
                },
                _ => crate::cli_def::grant_words_missing(std::env::args_os()).exit(),
            };
            crate::grant_cmd::grant_cmd(from, verb, more, on, until, preview, auth, json, cli.yes).await
        }
        Cmd::Rules => crate::rules_cmd::rules_cmd(ui_caps.json || cli.json),
        Cmd::Groups => crate::rules_cmd::groups_cmd(ui_caps.json || cli.json),
        Cmd::Group { group, action, devices, preview, auth } => {
            crate::rules_cmd::group_cmd(group, action, devices, preview, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Grants { action: None } => crate::grant_cmd::grants_cmd(ui_caps.json || cli.json),
        Cmd::Grants { action: Some(action @ (crate::cli_def::GrantsAction::EndRule { .. } | crate::cli_def::GrantsAction::ExtendRule { .. })) } => {
            crate::grant_cmd::rule_cmd(action, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Grants { action: Some(action) } => crate::grant_cmd::access_cmd(action, ui_caps.json || cli.json).await,
        Cmd::Revoke { grant, auth } => {
            crate::grant_cmd::revoke_cmd(grant, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Never { who, verb, more, on, off, preview, auth } => {
            crate::grant_cmd::never_cmd(who, verb, more, on, off, preview, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Freeze { device, auth } => {
            crate::freeze_cmd::freeze_cmd(device, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Unfreeze { device, auth } => {
            crate::freeze_cmd::unfreeze_cmd(device, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Remove { device, keep, auth } => {
            crate::freeze_cmd::remove_cmd(device, keep, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::History { device } => crate::history_cmd::history_cmd(device, ui_caps.json || cli.json),
        Cmd::Mount {
            peer,
            remote,
            local,
            read_write,
            options,
            foreground,
            save_auto,
            list,
            check,
            save_profile,
            apply_profile,
            profiles,
            delete_profile,
            off,
        } => {
            if let Some(path) = off {
                ui_caps.confirm(&format!("unmount {path}"))?;
                mount::unmount_cmd(&path)
            } else if let Some(name) = save_profile {
                mount::save_profile_cmd(&name)
            } else if let Some(name) = apply_profile {
                mount::apply_profile_cmd(&name, &server, relay).await
            } else if profiles {
                mount::profiles_cmd()
            } else if let Some(name) = delete_profile {
                mount::delete_profile_cmd(&name)
            } else if list {
                mount::list_cmd()
            } else if let Some(path) = check {
                mount::check_cmd(&path)
            } else {
                if options.is_some() || foreground || save_auto {
                    crate::bail_usage!(
                        "--options, --foreground, and --save-auto belong to the retired sshfs path and are not supported by mesh-native mount"
                    );
                }
                // A missing local prerequisite (no FUSE) is a problem with this
                // machine's setup, not a failure of the mount: exit 2 (usage:
                // bad input or environment), before anything connects.
                crate::platform::mount_prerequisite().map_err(|m| {
                    crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, m)
                })?;
                let plan = resolve_mount_plan(&ui_caps, peer, remote, local, read_write)?;
                require_known_device(&plan.peer)?;
                // Before any network work, and long before a "mounted." line:
                // FUSE itself must be usable here. Without this, a missing
                // /dev/fuse or fusermount3 printed "ok mounted." and then a bare
                // "No such file or directory (os error 2)".
                if let Err(why) = crate::platform::fuse_prerequisites() {
                    bail!("cannot mount here: {why}");
                }
                let client = l2::mount_cmd(&server, &crate::device_names::DeviceAddr::new(plan.peer.as_str()), relay, &plan.remote).await?;
                #[cfg(any(
                    target_os = "linux",
                    all(target_os = "macos", feature = "mount-macos"),
                    all(target_os = "windows", feature = "mount-windows")
                ))]
                {
                    return mount_fuse_cmd(client, &plan).await;
                }
                #[cfg(not(any(
                    target_os = "linux",
                    all(target_os = "macos", feature = "mount-macos"),
                    all(target_os = "windows", feature = "mount-windows")
                )))]
                {
                    let _ = client;
                    bail!("local mount adapter is not available on this platform")
                }
            }
        }
        Cmd::Requests { action: None } if ui_caps.json || cli.json => crate::requests_report::requests_json().await,
        Cmd::Requests { action } => requests_cmd(action, cli.yes).await,
        Cmd::Skill { action } => crate::skill::skill_cmd(action, ui_caps.json || cli.json),
        Cmd::Demo { auto, step, speed, reduced_motion } => {
            crate::demo::demo_cmd(crate::demo::Opts { auto, step, speed, reduced_motion }).await
        }
        Cmd::Backup {
            peer,
            source,
            dest,
            exclude,
            dry_run,
            delete,
            options,
        } => {
            require_known_device(&peer)?;
            backup::backup_cmd(
                &server, &crate::device_names::DeviceAddr::new(peer.as_str()), &source, &dest, exclude, dry_run, delete, options, relay,
            )
            .await
        }
    }
}

/// `add ... --via code` with no terminal: print the refusal addressed to the
/// arguments that were given, and fail as a usage error (exit 2).
fn add_code_needs_people(named: Option<&str>) -> anyhow::Error {
    let (message, _) = fleet_ui::pair_ui::err_add_code_noninteractive(named);
    ui::critical(&message);
    crate::exit_codes::reported(crate::exit_codes::ExitKind::Usage)
}



/// The window `--request [--for W]` asks for (1h by default), or None.
fn request_window(request: bool, for_: Option<&str>) -> Result<Option<filament_peerloop::consent::Ask>> {
    if !request {
        return Ok(None);
    }
    match for_ {
        None => Ok(Some(filament_peerloop::consent::Ask::For(3600))),
        Some(w) => crate::ask_window::parse_window(w, crate::capability::now_secs(), true)
            .map(Some)
            .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, format!("--for: {e}"))),
    }
}
