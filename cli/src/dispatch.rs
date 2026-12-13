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
use crate::certified_device_names;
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
use crate::device_record_exists;
use crate::devices_info;
use crate::devices_store::devices_load;
use crate::doctor;
use crate::down_cmd;
use crate::drop_dir;
use crate::enrollment::enroll_and_send_cmd;
use crate::expose;
use crate::first_screen_actions;
use crate::fleet_ui;
use crate::format_approval_expiry;
use crate::identity;
use crate::init_experience;
use crate::install_transport_hooks;
use crate::interactive_requested;
use crate::invite_path_for;
use crate::join_cmd;
use crate::l2;
use crate::l3;
use crate::load_owner_key;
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
pub(crate) use devices_view::{devices_json_envelope, devices_json_rows_in, silent_names};
#[cfg(test)]
pub(crate) use devices_view::devices_json_rows_from;
use devices_view::answering_links;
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
pub(crate) fn own_device_choice(owner_here: bool, joined_cert_file: bool) -> Result<(), String> {
    own_device_choice_for(owner_here, joined_cert_file, false, &[])
}

/// Authority-aware check for "Another device I own": distinguishes a Touch ID
/// only device, an owner key held on another named device, and a joined-only
/// device with no owner key anywhere. Pure.
pub(crate) fn own_device_choice_for(
    owner_here: bool,
    joined_cert_file: bool,
    has_touchid: bool,
    holders: &[String],
) -> Result<(), String> {
    if owner_here || !joined_cert_file {
        Ok(())
    } else if has_touchid {
        Err(
            "This device cannot make another device one of yours: certifying a new device \
             requires the root owner key, and this device only holds a Touch ID key (which \
             approves mesh changes on existing certified devices). Run `tunlion add` on the \
             device that holds your owner key, and choose Another device I own there."
                .to_string(),
        )
    } else if !holders.is_empty() {
        let list = crate::owner_proof::and_list(holders);
        Err(format!(
            "This device cannot make another device one of yours: your owner key is on {list}, \
             not here. Run `tunlion add` on {list}, and choose Another device I own there."
        ))
    } else {
        Err(
            "This device cannot make another device one of yours: it holds no owner key \
             (it joined through another device). Run `tunlion add` on the device that \
             holds your owner key, and choose Another device I own there."
                .to_string(),
        )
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

pub(crate) async fn async_main() -> Result<()> {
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
    // directory, and skip the housekeeping below, which writes a stamp file.
    if crate::demo::invoked(&std::env::args().collect::<Vec<_>>()) {
        crate::demo::isolate();
    }
    if !crate::demo::isolated() {
        match platform::Paths::repair_sensitive_permissions() {
            Ok(repaired) if repaired > 0 => {
                eprintln!("tunlion: repaired permissions on {repaired} sensitive config path(s)");
            }
            Ok(_) => {}
            Err(e) => eprintln!("tunlion: sensitive config permission repair failed: {e}"),
        }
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
                &|t| devices_load().iter().any(|(n, _)| n == t),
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
                        && devices_load().iter().any(|(n, _)| *n == argv[2]);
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
                    argv.insert(2, format!("{peer}:{rport}"));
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
                    std::process::exit(2);
                }
                BareTarget::Unknown => {
                    // Not a command, path, code, or paired device. Give a tunlion-native
                    // error with a did-you-mean over BOTH commands and device names,
                    // instead of clap's bare "unrecognized subcommand" (smart errors).
                    // The 0.7.5 rule: a deleted legacy name errors with a did-you-mean.
                    // The levenshtein hint below cannot match the renames (recv->receive
                    // is distance 3, pair->add is 4, identity->id is 8), so map them
                    // explicitly: this audience meets the product afresh and the old
                    // names should teach the new ones, not silently route.
                    let legacy = match first.as_str() {
                        "recv" => Some("receive"),
                        "pair" => Some("add"),
                        "identity" => Some("id"),
                        // 0.8.3: invite was absorbed into add --for <device|person>.
                        // The did-you-mean teaches instead of silently routing.
                        "invite" => Some("add --for"),
                        _ => None,
                    };
                    if let Some(h) = legacy {
                        eprintln!("tunlion: '{first}' is not a command");
                        eprintln!(
                            "  did you mean '{h}'?  the command was renamed; `tunlion --help` lists everything"
                        );
                        std::process::exit(2);
                    }
                    let mut cands: Vec<String> = cmd_names.iter().cloned().collect();
                    cands.extend(devices_load().into_iter().map(|(n, _)| n));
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
                    std::process::exit(2);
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
        std::process::exit(2);
    }
    if argv.len() == 1 && std::io::stdin().is_terminal() {
        let device_count = devices_load().len();
        // Say the state in words. "PAUSED" on a fresh install read as an error
        // when it only meant "not running in the background", which is normal.
        let devices = match device_count {
            0 => "no devices yet".to_string(),
            1 => "1 device".to_string(),
            n => format!("{n} devices"),
        };
        let header = if daemon_alive().is_some() {
            format!("TUNLION  /  {devices}  /  ready")
        } else {
            format!("TUNLION  /  {devices}")
        };
        let owner = identity::UserKey::load(&crate::platform::PlatformKeyStore)?.is_some();
        let joined = !owner && local_device_cert().is_some();
        // Connect to signaling while the person reads the menu, so a pairing
        // code is ready the moment they ask for one (see preconnect.rs).
        crate::preconnect::start(crate::preconnect::default_server());
        // ONE list: everyday actions first, the rarer ones after; the picker
        // scrolls it in place. The last interactive shell, if its device is
        // still known, leads it: Enter repeats it.
        let recent = crate::first_screen::recent_action(&devices_load().into_iter().map(|(n, _)| n).collect::<Vec<_>>());
        let chosen = {
            let mut actions: Vec<(String, String)> = first_screen_actions(owner, joined, device_count)
                .into_iter()
                .map(|(l, v)| (l.to_string(), v.to_string()))
                .collect();
            // An own device that says it is locked down gets its way back on
            // the same list, after the everyday actions.
            if owner || joined {
                let warm = crate::ctl::try_list_warm().await;
                let at = actions.len().min(3);
                for (i, (label, verb)) in lockdown_off_actions(warm.as_ref()).into_iter().enumerate() {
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
                    std::process::exit(i32::from(crate::first_screen::HOME_CLOSED));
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
    let Some(cmd) = cli.cmd else {
        return tour_cmd();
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
        crate::state_files::check_all()?;
    }
    // Device names: a name given to a device takes the label rule, and a name
    // that selects a device resolves to its stored spelling (device_names.rs).
    let cmd = crate::device_names::canonicalize_cmd(cmd)?;
    match cmd {
        Cmd::Init {
            name,
            inbox,
            recovery_file,
            recovery_fd,
            background,
            no_background,
        } => {
            let out = init_experience(
                &ui_caps,
                &server,
                relay,
                name,
                inbox,
                recovery_file,
                recovery_fd,
                background,
                no_background,
            )
            .await;
            out
        }
        Cmd::Setup {
            posture,
            name,
            owner_device,
            window_secs,
            phrase_out,
            phrase_file,
            add_passkey,
            passkey_label,
            join_codes,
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
                join_codes,
                ui_caps.json || cli.json,
                cli.yes,
            )
            .await
        }
        Cmd::Owner { action } => {
            crate::owner_proof::owner_cmd(action, &server, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Pending { action } => {
            crate::owner_proof::pending_cmd(action, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Key { action } => match action {
            crate::cli_def::KeyAction::Create { groups, uses, reusable, expires, ephemeral, auth } => {
                crate::auth_keys::key_create_cmd(
                    groups,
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
            let peer = to.clone();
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
                    to,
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
            crate::lockdown_off::run_remote(&device, ui_caps.json || cli.json).await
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
            crate::mesh_name::set_cmd(&name, ui_caps.json || cli.json)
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
            if let Some(name) = device {
                // Show a specific device's info.
                let all = devices_load();
                let entry = all.iter().find(|(n, _)| n == &name);
                if entry.is_none() && !device_record_exists(&name) {
                    bail!("no device named '{name}', see `tunlion devices`");
                }
                // main's effective_device_caps (it folds in expiry and revocation
                // rather than reading the raw list) with the fleet-safe channel:
                // a fleet sibling has no pair secret and therefore no pair
                // channel, and its overlay address is the thing this command
                // exists to show, so report that and leave the channel empty
                // rather than refusing to answer.
                let caps = effective_device_caps(&name);
                let channel = entry
                    .map(|(_, secret)| channel_of(secret))
                    .unwrap_or_default();
                // Load lastSeen and overlay addresses from the device store.
                let (last_seen, stored_v6, stored_v4) =
                    devices_info(&name).unwrap_or((0, None, None));
                let last_seen_str = if last_seen == 0 {
                    "never".to_string()
                } else {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let ago = now.saturating_sub(last_seen);
                    if ago < 60 {
                        "just now".to_string()
                    } else if ago < 3600 {
                        format!("{}m ago", ago / 60)
                    } else if ago < 86400 {
                        format!("{}h ago", ago / 3600)
                    } else {
                        format!("{}d ago", ago / 86400)
                    }
                };
                let l3_status = crate::l3_state::current().await;
                if json_output {
                    crate::outln!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "verb": "addr",
                            "name": name,
                            "channel": channel,
                            "caps": caps,
                            "lastSeen": last_seen,
                            "lastSeenLabel": last_seen_str,
                            "overlayV6": stored_v6,
                            "overlayV4": stored_v4,
                            "host": crate::l3::device_host(&name, crate::l3::mesh_name().as_deref()),
                            "l3": l3_status,
                        }))?
                    );
                } else {
                    crate::outln!("  {}", ui::paint(ui::Tone::Bold, &name));
                    crate::outln!("  channel:  {}", &channel[..12.min(channel.len())]);
                    // Show overlay addresses if we have them.
                    if let Some(v6) = &stored_v6 {
                        let v4_str = stored_v4
                            .as_ref()
                            .map(|a| format!(" / {a}"))
                            .unwrap_or_default();
                        crate::outln!("  overlay:  {v6}{v4_str}");
                        crate::outln!("  host:     {}", crate::l3::device_host(&name, crate::l3::mesh_name().as_deref()));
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
                    crate::outln!("  last seen: {last_seen_str}");
                }
            } else {
                // Show this machine's address.
                let id = overlay::load_identity()?;
                let my_name = config_get("name").unwrap_or_else(|| l3::hostname());
                let mesh_name = l3::sanitize_host(&my_name);
                let l3_status = crate::l3_state::current().await;
                if json_output {
                    crate::outln!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "verb": "addr",
                            "name": mesh_name,
                            "overlayV6": id.addr().to_string(),
                            "overlayV4": id.addr_v4().to_string(),
                            "host": crate::l3::device_host(&mesh_name, crate::l3::mesh_name().as_deref()),
                            // LIVE endpoint truth. `state:down` means the
                            // address above is identity-only: do not dial it.
                            "l3": l3_status,
                        }))?
                    );
                } else if v4 {
                    // Keep the bare address for scripts, but never let the
                    // exit status or stderr imply it is routable.
                    crate::outln!("{}", id.addr_v4());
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
                    crate::outln!("  {}", ui::paint(ui::Tone::Bold, &mesh_name));
                    crate::outln!("  overlay:  {} (v4) / {} (v6)", id.addr_v4(), id.addr());
                    crate::outln!("  host:     {}", crate::l3::device_host(&mesh_name, crate::l3::mesh_name().as_deref()));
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
                    let key = identity::UserKey::load(&crate::platform::PlatformKeyStore)?;
                    match key {
                        None => {
                            if let Ok(raw) = std::fs::read_to_string(local_device_cert_path()) {
                                if let Ok(record) = serde_json::from_str::<Value>(&raw) {
                                    if let Some(cert) =
                                        identity::DeviceCert::from_json(&record["cert"])
                                    {
                                        let fingerprint = hex::encode(cert.user_pub)
                                            .chars()
                                            .take(8)
                                            .collect::<String>();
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
                                                    "role": "joined-device",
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
                                                "  role:              joined device (no owner signing key)"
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
                            if local_device_cert_path().exists() {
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
                                            "role": "joined-device",
                                        }))?
                                    );
                                } else {
                                    crate::ui::say(&format!(
                                        "this device holds a joined certificate that could not be read; `tunlion join` again from a clean device."
                                    ));
                                }
                            } else if let Some(view) = crate::status_cmd::id_key_member_view(
                                crate::auth_keys::self_membership().as_ref(),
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
                        Some(uk) => {
                            let uk_pub = uk.public_key_bytes();
                            let certified = certified_device_names(&uk_pub);
                            if ui_caps.json {
                                let devices = certified
                                    .iter()
                                    .map(|(name, cert)| {
                                        json!({
                                            "name": name,
                                            "devicePub": hex::encode(cert.device_pub),
                                            "expires": cert.expires,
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
                                        "identity": uk.fingerprint(),
                                        "fingerprint": uk.fingerprint(),
                                        "publicKey": uk.public_key_hex(),
                                        "role": "owner",
                                        "holdsOwnerSigningKey": true,
                                        "devices": devices,
                                    }))?
                                );
                                return Ok(());
                            }
                            crate::outln!(
                                "  user fingerprint: {}",
                                ui::paint(ui::Tone::Bold, &uk.fingerprint())
                            );
                            crate::outln!(
                                "  public key:       {}",
                                ui::paint(ui::Tone::Dim, &uk.public_key_hex())
                            );
                            let mut found = 0usize;
                            for (name, cert) in certified {
                                let exp = if identity::now_secs() >= cert.expires {
                                    "EXPIRED".to_string()
                                } else {
                                    crate::device_view::remaining_span(
                                        cert.expires.saturating_sub(identity::now_secs()),
                                    )
                                };
                                crate::outln!(
                                    "  {} {}",
                                    ui::paint(ui::Tone::Bold, &name),
                                    ui::paint(ui::Tone::Dim, &format!("(valid {exp})"))
                                );
                                found += 1;
                            }
                            if found == 0 {
                                crate::outln!(
                                    "  {}",
                                    ui::paint(
                                        ui::Tone::Warn,
                                        "no stored local device record; this device's certificate is minted on demand from the identity above"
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
                if let Some(reply) = crate::ctl::try_depart().await {
                    if reply["told"].as_u64().unwrap_or(0) > 0 {
                        crate::ui::say("  told the owner this ephemeral device is leaving");
                        // Let the goodbye leave before the links close.
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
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
        Cmd::Uninstall => {
            crate::platform::ServiceHost::detect().uninstall();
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
                        // The inviter's choice decides, so it must be
                        // honoured or refused out loud: a joined-only
                        // device (certificate file, no owner key) cannot
                        // certify, and silently pairing instead is the
                        // downgrade the owner hit on his Mac. The joined
                        // test is the cert FILE: `local_device_cert()` mints
                        // a self-cert on demand and would also refuse a
                        // blank device that could still bootstrap here.
                        let owner = identity::UserKey::load(&crate::platform::PlatformKeyStore)?.is_some();
                        let config_dir = crate::settings::config_dir();
                        let has_touchid = crate::touchid::paths(&config_dir).sealed.is_file();
                        let holders = match crate::own_device::owner_key_at(&config_dir) {
                            Some(crate::own_device::OwnerKeyAt::Elsewhere(hs)) => hs,
                            _ => Vec::new(),
                        };
                        own_device_choice_for(owner, local_device_cert_path().exists(), has_touchid, &holders).map_err(|msg| {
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
                let internal = kind == "device";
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
                pair_cmd(&server, code, name, word, relay, false, allow, pair_ttl, false, nearby).await
            }
        }
        Cmd::Join {
            code,
            invite_file,
            invite_fd,
            name,
            to,
            nearby,
            timeout_secs,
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
                if filament_peerloop::access_store::MeshJoinCode::looks_like(&code) {
                    return crate::owner_proof::join_mesh_cmd(
                        &server,
                        &code,
                        name,
                        timeout_secs,
                        ui_caps.json || cli.json,
                    )
                    .await;
                }
                // Same ceremony `add <code>` runs: accepting a code confers no
                // membership by itself, the offering side decides that.
                pair_cmd(&server, Some(code), name, None, relay, false, Vec::new(), None, false, nearby).await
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
                None => {
                    let all = devices_load();
                    // Every row below reads the device and access stores
                    // through this one snapshot (`listing_snapshot`).
                    let listing = crate::listing_snapshot::Listing::new();
                    // Nothing to list and no identity: the same answer `id`
                    // gives (exit 9), not an empty list with exit 0 beside a
                    // `status` that exits nonzero. A keyless device that
                    // paired by code still lists its devices, with the hint.
                    let nothing_to_list = listing.run(|| {
                        crate::identity_flow::devices_has_nothing_to_list(
                            crate::identity_flow::has_identity_or_membership(),
                            crate::device_view::device_entries(None).len(),
                        )
                    });
                    if nothing_to_list && (json || ui_caps.json) {
                        return Err(crate::identity_flow::no_identity(true));
                    }
                    if json || ui_caps.json {
                        // ONE source of truth for "online": the same answering
                        // links and the same per-row rule the human list uses
                        // (device_entries). The JSON computed its own set by
                        // pinging the stored names, and said false for a
                        // device the human list showed online and a send
                        // reached. null when no daemon answers: then nothing
                        // here can know, as the human row omits it (#217).
                        let arr = devices_json_rows_in(&all, &listing).await;
                        // The envelope every other --json verb uses
                        // (docs/agent-output-audit.md section 4): the array
                        // is `data.devices`, unchanged one level down.
                        // `schema: 2`; schema 1 was the bare array.
                        // `data.l3` makes the local endpoint's live state
                        // explicit, so a script cannot read a stored overlay
                        // address as a route that exists.
                        let l3 = crate::l3_state::current().await;
                        let mut envelope = devices_json_envelope(arr, l3);
                        // Outstanding invitations: unexpired, not withdrawn,
                        // claims left. `[]` when there are none, so a script
                        // can tell "none" from "this version does not say".
                        envelope["data"]["invitations"] = Value::Array(
                            crate::armed::outstanding().iter().map(|o| o.to_json()).collect(),
                        );
                        ui::json_out(&envelope);
                    } else {
                        // "online" on this screen means what it means in
                        // --json (device_view::presence): the device answered
                        // a liveness ping on the held link just now (or the
                        // link reaches one of its command processes), or, with
                        // no daemon link at all, a process here saw it lately.
                        // A held link alone showed a SIGSTOPped, stopped or
                        // wiped peer as "online (last seen just now)" while
                        // every send to it failed; a link that fails its ping
                        // is offline whatever lastSeen says (split_by_ping).
                        let warm = answering_links(ctl::try_list_warm().await).await;
                        let pending = ctl::try_list_pending().await;
                        let now = identity::now_secs();
                        // Honest roster heading: show the epoch and when it was
                        // received, never "current"; and distinguish an expired
                        // roster (stale in both directions) from one never seen.
                        let roster_heading = match crate::roster::roster_staleness(now) {
                            crate::roster::RosterStaleness::Fresh { epoch, received_at } => {
                                let ago = now.saturating_sub(received_at);
                                let ago = if ago < 60 { "just now".to_string() } else if ago < 3600 { format!("{}m ago", ago / 60) } else { format!("{}h ago", ago / 3600) };
                                Some(format!("MESH  /  your owner's other devices (epoch {epoch}, received {ago})"))
                            }
                            crate::roster::RosterStaleness::Expired => Some(
                                "MESH  /  your owner's other devices (roster expired; reconnect to the owner to refresh)".to_string(),
                            ),
                            crate::roster::RosterStaleness::None => None,
                        };
                        // One name column for the whole screen: the device
                        // list and the key-joined block line up.
                        let (entries, key_rows) = listing.run(|| {
                            (device_entries(warm.as_ref()), devices_view::key_member_rows_here(warm.as_ref()))
                        });
                        let w = fleet_ui::devices::name_width(
                            entries
                                .iter()
                                .map(|d| d.name.as_str())
                                .chain(key_rows.iter().filter_map(|r| r["name"].as_str())),
                        );
                        let rendered = fleet_ui::devices::render_devices_for(
                            &entries,
                            pending_request_count(pending.as_ref()),
                            roster_heading,
                            load_owner_key().is_some(),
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
                    if !device_record_exists(&name) {
                        bail!("no device named '{name}', see `tunlion devices`");
                    }
                    ui_caps.confirm(&format!(
                        "forget {name} (delete its record; its key stays refused)"
                    ))?;
                    let outcome = crate::fleet_support::forget_device(&name, identity::now_secs())?;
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
                }
                Some(DevicesAction::Rename { old, new }) => {
                    // Rename in place on the raw record so caps/v2 fields ride
                    // along (remove+store dropped the renamed device's caps).
                    crate::fleet_support::rename_device(&old, &new)?;
                    crate::outln!(
                        "renamed '{old}' -> '{new}' (local alias only, the secret, and the other side, are unchanged)"
                    );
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
        Cmd::Shell { peer, ssh, request, for_, args } => {
            let opened_flow = ui_caps.interactive && (peer.is_none() || interactive_requested());
            let peer = match peer {
                Some(peer) => peer,
                None if ui_caps.interactive => {
                    let devices = devices_load();
                    if devices.is_empty() {
                        bail!("no devices are connected; start with `tunlion add`");
                    }
                    let labels = devices
                        .iter()
                        .map(|(name, _)| name.clone())
                        .collect::<Vec<_>>();
                    let selected = codeentry::pick("OPEN A TERMINAL ON", &labels)?
                        .ok_or_else(|| anyhow!("cancelled"))?;
                    devices[selected].0.clone()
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
            if let Some(caps) = principal_ceiling_for(&peer) {
                if !caps.iter().any(|c| c == "shell") {
                    bail!("{}", crate::identity_state::ceiling_refusal_here("shell", &peer, "shell", &caps));
                }
            }
            if opened_flow {
                eprintln!();
                eprintln!("  {}", ui::paint(ui::Tone::Brand, "REMOTE TERMINAL"));
                eprintln!("  device   {peer}");
                eprintln!(
                    "  channel  {}",
                    if ssh {
                        "SSH over Tunlion"
                    } else {
                        "native encrypted PTY"
                    }
                );
                eprintln!("  access   the remote device enforces its shell grant and OS account");
                eprintln!(
                    "  command  tunlion shell {}{}",
                    command_arg(&peer),
                    if ssh { " --ssh" } else { "" }
                );
                let confirmation = prompt_line("\n  Press Enter to open it, or type cancel: ")?;
                if confirmation.eq_ignore_ascii_case("cancel") {
                    bail!("cancelled");
                }
            }
            if ssh {
                if request {
                    crate::bail_usage!("--request asks over the native terminal; drop --ssh: tunlion shell {} --request", crate::refusal::word(&peer));
                }
                l2::ssh_cmd(&server, &peer, &args, relay).await
            } else {
                let ctx = crate::access_ask::AskCtx {
                    peer: peer.clone(),
                    verb: "shell",
                    request: request_window(request, for_.as_deref())?,
                    interactive: ui_caps.interactive && std::io::IsTerminal::is_terminal(&std::io::stderr()),
                };
                let (server, peer) = (server.as_str(), peer.as_str());
                crate::access_ask::with_ask(&ctx, move |_ask| l2::pty_cmd(server, peer, relay, args.clone())).await
            }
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
                    let devices = devices_load();
                    if devices.is_empty() {
                        bail!("no devices are connected; start with `tunlion add`");
                    }
                    let labels = devices
                        .iter()
                        .map(|(name, _)| name.clone())
                        .collect::<Vec<_>>();
                    let selected = codeentry::pick("RUN COMMAND ON", &labels)?
                        .ok_or_else(|| anyhow!("cancelled"))?;
                    devices[selected].0.clone()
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
            if let Some(caps) = principal_ceiling_for(&peer) {
                if !caps.iter().any(|c| c == "shell") {
                    bail!("{}", crate::identity_state::ceiling_refusal_here("exec", &peer, "shell", &caps));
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
            let (server_s, peer_s) = (server.as_str(), peer.as_str());
            let code = crate::access_ask::with_ask(&ctx, move |ask| {
                let mut o = opts.clone();
                o.ask = ask;
                crate::exec_send::exec_cmd(server_s, peer_s, relay, o)
            })
            .await?;
            match code {
                0 => Ok(()),
                code => std::process::exit(code),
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
                std::process::exit(2);
            };
            let opts = crate::sync_cmd::SyncOpts {
                delete,
                dry_run,
                json: cli.json && !json_lines,
                json_lines,
            };
            match crate::sync_cmd::run(&server, &local, peer, remote_dir, relay, opts).await {
                0 => Ok(()),
                code => std::process::exit(code),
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
                    let sibling = !devices_load().iter().any(|(n, _)| n == &d)
                        && (crate::fleet_indexed_name(&d)
                            || crate::roster::roster_device_names().iter().any(|n| n == &d));
                    if sibling && !until_direct {
                        // `--until-direct` already watches the daemon's link,
                        // which is the sibling's link, so it needs no branch.
                        return crate::ping::reach_sibling(&d, json, timeout).await;
                    }
                    if until_direct {
                        crate::ping::reach_until_direct(&d, timeout.unwrap_or(30), json, relay).await
                    } else {
                        crate::ping::ping_cmd(&server, &d, 1, json, relay, timeout).await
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
            stdio,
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
                let _ = (target, lport, stdio, socks, port, bind, http_port, allow_remote);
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
                if stdio {
                    // #202: the netcat shape - pipe stdio to the peer's port (the
                    // ssh ProxyCommand contract). `forward` owns the role; --stdio
                    // is the second plumbing.
                    require_known_device(&peer)?;
                    l2::netcat_cmd(&server, &peer, rport, relay).await
                } else if socks {
                    l2::proxy_cmd(&server, &bind, port, http_port, relay, allow_remote).await
                } else {
                    require_known_device(&peer)?;
                    let lport = lport.unwrap_or(rport);
                    l2::forward_cmd(&server, lport, &peer, rport, relay).await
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
        Cmd::Netcat { peer, rport } => {
            // Hidden one-release alias for the netcat shape, now forward --stdio.
            #[cfg(not(feature = "forward-server"))]
            {
                let _ = (peer, rport);
                crate::bail_usage!(
                    "this build has no forward/proxy server (compiled without the `forward-server` feature)"
                );
            }
            #[cfg(feature = "forward-server")]
            {
                require_known_device(&peer)?;
                l2::netcat_cmd(&server, &peer, rport, relay).await
            }
        }
        Cmd::Expose {
            port,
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
                expose::expose_cmd(port, to, peer, list, &ui_caps).await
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
            doctor::doctor_cmd(&server, device, watch, repeat, json || ui_caps.json, relay, timeout)
                .await
        }
        Cmd::Grant { from, verb, on, until, auth } => {
            crate::grant_cmd::grant_cmd(from, verb, on, until, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Grants => crate::grant_cmd::grants_cmd(ui_caps.json || cli.json),
        Cmd::Revoke { grant, auth } => {
            crate::grant_cmd::revoke_cmd(grant, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Never { device, verb, off, auth } => {
            crate::grant_cmd::never_cmd(device, verb, off, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Freeze { device, auth } => {
            crate::freeze_cmd::freeze_cmd(device, auth, ui_caps.json || cli.json, cli.yes).await
        }
        Cmd::Enrol { device, until, auth } => {
            crate::freeze_cmd::enrol_cmd(device, until, auth, ui_caps.json || cli.json, cli.yes).await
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
                let client = l2::mount_cmd(&server, &plan.peer, relay, &plan.remote).await?;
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
        Cmd::Requests { action } => requests_cmd(action).await,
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
                &server, &peer, &source, &dest, exclude, dry_run, delete, options, relay,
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
