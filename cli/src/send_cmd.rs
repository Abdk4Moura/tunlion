//! The send command (`tunlion send`) and its process adapter.
//!
//! The interactive/preflight half stays here: argument policy, path resolution,
//! fleet brokering and terminal choices are CLI concerns. The byte engine it
//! used to own (`stream_one`) now lives in `filament_peerloop::send::stream`, so
//! the CLI and the library Core sender run the same chunk loop, the same
//! `file-end` and the same source-failure mapping. `send_source`,
//! `pake_ceremony` and `send_liveness` are shims over the same library modules.
use crate::DEFAULT_SERVER;
use crate::MAX_ATTEMPTS;
use crate::PakeInbound;
use crate::SendOutcome;
use crate::channel_of;
use crate::codeentry;
use crate::command_arg;
use crate::conn::Conn;
use crate::conn::{AdoptSource, Presence, Rung};
use crate::ctl;

use crate::device_names::cert_named;
use crate::device_name_for_pub;
use crate::display_name;
use crate::dlog;
use crate::fleet;
use crate::fleet_indexed_name;
use crate::fleet_session;
use crate::head_hash;
use crate::human;
use crate::identity;
use crate::identity_lifecycle::respond_to_identity_challenge;
use crate::interactive_allowed;
use crate::interactive_requested;
use crate::is_self_uid;
use crate::link_nonce;
use crate::maybe_hint_local_wedge;
use crate::mk_uid;
use crate::next_ev;
use crate::pake_ceremony::{Ceremony, pair_v2_caps};
use crate::prompt_line;
use crate::proof_for;
use crate::protocol;
use crate::recv_files::full_hash;
use crate::relay_banner;
use crate::relay_forbidden;
use crate::send_outcome;
use crate::session;
use crate::shutdown;
use crate::test_hooks;
use crate::ui;
use filament_peerloop::send::gate::{
    admit_delivery_ack, admit_file_decline, adopt_wants_active, code_answer_admitted,
    code_peer_event_allowed, remember_ack_effect, AnswerEffect, CodePeerEvent, RememberAck,
};
use crate::exit_codes::{self, ExitKind};
use crate::device_names::DeviceAddr;
use anyhow::{Context, Result, anyhow, bail};
use filament_transfer::Outgoing;
use filament_transport::direct;
use filament_transport::net;

/// At most this many pre-auth control frames are held for a code-path link
/// (`held_pre_auth`). A receiver sends a handful before it hears our confirm.
const HELD_PRE_AUTH_MAX: usize = 32;
use net::{Ev, Transport};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

mod policy;
mod spool;
mod wording;
use policy::*;
use spool::*;
use wording::*;
pub(crate) use policy::{establish_window, offline_window};
use filament_peerloop::send::ceremony::{pake_partner, PakePartner};
pub(crate) use wording::{establish_timeout_hint, missing_input, no_peer_hint, refusal_text, unreachable_from_here_message};
#[cfg(test)]
pub(crate) use wording::offline_message;

/// Offer the remember secret on EVERY live transport for the ceremony peer
/// (primary plus parallel workers). A make-before-break promotion can have the
/// receiver reading the new path while `conn.transport()` still names the old
/// one; a single-transport send was lost exactly there, the sender stored its
/// half, and neither side remembered the other. Repeats are safe because the
/// receiver stores a repeated secret idempotently.
///
/// Only to the code's confirmed session on a link the ceremony covers
/// (`Conn::holds_code_authority`): a rebuilt link is offered nothing.
async fn offer_pair_keep(conn: &Conn, pid: &str, secret: &str) -> bool {
    if !conn.holds_code_authority(pid).await {
        return false;
    }
    let Some(link) = conn.link(pid) else {
        return false;
    };
    let mut transports: Vec<Arc<dyn Transport>> = Vec::new();
    if let Some(t) = &link.transport {
        transports.push(t.clone());
    }
    transports.extend(link.workers.iter().cloned());
    let mut handed = false;
    for t in transports {
        if t.send_control(&json!({ "type": "pair-keep", "secret": secret }))
            .await
            .is_ok()
        {
            handed = true;
        }
    }
    handed
}

/// A sending `--remember` the receiver accepted, with the certificate it
/// proved on the ceremony's link: record that certificate on the remembered
/// record (stored with `secret`), so a later link named by it is keyed by the
/// record, and the introduction (a `Pair` for its key; this side grants
/// nothing by default, the receiving side grants files). Once. A failure is
/// said; the end of the send then undoes the record (fail closed).
fn remember_introduce(
    accepted: bool,
    cert: Option<&identity::DeviceCert>,
    name: Option<&str>,
    secret: Option<&str>,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let (true, Some(cert), Some(name), Some(secret)) = (accepted, cert, name, secret) else { return };
    if crate::shared_defs::REMEMBER_INTRODUCED.load(Relaxed) {
        return;
    }
    let key = cert.device_pub;
    if let Err(e) = crate::devices_store::store().devices_set_remembered_cert(name, secret, cert) {
        ui::debug(&format!("send: could not record the device key of '{name}': {e}"));
        return;
    }
    // A key already paired here keeps its pairing as it is (a remember is not
    // pairing again); otherwise a `Pair` with no grants (the receiving side
    // grants files).
    let dir = crate::settings::config_dir();
    let overlay = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path());
    let until = filament_peerloop::access_store::now_utc_secs() + filament_peerloop::recv::remember::REMEMBER_LIFETIME_SECS;
    match filament_peerloop::access_gate::introduce_as(&dir, &overlay, key, until, &[]) {
        Ok(done) => {
            crate::shared_defs::REMEMBER_INTRODUCED.store(true, Relaxed);
            if matches!(done, filament_peerloop::access_gate::Introduced::Kept(_)) {
                ui::debug(&format!("send: '{name}' was already paired with this device; that pairing is kept as it is"));
            }
        }
        Err(e) => ui::debug(&format!("send: could not record the introduction of '{name}': {e}")),
    }
}

/// How long a finished send waits for the receiver's answer to its remember
/// offer (a person clicks Remember or Not now) before it ends without one.
pub(crate) const REMEMBER_ANSWER_WAIT: Duration = Duration::from_secs(30);

/// Whether a send whose files are all done still waits for the answer to its
/// remember offer: offered, not answered, and within [`REMEMBER_ANSWER_WAIT`]
/// of the first time it asked (`since`, set here). Pure but for `since`.
pub(crate) fn remember_answer_pending(offered: bool, answered: bool, since: &mut Option<Instant>, now: Instant) -> bool {
    if !offered || answered {
        return false;
    }
    let started = *since.get_or_insert(now);
    now.duration_since(started) < REMEMBER_ANSWER_WAIT
}

#[cfg(test)]
mod remember_wait_tests {
    use super::*;

    /// A finished send waits for the answer to its remember offer, bounded;
    /// not when nothing was offered or it was answered.
    #[test]
    fn a_finished_send_waits_for_the_remember_answer_bounded() {
        let t0 = Instant::now();
        let mut since = None;
        assert!(!remember_answer_pending(false, false, &mut since, t0), "a plain send never waits");
        assert!(since.is_none(), "and starts no wait");
        assert!(!remember_answer_pending(true, true, &mut since, t0), "answered");
        assert!(remember_answer_pending(true, false, &mut since, t0), "offered, unanswered: wait");
        assert!(remember_answer_pending(true, false, &mut since, t0 + REMEMBER_ANSWER_WAIT - Duration::from_secs(1)));
        assert!(!remember_answer_pending(true, false, &mut since, t0 + REMEMBER_ANSWER_WAIT), "bounded");
    }
}

/// The error for a stall ladder that ran out on the active link: once a
/// channel was up, the receiver is unreachable after the time the link has
/// been down (`send_liveness::ladder_exhausted_message`).
fn ladder_exhausted(established: bool, link_down_since: Option<Instant>, by_code: bool) -> String {
    let down = established.then(|| link_down_since.map_or(0, |t| t.elapsed().as_secs()));
    crate::send_liveness::ladder_exhausted_message(down, MAX_ATTEMPTS, by_code)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_cmd(
    server: &str,
    mut paths: Vec<String>,
    mut use_code: bool,
    mut word: Option<String>,
    room: Option<String>,
    to: Option<crate::device_names::DeviceAddr>,
    name: Option<String>,
    relay: bool,
    remember: Option<String>,
    timeout: Option<u64>,
) -> Result<()> {
    // The device enters as a DeviceAddr; the transfer machinery below still
    // carries its address as a string (l2's internals are converted last),
    // and every sentence it builds names the device through a DeviceAddr.
    let mut to: Option<DeviceAddr> = to;
    let opened_flow = interactive_allowed()
        && (paths.is_empty() || (!use_code && to.is_none()) || interactive_requested());

    // #230: `tunlion send <file>` with no --to and no --code fell through to
    // local-network discovery and printed a raw room id, while the bare
    // `tunlion <file>` minted a speakable code. Same intent, two experiences,
    // and the banner documented the code on the verb that lacked it.
    //
    // This defaulting must come AFTER opened_flow, and the first version of the
    // fix did not: setting use_code above the gate made `!use_code` false, so
    // the interactive picker could never open and a TTY user with paired
    // devices lost "send to which device?" entirely. Caught in a flow sweep,
    // not by any gate, because every gate tests a defect and none walks a
    // session.
    //
    // So: ask when we can, and default to a code only when we are not going to
    // ask. Non-interactive keeps the code instead of the room id, which was the
    // actual complaint. Local discovery stays reachable with --room.
    if !opened_flow && !use_code && to.is_none() && room.is_none() {
        use_code = true;
    }
    if paths.is_empty() {
        if !interactive_allowed() {
            return Err(exit_codes::err(
                ExitKind::Usage,
                "nothing to send in non-interactive mode; pass a file, directory, or '-' for stdin",
            ));
        }
        let path = prompt_line("  What do you want to send? ")?;
        if path.is_empty() {
            bail!("cancelled");
        }
        paths.push(path);
    }
    // #188: validate the first path NOW, before asking anything else. The old
    // flow asked local-vs-code first and only then statted the file, so a typo
    // at the prompt cost two questions and a raw syscall error. Validate and
    // re-prompt once instead.
    if !paths.iter().any(|p| p == "-") {
        loop {
            let first = paths.first().cloned().unwrap_or_default();
            if first.is_empty() {
                break;
            }
            match std::fs::metadata(&first) {
                Ok(_) => break,
                Err(_) if interactive_allowed() && paths.len() == 1 => {
                    ui::say(&ui::paint(
                        ui::Tone::Warn,
                        &format!("  no such file or directory: '{first}'"),
                    ));
                    let again = prompt_line("  What do you want to send? ")?;
                    if again.is_empty() {
                        bail!("cancelled");
                    }
                    paths[0] = again;
                }
                // The local input is wrong, not the peer: a usage error (exit
                // 2), and nothing has been contacted yet.
                Err(e) => return Err(missing_input(&first, &e)),
            }
        }
    }
    // #221: --to must name a device we actually know. Falling back to local
    // discovery silently turned a targeted, identity-verified send into a
    // discoverable one, and a mistyped name cost a minute of silence before the
    // timeout. Reject up front, like mount does.
    if let Some(addr) = to.as_ref() {
        let target = addr.address_form();
        // A fleet sibling has no pair secret, so `devices_load` skips it, but it IS
        // a valid target: the cold path dials it on the fleet secret and then
        // PROVES its certificate before any bytes move (`verify_fleet_identity`).
        // A fleet sibling is a valid target when our daemon can broker a private
        // rendezvous with it, which needs a daemon to ask. The opt-in flag still
        // lets the old unbrokered path be exercised deliberately; brokering does
        // not need it, because it does not have the reliability problem the flag
        // exists to warn about.
        // One question, asked of the one resolver: is this a device we know.
        // (This verb used to answer it with its own expression, which missed
        // the owner's enrolled devices.)
        crate::require_known_device(target)?;
        if cold_fleet_refusal(
            fleet_indexed_name(target),
            daemon_link_only_target(target),
            ctl::daemon_present().await || std::env::var("TUNLION_FLEET_SEND").as_deref() == Ok("1"),
        ) {
            bail!(
                "send --to '{target}': that is a fleet device, reachable on the mesh but not yet a `send` target. \
                 Use its overlay name ({target}) for now, or pair with it directly.",
                target = addr.shown()
            );
        }
    }
    // INTERACTIVE GATE: `send <files>` with no --code/--word/--to and not piping
    // from stdin. First offer to pick a PAIRED DEVICE (arrow-key list); the last
    // item / Esc drops to the code path: Enter = local network, typed words mint a
    // shareable code. Skipped when reading payload from stdin ('-').
    if !use_code && to.is_none() && !paths.iter().any(|p| p == "-") && interactive_allowed() {
        let names: Vec<String> = crate::devices_store::paired_labels();
        let mut chose_device = false;
        if !names.is_empty() {
            let mut items = names
                .iter()
                .map(|name| {
                    let relation = crate::device_names::device_relation(name);
                    format!("{name:<20} {relation}")
                })
                .collect::<Vec<_>>();
            items.push("shareable code / local network".into());
            let header = ui::paint(
                ui::Tone::Dim,
                "  send to which device?  (up/down, enter, esc)",
            );
            if let Some(i) = codeentry::pick(&header, &items)? {
                if i < names.len() {
                    ui::say(&format!(
                        "  {} sending to {}",
                        ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                        names[i]
                    ));
                    to = Some(DeviceAddr::new(names[i].clone()));
                    chose_device = true;
                }
            }
        }
        if !chose_device {
            // #189: the old local-vs-code question was unanswerable at ask time
            // (you cannot know whether anyone is nearby until you have waited).
            // The full escalation (watch local AND mint a code, whoever arrives
            // first wins) needs the sender reachable in two rendezvous points,
            // which is a transport change - flagged, not pushed through. The
            // non-transport half ships here: there is no question, the sender
            // mints a code immediately and shows it, so `send` is discoverable
            // by `receive <code>` from anywhere and a nearby receiver appears in
            // the room on its own.
            ui::say(&ui::paint(
                ui::Tone::Dim,
                "  minting a shareable code (a nearby device can also appear automatically)",
            ));
            use_code = true;
            word = Some(crate::pake::words::mint_words());
        }
    }
    // --name overrides the offered name, but only makes sense for a SINGLE
    // payload (stdin, or one regular file). With multiple paths or a directory
    // there is no single name to override, so warn that it's ignored.
    if name.is_some() && paths.len() > 1 {
        ui::say(&ui::paint(
            ui::Tone::Warn,
            "--name is ignored when sending multiple paths",
        ));
    }
    let single = paths.len() == 1;
    let my_uid = mk_uid("s");
    let mut outgoing: Vec<Outgoing> = Vec::new();
    // `send -` and directory sends stage a copy before offering it. That copy
    // is the user's data, so it goes in a private (0700, fresh, random) dir
    // created exclusively, never a predictable name in the shared temp dir
    // where another local user could read it or pre-plant a symlink. The guard
    // removes the dir on every exit from this function, not only on success.
    let mut spool_dir: Option<SpoolDir> = None;
    for (i, p) in paths.iter().enumerate() {
        let sid = (i + 1) as u32;
        let id = format!("{}-{}", my_uid, sid);
        if p == "-" {
            let spool = SpoolDir::path_in(&mut spool_dir, "stdin")?;
            let mut f = SpoolDir::create(&spool)?;
            let n = spool_copy(&mut std::io::stdin().lock(), &mut f)
                .map_err(|(written, e)| spool_error("stdin", &spool, written, e))?;
            drop(f);
            let head = head_hash(&spool);
            let full = full_hash(&spool);
            let offered = name
                .clone()
                .filter(|_| single)
                .unwrap_or_else(|| "stdin.bin".into());
            outgoing.push(Outgoing {
                id,
                sid,
                name: offered,
                size: n,
                head,
                full,
                path: spool,
                temp: true,
                accepted_once: false,
                sent: false,
                acked: false,
                declined: false,
                done: false,
                stream_started: None,
                stream_bytes: 0,
            });
        } else {
            let path = PathBuf::from(p);
            let meta = std::fs::metadata(&path).map_err(|e| missing_input(p, &e))?;
            if meta.is_dir() {
                if name.is_some() && single {
                    ui::say(&ui::paint(
                        ui::Tone::Warn,
                        "--name is ignored for a directory (it's tarred under the directory name)",
                    ));
                }
                let dirname = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "dir".into());
                let spool = SpoolDir::path_in(&mut spool_dir, &format!("tar-{i}.tar"))?;
                ui::say(&format!("packing {p} -> {dirname}.tar ..."));
                {
                    let f = SpoolDir::create(&spool)?;
                    let mut b = tar::Builder::new(f);
                    let packed = b.append_dir_all(&dirname, &path).and_then(|()| b.finish());
                    if let Err(e) = packed {
                        let written = std::fs::metadata(&spool).map(|m| m.len()).unwrap_or(0);
                        return Err(spool_error(&format!("the directory {p}"), &spool, written, e));
                    }
                }
                let size = std::fs::metadata(&spool)?.len();
                let head = head_hash(&spool);
                let full = full_hash(&spool);
                outgoing.push(Outgoing {
                    id,
                    sid,
                    name: format!("{dirname}.tar"),
                    size,
                    head,
                    full,
                    path: spool,
                    temp: true,
                    accepted_once: false,
                    sent: false,
                    acked: false,
                    declined: false,
                    done: false,
                    stream_started: None,
                    stream_bytes: 0,
                });
            } else {
                // A single regular file with --name uses the override; otherwise
                // the basename. With multiple files --name was already warned off.
                let offered = name.clone().filter(|_| single).unwrap_or_else(|| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.clone())
                });
                // Read the whole source NOW, before anything is offered: a file
                // that cannot be read (mode 000) used to be offered with no
                // digest, and the send then blamed the network ("lost the
                // receiving peer"), stalled, or reported a 0-byte "ok". A FIFO
                // or a device never ends, so it hung here, silently.
                let full = Some(crate::send_source::source_digest(p, &meta)?);
                let head = head_hash(&path);
                outgoing.push(Outgoing {
                    id,
                    sid,
                    name: offered,
                    size: meta.len(),
                    head,
                    full,
                    path,
                    temp: false,
                    accepted_once: false,
                    sent: false,
                    acked: false,
                    declined: false,
                    done: false,
                    stream_started: None,
                    stream_bytes: 0,
                });
            }
        }
    }
    for o in &outgoing {
        ui::say(&format!("send: {} ({})", o.name, human(o.size)));
    }
    if opened_flow {
        let total = outgoing.iter().map(|item| item.size).sum::<u64>();
        eprintln!();
        eprintln!("  {}", ui::paint(ui::Tone::Brand, "SEND"));
        eprintln!(
            "  files    {} item{} / {}",
            outgoing.len(),
            if outgoing.len() == 1 { "" } else { "s" },
            human(total)
        );
        eprintln!(
            "  to       {}",
            to.as_ref().map(|a| a.shown()).unwrap_or_else(|| if use_code {
                "one-time code".to_string()
            } else {
                "nearby receiver".to_string()
            })
        );
        eprintln!("  proof    receiver must acknowledge the whole-file hash");
        let mut replay = vec!["tunlion".to_string(), "send".to_string()];
        replay.extend(paths.iter().map(|path| command_arg(path)));
        if let Some(target) = to.as_ref() {
            replay.extend(["--to".to_string(), command_arg(&target.shown())]);
        } else if use_code {
            replay.push("--code".to_string());
        }
        eprintln!("  command  {}", replay.join(" "));
        let confirmation = prompt_line("\n  Press Enter to send, or type cancel: ")?;
        if confirmation.eq_ignore_ascii_case("cancel") {
            bail!("cancelled");
        }
    }

    // A send to a device, paired or a fleet sibling, first asks the local
    // daemon for its live direct link to that device (send_warm.rs). When
    // there is one, the send rides it and builds no link of its own unless
    // that link fails; when there is not, nothing changes. Codes and --relay
    // keep their own paths. Asked before anything is offered, so a miss is
    // free.
    // A member reached only over the daemon's link (a join-key member, or an
    // owner device met on the mesh when this device holds no fleet secret to
    // dial it cold) has no pair secret: the daemon's link is the only way to
    // it, relayed or not, and a send to it never looks for it any other way
    // (never by a presence name).
    let key_target: Option<DeviceAddr> = to
        .as_ref()
        .filter(|_| !use_code)
        .filter(|t| daemon_link_only_target(t.address_form()))
        .cloned();
    if relay {
        if let Some(n) = key_target.as_ref() {
            crate::bail_usage!(
                "--relay asks for a link of this send's own, and '{n}' is reached only over the link this device's daemon holds with it; drop --relay",
                n = n.shown()
            );
        }
    }
    let warm_name: Option<DeviceAddr> = to
        .as_ref()
        .filter(|_| !use_code && !relay)
        .and_then(|t| {
            let t = t.address_form();
            daemon_link_name(t, crate::device_names::pairing_of(t), fleet_indexed_name).map(DeviceAddr::new)
        })
        .or_else(|| key_target.clone());
    let send_ids: Vec<String> = outgoing.iter().map(|o| o.id.clone()).collect();
    let mut warm: Option<crate::send_warm::WarmSendLink> = None;
    if let Some(n) = warm_name.as_ref().map(crate::device_names::DeviceAddr::address_form) {
        warm = crate::send_warm::try_send_link(n, &send_ids, key_target.is_some()).await;
    }
    if let (Some(n), None) = (key_target.as_ref(), warm.as_ref()) {
        return Err(crate::l2::key_member_err_now(n).await);
    }
    // The daemon may hold a link that is not direct (a relay). Only direct
    // links are taken while the server works, because the send's own build
    // may do better; with the server unreachable it cannot build anything,
    // so that link is asked for below instead of giving up (#930).
    let may_ride_any = warm.is_none() && warm_name.is_some() && ctl::daemon_present().await;
    // What "nobody connected" means depends on who we were waiting for. Only a
    // code can be opened in a browser; a device name is another tunlion.
    let peer_hint = no_peer_hint(to.as_ref().map(|a| a.shown()).as_deref(), use_code, room.as_deref());
    // `to` moves into the connection below; the timeout message still names it.
    let to_name = to.clone();
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    // One log/presentation pair for this send, shared by the link loop and the
    // library streamer. The CLI's CliLog/CliScreen delegate to `ui`, so output
    // is unchanged.
    let send_log = crate::host_impl::cli_log();
    // Under --json each transfer bar also prints NDJSON progress lines on
    // stdout, ahead of the result object (send_progress).
    let send_present =
        crate::send_progress::send_screen(crate::host_impl::cli_screen(), exit_codes::json_mode());
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    // Local discovery (docs/protocol/local-discovery.md): a send to a paired
    // device dials its remembered addresses at once, beside signaling, and
    // does not give up when the server is unreachable.
    let lan_target: Option<(DeviceAddr, String)> = to
        .as_ref()
        .and_then(|t| crate::device_names::pairing_of(t.address_form()))
        .map(|(n, sec)| (DeviceAddr::new(n), sec))
        .filter(|_| filament_transport::lan::enabled(&transport_context));
    // Used only when the server turns out to be unreachable, so a one-shot
    // never forms a second link beside the signaled one, and sends nothing on
    // the local network while the server works.
    let mut lan_svc: Option<filament_transport::lan::LanService> = None;
    let mut lan_offline = false;
    // Bounded when something else may reach the device without the server:
    // its remembered local addresses, or a link the local daemon holds.
    let server_optional = lan_target.is_some() || warm.is_some() || may_ride_any;
    let bounded = |d: u64| Duration::from_secs(if server_optional { d } else { 3600 });
    // Why the server could not be used, kept for the case where nothing else
    // reaches the device either: then it is this send's error, as before.
    let mut server_err: Option<anyhow::Error> = None;
    let room = match room {
        Some(r) => r,
        None => match tokio::time::timeout(bounded(5), net::fetch_auto_room(&transport_context, server)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) if server_optional => {
                ui::debug("lan: no room from the server; trying the local network too");
                server_err = Some(e);
                lan_offline = true;
                String::new()
            }
            Err(_) if server_optional => {
                ui::debug("lan: no room from the server; trying the local network too");
                server_err = Some(anyhow::anyhow!("the tunlion server did not answer"));
                lan_offline = true;
                String::new()
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => anyhow::bail!("the tunlion server did not answer"),
        },
    };
    let mut sio = match tokio::time::timeout(bounded(12), net::connect_signaling(&transport_context, server, tx.clone())).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) if server_optional => {
            server_err.get_or_insert(e);
            lan_offline = true;
            filament_signal::Client::offline().await?
        }
        Err(_) if server_optional => {
            server_err.get_or_insert_with(|| anyhow::anyhow!("the tunlion server did not answer"));
            lan_offline = true;
            filament_signal::Client::offline().await?
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("the tunlion server did not answer"),
    };
    if lan_offline && may_ride_any {
        if let Some(n) = warm_name.as_ref().map(crate::device_names::DeviceAddr::address_form) {
            warm = crate::send_warm::try_send_link(n, &send_ids, true).await;
        }
    }
    if let Some(w) = warm.as_ref() {
        // The daemon's link may carry other sends to the same device: its own
        // sid range keeps the receiver from mixing streams.
        for (i, o) in outgoing.iter_mut().enumerate() {
            o.sid = w.sid_base + i as u32;
        }
    }
    if lan_offline && warm.is_none() && lan_target.is_none() {
        // Nothing reaches the device without the server.
        if let Some(e) = server_err {
            return Err(e);
        }
    }
    // Started on the offline stand-in: re-dial the server until it answers,
    // so its return is seen (send_redial.rs).
    let mut redial = crate::send_redial::Redial::new(lan_offline, Instant::now());
    let mut redial_task: Option<tokio::task::JoinHandle<Result<filament_signal::Client>>> = None;
    // One live stream per transfer: a repeated accept replaces the running
    // stream (see `StreamTasks`), and leaving the send stops what is left.
    let mut stream_tasks = filament_peerloop::send::stream::StreamTasks::default();
    if lan_offline {
        if let Some((n, sec)) = lan_target.as_ref() {
            // Riding the daemon's warm link needs neither the server nor the
            // local network; the service only stands by for a fallback.
            if warm.is_none() {
                ui::say("can't reach the tunlion server; looking on the local network");
            }
            match crate::lan_send::start(&transport_context, tx.clone()).await {
                Ok(svc) => {
                    if warm.is_none() {
                        crate::lan_send::dial_now(&svc, n.address_form(), sec);
                    }
                    lan_svc = Some(svc);
                }
                Err(e) => ui::debug(&format!("lan: local discovery unavailable for this send: {e:#}")),
            }
        }
    }
    // C30: the convergent session repairs room/channel/lease state the
    // one-shot emits lose (the fast path stays for old servers + latency);
    // under gate L these initial emits are exactly what the shim drops.
    let mut sess = session::Session::new(&display_name(), &my_uid);
    sess.room = Some(room.clone());
    sess.join(&sio, &room).await;

    // C12: --to matching a remembered device switches to identity mode,
    // subscribe to its presence channel and wait for known-peer.
    // A FLEET sibling has no pair secret, so it is dialed on the fleet secret and
    // met on the fleet channel. That authenticates the link as "someone in this
    // fleet" and NOTHING more, because every sibling shares both. `fleet_target`
    // therefore gates every file-offer on the certificate: without it,
    // `send --to laptop` would hand the file to whichever sibling answered first.
    let mut fleet_target = false;
    // `to` is moved into the peer filter further down; keep the name for the
    // refusal messages, which are emitted long after that move.
    let fleet_target_name: DeviceAddr = to.clone().unwrap_or_else(|| DeviceAddr::new(""));
    // BROKERED RENDEZVOUS, tried before anything else for a fleet sibling.
    //
    // Our daemon already holds a certificate-verified link to that peer, so it
    // can hand it a one-time secret over that link and tell us the same secret.
    // Both ends then meet on channel_of(secret), where exactly two parties
    // exist, and the secret proves the peer exactly as a pair secret does.
    //
    // This is the answer to the reliability problem rather than another
    // condition on the fleet handshake. A one-shot on the fleet channel has to
    // work out which of several answering siblings is the target while they all
    // race; four attempts to make that race safer each measured WORSE. Here the
    // race does not exist, because only the target was ever told the address.
    //
    // Falls through silently when there is no daemon or no verified link: then
    // the existing paths apply and nothing is lost.
    let brokered_target: Option<(DeviceAddr, String)> = match (to.as_ref().map(DeviceAddr::address_form), fleet::rv()) {
        (Some(t), Some(_)) if brokers_rendezvous(fleet_indexed_name(t), key_target.is_some()) => match ctl::try_fleet_rendezvous(t).await {
            Some(sec) => {
                ui::debug(&format!(
                    "fleet: daemon brokered a private rendezvous with '{t}'"
                ));
                Some((DeviceAddr::new(t), sec))
            }
            None => {
                ui::debug(&format!(
                    "fleet: no brokered rendezvous for '{t}'; falling back"
                ));
                None
            }
        },
        _ => None,
    };
    if brokered_target.is_none()
        && key_target.is_none()
        && std::env::var("TUNLION_FLEET_SEND").as_deref() != Ok("1")
    {
        if let Some(target) = to.as_ref() {
            let t = target.address_form();
            if fleet_indexed_name(t)
                && crate::device_names::pairing_of(t).is_none()
            {
                bail!(
                    "send --to '{t}': your daemon has no verified link to it right now, so it \
                     cannot broker a private rendezvous. Start `tunlion up` on both devices and \
                     retry, or use its overlay name ({t}).",
                    t = target.shown()
                );
            }
        }
    }
    let known_target: Option<(DeviceAddr, String)> = brokered_target.clone().or_else(|| to.as_ref().and_then(|addr| {
        let t = addr.address_form();
        crate::device_names::pairing_of(t)
            .map(|(n, sec)| (DeviceAddr::new(n), sec))
            .or_else(|| {
                // INCOMPLETE, opt-in only. Everything up to identity proof works
                // and is verified: the sender dials the fleet channel, skips a
                // sibling whose certificate names a different device (measured:
                // it correctly refused to hand a file to `owner` when asked for
                // `laptop`), and reaches the right peer. What is NOT finished is
                // the binding handshake on a transport with no RFC-5705 exporter:
                // the peer's hello can arrive before the sender has established
                // its challenge nonce, and verification then fails closed.
                //
                // Fails closed, so it never misdelivers, but a half-finished
                // feature should not be the default: without the opt-in,
                // `send --to <sibling>` keeps the clear "not yet a send target"
                // message rather than an error that reads like a security alarm.
                // Set TUNLION_FLEET_SEND=1 to work on it. The former implementation audit is archived in docs/archive/handoffs/WORK-STATE-2026-09-03.md.
                if std::env::var("TUNLION_FLEET_SEND").as_deref() != Ok("1") {
                    return None;
                }
                // EXPERIMENTAL, and the honest reason is RELIABILITY, not
                // safety. It is correct when it completes and it fails closed:
                // the misdelivery bug (`fleet_proven` was a single bool meaning
                // "some peer proved", read as "THIS peer proved") is fixed, and
                // no measured run has ever delivered to the wrong device.
                //
                // It still does not complete often enough. Measured 2026-08-27,
                // interleaved A/B so the sibling arm and the paired control share
                // one time window, two independent rigs, release build, one inbox
                // per node, zero stale daemons on the channel:
                //
                //     sibling -> sibling   ~50/55   (91%)  with the active-slot fix
                //     sibling -> sibling     8/15   (53%)  before it
                //     device  -> owner      45/45  (100%)  throughout
                //
                // The paired control at 100% across the same windows is what says
                // the gap is specific to the fleet path, not the box or the rig.
                //
                // TWO measurement traps, both of which produced wrong numbers here:
                // stale daemons from previous runs sit on the SAME fleet channel
                // under the SAME owner key and are indistinguishable from real
                // siblings; and running one arm fully before the other lets a bad
                // window land on one arm, which had the SAME binary read 2/8 and
                // 8/8. Any fleet number without a zero-daemon check AND
                // interleaving is void.
                ui::say(&ui::paint(
                    ui::Tone::Warn,
                    "  TUNLION_FLEET_SEND: experimental. Fails closed and has never misdelivered; it completes about 9 times in 10, and a failure costs a 45s timeout.",
                ));
                let rv = fleet::rv()?;
                fleet_indexed_name(t).then(|| {
                    fleet_target = true;
                    (addr.clone(), rv)
                })
            })
    }));
    // The target as the link manager matches it (its address and secret): a
    // machine value, never printed.
    let known_target_pair: Option<(String, String)> =
        known_target.as_ref().map(|(a, sec)| (a.address_form().to_string(), sec.clone()));
    // Proven identity for a fleet target, PER PEER.
    //
    // This was a single bool, and that was a misdelivery bug: it meant "some peer
    // proved itself" while every read of it meant "THIS peer proved itself". On
    // the fleet channel several siblings are present, so once any one of them
    // verified, the offer guard passed for all of them and the file went to
    // whichever peer the loop reached next. Measured: verified pid=8gNe as
    // 'laptop', then offered to pid=yNDj (the owner), which accepted.
    // The fleet handshake, as ONE object rather than six ad-hoc collections.
    //
    // This used to be `fleet_proven` + `fleet_wrong` + `fleet_bind_ours` +
    // `fleet_rechallenged` + `fleet_deadline`, hand-maintained here and
    // hand-maintained AGAIN in the daemon's receive loop. The two copies drifted
    // and every drift was the same shape: state describing "the peer", stored as
    // one value, on a channel that carries EVERY sibling. Four bugs came out of
    // that, including a misdelivery. `FleetSession` keys all of it by peer id by
    // construction, so the mistake has nowhere to live.
    //
    // The daemon's copy was the one that already got this right (its bindings
    // were per-peer HashMaps), so `fleet_session.rs` follows THAT implementation,
    // not this one.
    // This device's own key, read ONCE for a fleet send, so a hello carrying it
    // is refused. An unreadable key fails the send (before any connection)
    // rather than leaving that refusal inert. Not a fleet send: no fleet hello
    // is verified, so there is no key to hold.
    let own_device: Option<[u8; 32]> = if fleet_target {
        Some(crate::overlay::overlay_pubkey_bytes().map_err(|e| {
            exit_codes::err(
                ExitKind::NoIdentity,
                format!(
                    "refusing the fleet send: this device's own key at {} could not be read ({e}). Check that file's permissions, or run `tunlion setup` if this device has no identity. No fleet handshake or file was sent.",
                    crate::overlay::key_path().display()
                ),
            )
        })?)
    } else {
        None
    };
    let mut fleet_sess = fleet_session::FleetSession::new(own_device);
    // The transport epoch each fleet sibling proved on: a hello is bound to one
    // link, so a rebuilt transport must prove again. Synced each iteration.
    let mut fleet_epoch: HashMap<String, (u32, u64)> = HashMap::new();
    let fleet_proof_budget = Duration::from_secs(
        std::env::var("TUNLION_FLEET_PROOF_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(12),
    );
    let mut channel_digest_absent: HashMap<String, u8> = HashMap::new();
    // L1-a: `send --code` now mints a v2 nameplate (client-minted words, the
    // server allocates ONLY the numeric nameplate) and runs the SAME ephemeral
    // SPAKE2 ceremony as `pair` before any byte flows, then DISCARDS the secret
    // (transfer = "link with mutual auth, then forget"). The words NEVER cross
    // the server; only the nameplate does. The full `words-nameplate` code is
    // displayed from our own local mint when pair-ok arrives.
    let mut send_words = String::new(); // the SPAKE2 password (only when use_code)
    let mut send_nameplate = String::new();
    // A revoked device is refused before anything waits on it. It used to wait
    // out the presence window and say "offline ... Is `tunlion up` running
    // there?", sending the user to check a machine this one has cut off.
    if let Some((n, _)) = &known_target {
        if let Some(why) = revoked_send_refusal(n.address_form(), &crate::devices_store::store().devices_records()) {
            return Err(exit_codes::err(ExitKind::Denied, why));
        }
    }
    // A connect span for `doctor`'s history (local JSONL only, no telemetry
    // POST). Closed as `up` when the channel to the target opens; any other
    // way out of this function records it as failed (SendSpan's Drop).
    let mut send_span = SendSpan(
        known_target
            .as_ref()
            .map(|(_, sec)| crate::diag::Attempt::new_local(&crate::diag::peer_hash_from_secret(sec), "send")),
    );
    if let Some(a) = send_span.0.as_mut() {
        a.enter(crate::diag::Phase::Presence);
    }
    if let Some(n) = key_target.as_ref() {
        // Rides the daemon's link (taken above); nothing to subscribe to.
        ui::say(&format!(
            "  sending to {} over this device's daemon link",
            ui::paint(ui::Tone::Bold, &n.shown())
        ));
    } else if let Some((n, sec)) = &known_target {
        ui::say(&format!(
            "  waiting for known device {}",
            ui::paint(ui::Tone::Bold, &n.shown())
        ));
        // Riding the daemon's link: stay off the device's presence channel, or
        // the device would dial this process and build the second link the
        // warm path exists to avoid. Subscribed the moment that link fails.
        if warm.is_none() {
            sess.channels = vec![channel_of(sec)];
            sess.emit(&sio, "subscribe", json!({ "channels": [channel_of(sec)] }))
                .await;
        }
    } else if use_code {
        // The words are the user's chosen phrase (--word) or a fresh mint; the
        // nameplate is ALWAYS machine-minted. `split_chosen_code` keeps both
        // words of a two-word phrase (it only strips a trailing 3-5 digit group).
        send_words = match &word {
            Some(w) => {
                let (words, _np) = crate::pake::split_chosen_code(&crate::pake::norm_code(w));
                if let Err(why) =
                    crate::pake::words::validate_chosen_password(&words, &display_name())
                {
                    bail!("'{w}' is too weak: {why}");
                }
                words
            }
            None => crate::pake::words::mint_words(),
        };
        send_nameplate = crate::pake::words::mint_nameplate();
        sio.emit(
            "pair-create",
            json!({ "nameplate": send_nameplate, "v": 2 }),
        )
        .await
        .ok();
    } else {
        ui::say(&format!(
            "waiting for a peer in room {room} (same network auto-discovers; or use --code)"
        ));
    }
    // Live spinner while nothing is connected yet (tty only; stops at adopt).
    let waiting = Arc::new(std::sync::atomic::AtomicBool::new(true));
    {
        let waiting = waiting.clone();
        tokio::spawn(async move {
            while waiting.load(std::sync::atomic::Ordering::Relaxed) {
                ui::status(&format!("  {} waiting...", ui::pulse()));
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        });
    }

    let mut conn = Conn::for_command(
        transport_context,
        server,
        sio.clone(),
        tx.clone(),
        my_uid,
        relay,                    // relay_only
        to.as_ref().map(|a| a.address_form().to_string()), // to_filter
        false,                    // warm_standby default (one-shot send)
        direct::direct_enabled(), // direct_ok: env gate only (file transfer keeps WebRTC default)
        send_log.clone(),
        crate::host_impl::cli_host(),
    );
    if known_target.is_some() || key_target.is_some() {
        conn.to_filter = None; // identity supersedes name matching
    }
    conn.lan = lan_svc;
    // The daemon's link, filed as a pre-authenticated direct link to the
    // target. The ChannelReady below makes it the target and offers on it,
    // through the same handler every other link goes through.
    let mut warm_pid: Option<String> = None;
    let mut warm_link: Option<Arc<crate::send_warm::WarmSendTransport>> = None;
    if let Some(w) = warm.take() {
        match &known_target {
            // A fleet sibling rides it on its brokered secret, which is what a
            // send that loses the link falls back to; only the experimental
            // shared fleet channel never adopts it.
            Some((n, sec)) if !fleet_target => {
                let t: Arc<dyn Transport> = w.transport.clone();
                if conn.adopt_warm_link(&w.pid, t.clone(), n.address_form(), Some(sec), w.route.clone()) {
                    w.transport.start(w.pid.clone(), tx.clone());
                    ui::debug(&format!("send: riding the local daemon's warm link to '{n}'", n = n.shown()));
                    let _ = tx.send(Ev::sourced_channel_ready(w.pid.clone(), t));
                    warm_pid = Some(w.pid.clone());
                    warm_link = Some(w.transport.clone());
                }
            }
            None => {
                if let Some(n) = key_target.as_ref() {
                    let t: Arc<dyn Transport> = w.transport.clone();
                    if conn.adopt_warm_link(&w.pid, t.clone(), n.address_form(), None, w.route.clone()) {
                        w.transport.start(w.pid.clone(), tx.clone());
                        ui::debug(&format!(
                            "send: riding the local daemon's warm link to '{}'",
                            n.shown()
                        ));
                        let _ = tx.send(Ev::sourced_channel_ready(w.pid.clone(), t));
                        warm_pid = Some(w.pid.clone());
                        warm_link = Some(w.transport.clone());
                    }
                }
            }
            _ => {}
        }
        if warm_pid.is_none() {
            // Not adopted: nothing was offered on it. Close it, and take the
            // device's presence the normal way.
            w.transport.force_close();
            if let Some((_, sec)) = &known_target {
                sess.channels = vec![channel_of(sec)];
                sess.emit(&sio, "subscribe", json!({ "channels": [channel_of(sec)] }))
                    .await;
            }
            if let Some(n) = key_target.as_ref() {
                return Err(crate::l2::key_member_err_now(n).await);
            }
        }
    }
    // Set when the warm link failed and this send went looking for another:
    // the first link that proves the target takes the empty slot.
    let mut warm_fell_back = false;
    // After the warm link died: until when the send keeps asking the daemon
    // for its repaired link instead of building its own (WARM_RETRY_WINDOW),
    // the next ask, and the ask in flight.
    let mut warm_retry_until: Option<Instant> = None;
    let mut warm_retry_next = Instant::now();
    let mut warm_retry_task: Option<tokio::task::JoinHandle<Option<crate::send_warm::WarmSendLink>>> = None;
    // When the warm link stopped moving bytes mid-transfer (see the
    // TransferStalled arm).
    let mut warm_stall_since: Option<Instant> = None;
    // Links that PROVED they are the send target, with the exact transport
    // epoch they proved on (a passing pair-proof or a key-possession answer).
    // A roster channel match only says which link MIGHT be the device, and a
    // rebuilt or replaced transport has a new epoch, so it must prove again.
    let mut proven_send: HashMap<String, (u32, u64)> = HashMap::new();
    let mut code_used = !use_code && known_target.is_none();
    // L1-a ephemeral PAKE on the transfer path. When `--code` is used, run the
    // SAME SPAKE2 ceremony `pair` runs, then DISCARD the secret (auth only). The
    // file-offers are GATED on the ceremony agreeing a secret (`pake_done`); a
    // local-network send (no code) and a known-device send (already proven via
    // channel_of/proof_for) keep the existing, unchanged path (`pake_done` set
    // true up front so they offer immediately). `send_cer` is the ceremony; it
    // is only ever populated on the code path.
    let mut send_cer: Option<Ceremony> = if use_code {
        Some(Ceremony::new(
            &send_words,
            &send_nameplate,
            pair_v2_caps(),
            crate::identity::IntroScope::Device.to_byte(),
        ))
    } else {
        None
    };
    let mut pake_peer: Option<String> = None;
    // `--remember <name>` on the code path: the record this send stored for the
    // ceremony peer, once it has been offered (see the `file-accept` arm).
    let mut remembered_as: Option<String> = None;
    // The secret and name we offered. Keep offering on a short bounded retry
    // until the receiver's pair-keep-ack arrives: the link can move to a new
    // direct path between the offer and the receiver's read.
    let mut remember_offer: Option<(String, String)> = None;
    let mut remember_acked = false;
    // The receiver proves its device key for the remember (our challenge, sent
    // with the offer): the nonce, then the key, then the introduction.
    let mut remember_nonce: Option<(String, [u8; 32])> = None;
    let mut remember_cert: Option<identity::DeviceCert> = None;
    let mut remember_accepted = false;
    let mut remember_retry_at: Option<Instant> = None;
    let mut remember_retries = 0u8;
    // Once every file is done, how long the send has waited for the
    // receiver's answer to the remember offer.
    let mut remember_wait_since: Option<Instant> = None;
    // The transfer is allowed to offer once auth is settled: immediately for
    // local / known-device sends; only after the ephemeral PAKE confirms for the
    // code path. The agreed secret is then DISCARDED (never stored).
    let mut pake_done = !use_code;
    // Control frames a code-path link sent before our side of the ceremony
    // confirmed, kept with their source and handed back to the loop when that
    // link confirms. The receiver confirms first and sends its identity
    // challenge at once, over the data channel, while our confirm still
    // travels through signaling: dropped, that challenge went unanswered and
    // the receiver held our offer for its whole identity grace (8 s). The
    // receiver holds a pre-auth file-offer the same way. Bounded; frames from
    // any other link are discarded at the confirm.
    let mut held_pre_auth: Vec<(String, net::SourceId, serde_json::Value)> = Vec::new();
    // Interop / downgrade: a code-path peer that never runs the v2 ceremony is on
    // an older build. Once the channel is up, give the ceremony a bounded budget;
    // if it doesn't confirm, fail LOUDLY ("update to transfer securely") rather
    // than hang. Mirrors `pair`'s ceremony_deadline.
    let pake_budget = Duration::from_secs(
        std::env::var("TUNLION_PAIR_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
    );
    let mut pake_deadline: Option<Instant> = None;
    // Every peer that sent us PAKE traffic, ours or not. A peer that ran ANY
    // ceremony is a current build, so "older version" is only true when none did.
    let mut pake_heard: HashSet<String> = HashSet::new();
    // C30 phase 3: link mini-sync, pings out, divergence corrections in.
    let mut last_state_ping = Instant::now();
    let mut reproved: std::collections::HashSet<String> = Default::default();
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            // Bounded force-exit guarantee (see the acceptor path): Ctrl-C must
            // exit promptly even if the unwind/peer-drop deadlocks.
            shutdown::arm_force_exit(130, shutdown::grace());
            let _ = tx.send(Ev::Interrupted);
        });
    }
    crate::send_report::record(&outgoing);
    let outgoing = Arc::new(tokio::sync::Mutex::new(outgoing));
    let started = Instant::now();
    let claim_deadline = Duration::from_secs(600);
    // Bug 6: bound ESTABLISHMENT. nc/ssh cap how long they hunt for a peer;
    // `send` had no such bound, so an ICE wedge (no candidate pair ever
    // nominates) hung unbounded with the spinner spinning. Cap the time to the
    // FIRST live data channel (ChannelReady); once a channel is up, a long
    // legitimate transfer is never interrupted by this. Overridable / disablable
    // (0 = off) via TUNLION_SEND_TIMEOUT.
    // `--timeout` wins over TUNLION_SEND_TIMEOUT, which stays as the fallback.
    // A code send waits for a person to type the code, so its default window
    // is the code's own lifetime: it advertised "expires in 10 min" and gave
    // up after 60 s. An explicit --timeout (or TUNLION_SEND_TIMEOUT) still
    // wins, and the advertised expiry is then that bound (code_expiry_words).
    let send_timeout_env = std::env::var("TUNLION_SEND_TIMEOUT").ok();
    let establish_deadline = if use_code && known_target.is_none() {
        code_establish_window(timeout, send_timeout_env.as_deref(), claim_deadline)
    } else {
        establish_window(timeout, send_timeout_env.as_deref())
    };
    // A known device that has shown NO presence on the server is offline, and
    // waiting the whole establishment window for it only delays the answer.
    // Fail with exit 6 after this short, bounded wait instead. Disabled with
    // the window (0 = wait without limit).
    let offline_after = offline_window(
        establish_deadline,
        std::env::var("TUNLION_SEND_OFFLINE_SECS").ok().as_deref(),
    );
    let mut established = false;
    // Bug 5: count stuck-while-connecting events to hint at the mDNS wedge once.
    let mut stuck_while_connecting = 0u32;
    let mut wedge_hint_shown = false;
    let mut saw_known_peer: HashSet<String> = HashSet::new();
    // Once, when a known target has shown no presence for a few seconds.
    let mut offline_hinted = false;
    // P4 (delivery-ack window): when every transfer's bytes have been `sent` but
    // the whole-file `delivery-ack` hasn't landed, we wait up to this bound for
    // the ack. CRITICAL (silent-data-loss fix): elapsing this window does NOT mean
    // "declare done". The bytes draining out of the send buffer proves nothing, a
    // path that black-holes without QUIC noticing drains while NOTHING arrives and
    // no ack comes. So on no-ack we re-probe once (re-send file-end to prompt a
    // possibly-lost ack), and if the ack still never lands we FAIL the send
    // (nonzero, partial kept resumable), never a false "delivered + verified".
    // Overridable via TUNLION_ACK_TIMEOUT (seconds). The never-hangs property
    // holds: we reach a terminal state in bounded time, just an honest one.
    let ack_wait = std::env::var("TUNLION_ACK_TIMEOUT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(15));
    // After the first window with no ack we re-send file-end and wait this much
    // longer for a (possibly lost) ack before giving up. Short: the ack is a tiny
    // control message, on a healthy link it returns within a round-trip.
    let ack_reprobe = Duration::from_secs(5);
    let mut sent_all_at: Option<Instant> = None;
    // Transfer id -> why its SOURCE could not be read mid-stream. Filled by the
    // streaming task, read when its TransferFailed arrives: a local read
    // failure ends the send (and cancels on the receiver), it is never treated
    // as an interrupted link to resume.
    let source_failed: Arc<std::sync::Mutex<HashMap<String, String>>> = Arc::new(Default::default());
    let mut ack_reprobed = false; // re-sent file-end once for the no-ack window?
    let mut reprobed_at: Option<Instant> = None;
    // Typed refusals from the receiver (disk full, a name its filesystem
    // refuses, no permission), in its own words. Any of these ends the send with
    // ExitKind::Denied rather than as a plain decline.
    let mut refused: Vec<String> = Vec::new();
    // The no-answer bound. An offer the receiver neither accepts nor refuses is
    // a receiver that cannot answer (an older build that hit a write error says
    // nothing at all), and the send used to wait for it forever. The clock runs
    // only while an offer is outstanding, restarts on every answer, and stops
    // while the receiver reports a person deciding (`file-pending`). Overridable
    // with TUNLION_SEND_STALL_SECS (0 disables).
    let answer_wait = std::env::var("TUNLION_SEND_STALL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(SEND_ANSWER_WAIT);
    let mut answer_clock: Option<Instant> = None;
    // Offers (first ones and resumes) the receiver has not answered yet, by id.
    // While one is owed, a link that came back after an outage is not the
    // receiver back (send_liveness::DownClock::observe).
    let mut owed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // The last moment the link to the receiver was seen down. An offer that
    // went unanswered while it was down was most likely never delivered, so
    // the no-answer bound says so instead of blaming the receiver's disk
    // (chaos finding 83e2d5588e).
    let mut link_seen_down: Option<Instant> = None;
    let mut receiver_asking = false;
    // The receiver the unfinished files were last offered to (its signaling id).
    let mut offered_to: Option<String> = None;
    // Progress while waiting on the peer (send_liveness::still_waiting_line).
    let mut last_heartbeat = Instant::now();
    // A receiver frozen mid-transfer keeps its signaling presence, so no
    // peer-left arrives and the rejoin window never opens. Its data link goes
    // silent instead. Bound that silence by the same rejoin window, so the
    // sender fails honestly instead of waiting forever (gate 11 measured 90 s
    // and still alive).
    let mut link_down_since: Option<Instant> = None;
    // The clock behind it: one episode across the warm link, the wait for the
    // daemon's repaired link and the send's own dials (send_liveness::DownClock).
    let mut down_clock = crate::send_liveness::DownClock::default();
    // The receiver's silence on a link that does not track it (direct QUIC).
    let mut link_heard = crate::send_liveness::LinkHeard::default();
    // How long the receiver has made no progress on what it owes this send
    // (send_liveness::OwedProgress): a link that carries its words but not
    // ours counts against the down clock.
    let mut owed_progress = crate::send_liveness::OwedProgress::default();
    let mut remedy_said = false;
    let peer_label = known_target
        .as_ref()
        .map(|(n, _)| format!("'{}'", n.shown()))
        .unwrap_or_else(|| "the receiver".to_string());
    // One identity service for this send flow: repeated challenges must share
    // its drop-once bookkeeping, not rebuild it per event.
    let identity = crate::identity_lifecycle::service_with_log(Arc::new(
        crate::host_impl::CliLog,
    ));
    // A known device whose key proves itself (a browser) is sent to only on a
    // link that proved that key: the pair secret that finds it is readable by
    // its page, the key is not.
    let mut key_gate = known_target.as_ref().and_then(|(_, secret)| {
        filament_peerloop::send::engine::KeyGate::for_secret(crate::host_impl::cli_host().as_ref(), secret)
    });

    loop {
        conn.pump_builds();
        if fleet_target {
            // Bind every fleet proof to the transport it was made on. A proof
            // whose epoch is gone is dropped, so the peer must greet again.
            let pids: Vec<String> = conn.links.keys().cloned().collect();
            for p in pids {
                let epoch = conn.transport_epoch(&p);
                if fleet_sess.proved(&p) {
                    match fleet_epoch.get(&p).copied() {
                        None => {
                            if let Some(e) = epoch {
                                fleet_epoch.insert(p, e);
                            }
                        }
                        Some(e) if Some(e) == epoch => {}
                        _ => {
                            fleet_sess.forget(&p);
                            fleet_epoch.remove(&p);
                            // Greet again on the current transport: dropping the
                            // stale proof must not leave the peer unproven.
                            if let Some(t) = conn.transport_of(&p) {
                                if let fleet_session::Action::Send(msg) = fleet_sess.greet(
                                    &p,
                                    t.proof_exporter(),
                                    link_nonce,
                                    |cb| fleet::make_hello(cb, &display_name()),
                                ) {
                                    let _ = t.send_control(&msg).await;
                                }
                            }
                        }
                    }
                } else {
                    fleet_epoch.remove(&p);
                }
            }
        }
        // The daemon's warm link failed (it died, the daemon ended the session,
        // or it stopped moving bytes for WARM_STALL_GRACE). Drop it and look for
        // the device the way a send without a daemon does: subscribe to its
        // presence, build a link, and re-offer everything unfinished with
        // resume, as for any new receiver link. The receiver kept its partials
        // (the daemon told it to park them when the link is still up), and the
        // whole-file delivery-ack still decides what is done.
        if let Some(wp) = warm_pid.clone() {
            let gone = conn
                .transport_of(&wp)
                .is_none_or(|t| Conn::transport_severed(t.as_ref()));
            let stalled_out = warm_stall_since.is_some_and(|at| at.elapsed() >= WARM_STALL_GRACE);
            if gone || stalled_out {
                let why = if stalled_out {
                    format!("no bytes moved for {}s", WARM_STALL_GRACE.as_secs())
                } else {
                    warm_link
                        .as_ref()
                        .and_then(|t| t.end_reason())
                        .unwrap_or_else(|| filament_peerloop::link_end::End::link_died("during the send"))
                        .text()
                };
                ui::debug(&format!(
                    "send: the local daemon's warm link ended ({why}); asking it for the repaired one"
                ));
                conn.retire_link(&wp, filament_peerloop::conn::DropReason::VerdictDown);
                if conn.is_active(&wp) {
                    conn.active = None;
                }
                warm_pid = None;
                warm_link = None;
                warm_stall_since = None;
                warm_fell_back = true;
                {
                    let mut out = outgoing.lock().await;
                    for o in out.iter_mut().filter(|o| !o.done) {
                        o.sent = false;
                    }
                }
                sent_all_at = None;
                ack_reprobed = false;
                reprobed_at = None;
                // The daemon owns the link to the device and is repairing it
                // already (often the device itself moved it to a relay). A link
                // of our own now only races that repair, so ask the daemon
                // again first, and build our own only when it has nothing.
                warm_retry_until = Some(Instant::now() + WARM_RETRY_WINDOW);
                warm_retry_next = Instant::now();
            } else if warm_stall_since.is_some()
                && conn
                    .transport_of(&wp)
                    .is_some_and(|t| t.idle_ms() < net::stall_ms())
            {
                // Bytes are moving again on the warm link.
                warm_stall_since = None;
            }
        }
        // Waiting for the daemon's repaired link (see above).
        let retry_target: Option<(DeviceAddr, Option<String>)> = known_target
            .clone()
            .map(|(n, sec)| (n, Some(sec)))
            .or_else(|| key_target.clone().map(|n| (n, None)));
        if let (Some(until), Some((n, sec))) = (warm_retry_until, retry_target) {
            let mut go_cold = false;
            if warm_retry_task.as_ref().is_some_and(|t| t.is_finished()) {
                let got = match warm_retry_task.take() {
                    Some(t) => t.await.ok().flatten(),
                    None => None,
                };
                match got {
                    Some(w) => {
                        {
                            let mut out = outgoing.lock().await;
                            for (i, o) in out.iter_mut().enumerate() {
                                o.sid = w.sid_base + i as u32;
                            }
                        }
                        let t: Arc<dyn Transport> = w.transport.clone();
                        if conn.adopt_warm_link(&w.pid, t.clone(), n.address_form(), sec.as_deref(), w.route.clone()) {
                            w.transport.start(w.pid.clone(), tx.clone());
                            ui::debug(&format!(
                                "send: riding the local daemon's repaired link to '{}' ({})",
                                n.shown(),
                                w.route
                            ));
                            let _ = tx.send(Ev::sourced_channel_ready(w.pid.clone(), t));
                            warm_pid = Some(w.pid.clone());
                            warm_link = Some(w.transport.clone());
                            warm_retry_until = None;
                        } else {
                            w.transport.force_close();
                            go_cold = true;
                        }
                    }
                    None => {
                        if Instant::now() >= until || !ctl::daemon_present().await {
                            go_cold = true;
                        } else {
                            warm_retry_next = Instant::now() + Duration::from_secs(1);
                        }
                    }
                }
            } else if warm_retry_task.is_none() && Instant::now() >= warm_retry_next {
                let ids: Vec<String> = outgoing.lock().await.iter().map(|o| o.id.clone()).collect();
                let name = n.clone();
                warm_retry_task = Some(tokio::spawn(async move {
                    crate::send_warm::try_send_link(name.address_form(), &ids, true).await
                }));
            }
            if go_cold {
                let Some(sec) = sec else {
                    // A key-joined device: nothing to connect to on our own.
                    return Err(crate::l2::key_member_err_now(&n).await);
                };
                ui::debug(&format!(
                    "send: the local daemon has no link to '{n}' to offer; connecting on our own",
                        n = n.address_form()
                ));
                warm_retry_until = None;
                sess.channels = vec![channel_of(&sec)];
                sess.emit(&sio, "subscribe", json!({ "channels": [channel_of(&sec)] }))
                    .await;
            }
        }
        // Once a channel has been up, the clock runs until a live transport
        // to the target is back, not merely until the dead one is gone. The
        // stall ladder replaces a dead link with one that is still dialing (no
        // transport yet), and a frozen receiver keeps that dial retrying; when
        // that read as "not down" the clock restarted on every repair and the
        // send never reached its honest end (gate 11).
        //
        // The window is the rejoin window only for a receiver that left the
        // server or said it steps away; otherwise LINK_DOWN_WINDOW. A receiver
        // that stayed on the server while its link died (a warm link whose
        // re-dials never landed) was held to the 120 s REJOIN_WINDOW and ran
        // past every caller's bound (chaos 22b3f2a918, 83e2d5588e). A link
        // that comes back restarts the clock only once it stays up
        // (LINK_UP_CONFIRM), and a receiver that keepalives but has been silent
        // for the whole window counts as down.
        conn.observe_heartbeats();
        let down_window = crate::send_liveness::link_down_window(
            conn.rejoin.rejoin_window,
            conn.rejoin.waiting_rejoin.is_some(),
            conn.rejoin.away.as_ref().is_some_and(|(_, until)| *until > Instant::now()),
        );
        let (transport_down, silent) = match conn.active.as_deref() {
            Some(p) => {
                let verdict = conn.link_liveness(p);
                match conn.transport_of(p) {
                    Some(t) => {
                        let heard = t.heard_ms();
                        (
                            crate::send_liveness::link_reads_down(verdict, true, heard, conn.rejoin.rejoin_window),
                            match (t.keepalive_silence_ms(), heard) {
                                (Some(ms), _) => Some(Duration::from_millis(ms)),
                                // Tracks nothing itself: what this loop heard on it.
                                (None, None) => Some(link_heard.silence(
                                    crate::send_liveness::link_identity(&t),
                                    Instant::now(),
                                )),
                                (None, Some(_)) => None,
                            },
                        )
                    }
                    None => (crate::send_liveness::link_reads_down(verdict, false, None, conn.rejoin.rejoin_window), None),
                }
            }
            None => (established, None),
        };
        let (answer_owed, owing) = {
            let out = outgoing.lock().await;
            let answer = answer_owed(&out, &mut owed);
            (answer, answer || streaming_owed(&out))
        };
        let stalled = owed_progress.stalled(owing, Instant::now());
        let link_down = down_clock.observe_progress(
            Instant::now(),
            transport_down,
            silent,
            answer_owed,
            stalled,
            down_window,
        );
        if link_down {
            link_seen_down = Some(Instant::now());
            let (unfinished, bytes_all_sent) = {
                let out = outgoing.lock().await;
                let open: Vec<_> = out.iter().filter(|o| !o.done && !o.declined).collect();
                (!open.is_empty(), open.iter().all(|o| o.sent))
            };
            if unfinished {
                if down_clock.expired(Instant::now(), down_window) {
                    ui::clear_sticky();
                    let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                    let by_code = use_code && known_target.is_none();
                    if down_clock.only_stalled() {
                        bail!(crate::send_liveness::receiver_stalled_message(down_window.as_secs(), by_code));
                    }
                    return Err(exit_codes::err(
                        ExitKind::Unreachable,
                        crate::send_liveness::receiver_gone_outcome(down_window.as_secs(), by_code, bytes_all_sent),
                    ));
                }
            } else {
                down_clock.clear();
            }
        }
        link_down_since = down_clock.down_since();
        // Never a silent minute: while the peer has not connected, or has
        // stopped answering mid-send, say so every few seconds. Not while a
        // code waits to be typed, and not while a person there is deciding.
        if last_heartbeat.elapsed() >= crate::send_liveness::HEARTBEAT {
            last_heartbeat = Instant::now();
            let waiting_for_claim = use_code && known_target.is_none() && !code_used;
            if !waiting_for_claim && !receiver_asking {
                let unfinished = outgoing.lock().await.iter().any(|o| !o.done && !o.declined);
                // No transport to the target after one was up (a re-dial in
                // progress, or the ladder ran out and the rejoin window is
                // being waited out) is a link that is down, and says so.
                let heard = match conn.active.as_ref().and_then(|p| conn.transport_of(p)) {
                    Some(t) => t.heard_ms().or_else(|| Some(t.idle_ms())),
                    None if established => Some(u64::MAX),
                    None => None,
                };
                if let Some(line) = crate::send_liveness::still_waiting_line(
                    &peer_label,
                    established,
                    started.elapsed(),
                    heard,
                    unfinished,
                ) {
                    ui::say(&ui::paint(ui::Tone::Dim, &line));
                }
            }
        }
        // No answer to an outstanding offer within the bound: fail, and say what
        // is most likely true, instead of waiting on silence forever.
        if !answer_wait.is_zero() && !receiver_asking {
            if let Some(since) = answer_clock {
                if since.elapsed() >= answer_wait {
                    let waiting: Vec<String> = outgoing
                        .lock()
                        .await
                        .iter()
                        .filter(|o| !o.done && !o.accepted_once)
                        .map(|o| o.name.clone())
                        .collect();
                    if !waiting.is_empty() {
                        let link = answer_link_state(
                            since,
                            link_seen_down,
                            link_down_since.filter(|_| link_down),
                        );
                        let (line, reason) =
                            no_answer_message(&peer_label, &waiting.join(", "), answer_wait.as_secs(), link);
                        ui::clear_sticky();
                        ui::critical(&ui::paint(ui::Tone::Err, &line));
                        let _ = sio.disconnect().await;
                        // Said above; exit as "did not answer in time".
                        return Err(exit_codes::reported_because(ExitKind::Unreachable, reason));
                    }
                    answer_clock = None;
                }
            }
        }
        // Bug 6: no data channel has come up within the establishment window,
        // an ICE wedge or a peer that claimed the code but never connected. Fail
        // honestly instead of spinning forever. A non-zero deadline only; a live
        // channel (established) disarms it so big transfers are never cut off.
        if !established && !establish_deadline.is_zero() && started.elapsed() >= establish_deadline
        {
            ui::clear_sticky();
            // With --relay the only path is the TURN relay. A peer that showed
            // up on the tunlion server and still never connected points at
            // the relay, not at the peer.
            let hint = establish_timeout_hint(relay, to_name.as_ref().map(|a| a.shown()).as_deref(), !saw_known_peer.is_empty(), &peer_hint);
            return Err(exit_codes::err(
                ExitKind::Unreachable,
                format!(
                    "no peer connected within {}s: {hint} \
                     (--timeout <secs> to change, 0 to wait without limit)",
                    establish_deadline.as_secs()
                ),
            ));
        }
        if let (Some((n, _)), Some(after)) = (&known_target, offline_after) {
            if !established && saw_known_peer.is_empty() && started.elapsed() >= after {
                ui::clear_sticky();
                // A reset device runs `up` as a NEW key the old record can
                // never find, so "is up running there?" alone was useless. Say
                // so, and if it already re-paired under a suffixed name, name it.
                // This machine never reached the server (it fell back to the
                // local network), so nothing is known about the peer's
                // presence: the failure is ours. The chaos fuzzer found the old
                // text telling an offline laptop to forget a healthy device.
                if lan_offline {
                    return Err(exit_codes::err(ExitKind::Network, unreachable_from_here_message(n)));
                }
                let names: Vec<String> = crate::devices_store::paired_labels();
                let successor =
                    crate::reset_hints::successor_of(n.address_form(), names.iter().map(String::as_str));
                return Err(exit_codes::err(
                    ExitKind::Unreachable,
                    offline_message_with(n, after, successor.as_deref()),
                ));
            }
        }
        // A known device that never appears is usually one whose daemon is not
        // running. Say so once, then keep waiting until the timeout.
        if let Some((n, _)) = &known_target {
            if !offline_hinted
                && !established
                && saw_known_peer.is_empty()
                && started.elapsed() >= crate::conn::OFFLINE_HINT_AFTER
            {
                offline_hinted = true;
                ui::clear_sticky();
                if lan_offline {
                    ui::say(&format!(
                        "still looking for '{n}' on the local network (the tunlion server is unreachable from here)",
                            n = n.shown()
                    ));
                } else {
                    ui::say(&crate::conn::offline_hint(n.address_form()));
                }
            }
        }
        // The receiver left and did not come back within the window this send
        // announced: end here, saying so and saying what can work. The shared
        // expiry in `next_ev` claimed "partial state kept for resume", which
        // the sender cannot know, and offered nothing for a burned code.
        if let Some(since) = conn.rejoin.waiting_rejoin {
            if since.elapsed() > conn.rejoin.rejoin_window {
                ui::clear_sticky();
                let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                let bytes_all_sent = {
                    let out = outgoing.lock().await;
                    let mut open = out.iter().filter(|o| !o.done && !o.declined).peekable();
                    open.peek().is_some() && open.all(|o| o.sent)
                };
                return Err(exit_codes::err(
                    ExitKind::Unreachable,
                    crate::send_liveness::receiver_gone_outcome(
                        conn.rejoin.rejoin_window.as_secs(),
                        use_code && known_target.is_none(),
                        bytes_all_sent,
                    ),
                ));
            }
        }
        // A code ceremony in flight: its next outbound step (our element, our
        // confirmation) goes out from the progression block below this wait,
        // but becomes sendable when an event is handled further down. Waiting
        // a full 2 s slice in between cost a browser receiving a code about
        // 2 s between "authenticating..." and "authenticated" (measured 2.0 to
        // 2.1 s on every run). The ceremony is budgeted, so the short wait is.
        let ceremony_live = pake_peer.is_some() && !pake_done;
        // The wait-for-peer deadline only applies while we have no peer (F3).
        let ev = if conn.active.is_none() && conn.rejoin.waiting_rejoin.is_none() {
            // C30: read in ≤2s slices, a blocking full-deadline read starves
            // the session tick, so a dropped initial subscribe was never
            // repaired and the wait could NEVER succeed (found by gate L's
            // seed-16 choreography: the daemon healed, the sender starved).
            if started.elapsed() >= claim_deadline {
                bail!(
                    "timed out waiting for a peer, is the other device online and on the same server? (--code makes pairing explicit)"
                );
            }
            let slice =
                Duration::from_secs(2).min(claim_deadline.saturating_sub(started.elapsed()));
            let slice = if ceremony_live { slice.min(CEREMONY_TICK) } else { slice };
            match tokio::time::timeout(slice, rx.recv()).await {
                Ok(Some(ev)) => Some(ev),
                Ok(None) => bail!("signaling channel closed"),
                Err(_) => None, // tick
            }
        } else if ceremony_live && conn.rejoin.waiting_rejoin.is_none() {
            match tokio::time::timeout(CEREMONY_TICK, next_ev(&mut rx, &conn, false)).await {
                Ok(ev) => ev?,
                Err(_) => None, // tick: drive the ceremony
            }
        } else {
            next_ev(&mut rx, &conn, false).await?
        };
        // C30: converge session state every iteration (incl. ticks).
        sess.tick(&sio).await;
        // The server was unreachable (the send started without it, or its
        // socket closed): re-dial it, paced like the daemon's re-dial. Every
        // re-dial of the data link rides signaling, so without this a send
        // whose link dropped during an outage could never recover once the
        // server came back (chaos finding 22b3f2a918). Only a send to a known
        // device: its target is found again by presence on its channel.
        if known_target.is_some() {
            if redial.due(redial_task.is_some(), Instant::now()) {
                redial.tried(Instant::now());
                let (ctx, srv, tx2) = (conn.transport_context.clone(), conn.server.clone(), tx.clone());
                redial_task = Some(tokio::spawn(async move {
                    match tokio::time::timeout(crate::send_redial::CONNECT_BOUND, net::reconnect_signaling(&ctx, &srv, tx2)).await {
                        Ok(r) => r,
                        Err(_) => Err(anyhow::anyhow!("no answer in {}s", crate::send_redial::CONNECT_BOUND.as_secs())),
                    }
                }));
            }
            if redial_task.as_ref().is_some_and(|t| t.is_finished()) {
                let joined = match redial_task.take() {
                    Some(t) => t.await.unwrap_or_else(|e| Err(anyhow::anyhow!("reconnect task: {e}"))),
                    None => Err(anyhow::anyhow!("no reconnect task")),
                };
                match joined {
                    Ok(new_sio) => {
                        let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                        sio = new_sio;
                        conn.sio = sio.clone();
                        redial.up();
                        // A fresh sid holds nothing: re-assert what this send
                        // wants. A send that never reached the server has no
                        // room; it meets its target on the channel alone.
                        if sess.room.as_deref() == Some("") {
                            sess.room = None;
                        }
                        sess.invalidate();
                        if let Some(r) = sess.room.clone() {
                            sess.join(&sio, &r).await;
                        }
                        if !sess.channels.is_empty() {
                            let chans = sess.channels.clone();
                            sess.emit(&sio, "subscribe", json!({ "channels": chans })).await;
                        }
                        sess.tick(&sio).await;
                        ui::debug("send: reached the tunlion server again; looking for the receiver there too");
                    }
                    Err(e) => ui::debug(&format!("send: the tunlion server is still unreachable ({e:#})")),
                }
            }
        }
        // While the server is unreachable, the local network is the only way
        // back to the target: re-dial its remembered addresses instead of
        // waiting minutes for the next sweep to find it.
        if let Some((n, sec)) = lan_target.as_ref() {
            if redial.lan_due(lan_offline && redial.is_down(), conn.lan.is_some(), conn.has_link_to(n.address_form()), Instant::now()) {
                ui::debug(&format!("lan: no live link to '{n}', dialing its remembered addresses again", n = n.address_form()));
                conn.lan_dial(n.address_form(), sec, false, &[], &crate::lan_send::ownership(n.address_form()));
                if let Some(l) = conn.lan.as_ref() {
                    l.query_soon();
                }
            }
        }
        // #28: discharge any deferred peer-left whose channel has gone idle/dead.
        conn.reap_deferred();
        // A remember offer is retried on the live transports until acked. The
        // old single send could be read on neither path after a direct-path
        // handoff: the sender kept its half while the receiver never stored.
        if !remember_acked && remember_retries < 5 {
            if let Some((_, secret)) = &remember_offer {
                if remember_retry_at.is_some_and(|at| Instant::now() >= at) {
                    if let Some(pid) = pake_peer.as_deref() {
                        let _ = offer_pair_keep(&conn, pid, secret).await;
                    }
                    remember_retries = remember_retries.saturating_add(1);
                    remember_retry_at = Some(Instant::now() + Duration::from_secs(2));
                }
            }
        }
        // A fleet peer that has not proved itself within budget stops holding the
        // target slot. Treated as "not the target" rather than as a failure: it
        // may simply be a sibling that never speaks fleet to us (see the paired
        // owner above), and the device we asked for may still be out there.
        if fleet_target {
            let _now = Instant::now();
            for p in fleet_sess.lapsed(Instant::now()) {
                ui::debug(&format!(
                    "fleet: pid={p} did not prove itself within {}s; releasing the slot",
                    fleet_proof_budget.as_secs()
                ));
                if conn.is_active(&p) {
                    conn.active = None;
                }
                conn.retire_link(&p, filament_peerloop::conn::DropReason::Refused);
                established = false;
            }
        }
        // L1-a ephemeral PAKE progression (code path only). Once the link to our
        // PAKE counterpart is up: send our SPAKE2 element, then (once K + both
        // DTLS fingerprints exist) the key-confirmation MAC. The secret is
        // DISCARDED after auth (`pake_done`), never stored.
        if let (Some(cer), Some(pid)) = (send_cer.as_mut(), pake_peer.clone()) {
            if let Some(data) = cer.take_msg_payload() {
                sio.emit("signal", json!({ "to": pid, "data": data }))
                    .await
                    .ok();
            }
            if cer.has_k() {
                if let Some(l) = conn.link(&pid) {
                    if let Some((my_fp, their_fp)) = match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        if let Some(data) = cer.take_confirm_payload(&my_fp, &their_fp) {
                            sio.emit("signal", json!({ "to": pid, "data": data }))
                                .await
                                .ok();
                        }
                    }
                }
            }
        }
        // Interop / downgrade: the ephemeral ceremony must confirm within budget
        // once the channel is up, a peer that never runs it is an older build.
        if !pake_done {
            if let Some(dl) = pake_deadline {
                if Instant::now() > dl {
                    match pake_expiry(pake_peer.is_some(), !pake_heard.is_empty()) {
                        PakeExpiry::Unfinished => {
                            ui::clear_sticky();
                            bail!(
                                "the receiver that claimed this code started the encrypted handshake but did not finish it within {}s. Nothing was sent; ask for a FRESH code.",
                                pake_budget.as_secs()
                            );
                        }
                        PakeExpiry::OlderPeer => {
                            ui::clear_sticky();
                            bail!(
                                "the other device uses an older version and can't receive securely over a code. Update it (or this CLI) so the transfer runs the encrypted handshake. Nothing was sent."
                            );
                        }
                        // Only other codes' receivers spoke: they are new
                        // builds, not ours. Keep waiting for our own claimer,
                        // bounded by the code's establishment window.
                        PakeExpiry::KeepWaiting => pake_deadline = None,
                    }
                }
            }
        }
        // rung-1: a direct attempt that timed out without an authenticated QUIC
        // connection falls back to the WebRTC establish (unchanged path).
        // This is the sender-side expired_direct caller: the ESTABLISH caller
        // location is sufficient to distinguish this fallback from adoption.
        // The receiver-side caller below routes through maybe_adopt instead.
        for (pid, info, (n, sec)) in conn.expired_direct() {
            conn.note_binding(&pid, (n.clone(), sec.clone()));
            conn.establish_as(info, None).await.with_context(|| {
                format!("direct fallback establish failed for peer {pid} on send path")
            })?;
            if let Some(l) = conn.link_mut(&pid) {
                l.expected_secret = Some((n, sec));
            }
            if conn.to_filter.is_none()
                && conn.active.is_none()
                && (!use_code || pake_peer.as_deref() == Some(pid.as_str()))
            {
                conn.note_active(&pid);
            }
        }
        // C30 phase 3: tell every link our truth every ~10s (sender side has
        // no receive-partials; the ping mainly carries trusted/away and keeps
        // the peer's away-mark honest).
        if last_state_ping.elapsed() >= Duration::from_secs(10) {
            last_state_ping = Instant::now();
            for (pid, l) in conn.links.iter() {
                // The daemon's link carries the daemon's own truth; this
                // process's would contradict it there.
                if warm_pid.as_deref() == Some(pid.as_str()) {
                    continue;
                }
                if let Some(t) = &l.transport {
                    // BOUNDED, as the receiver's identical loop already is. A
                    // data-channel write to a receiver that was killed mid-transfer
                    // never returns (the SCTP send queue is full and nothing will
                    // ever acknowledge it), and this runs inline in the event loop:
                    // unbounded, it parked the whole sender, which then never saw
                    // the peer leave, never opened the rejoin window and never
                    // answered the replacement receiver (gate 2 hung CI for 85
                    // minutes at a time). The ping is best-effort; cap it.
                    let _ = tokio::time::timeout(
                        crate::conn::CONTROL_PROBE_BUDGET,
                        t.send_control(&json!({
                            "type": "state", "v": 1,
                            "transfers": {},
                            "trusted": l.trusted,
                            "away": false,
                        })),
                    )
                    .await;
                }
            }
        }
        // P0 (GAP-1): bytes-moved STALL watchdog (send side). A transfer is in
        // flight once the active peer accepted an offer that isn't done; if that
        // link then moves zero bytes past the stall threshold (a black-holed data
        // path, the 0% hang) we emit Ev::TransferStalled, which drives the
        // correction ladder below. The control-channel liveness probe gates it so
        // a genuinely DEAD link falls to the C3/C4 path instead.
        if let Some(active) = conn.active.clone() {
            let unanswered = answer_clock.is_some()
                && outgoing
                    .lock()
                    .await
                    .iter()
                    .any(|o| !o.done && !o.declined && !o.accepted_once);
            // The half-open link: an offer is out, and a peer that keepalives
            // has sent nothing for DC_PEER_SILENT. Its answer cannot reach us
            // (its channel died, or it dropped the link and the close was
            // lost), while our own writes still drain, so nothing else here
            // sees it before the answer bound. Sever it so the watchdog below
            // repairs it the way it repairs a channel that died mid-transfer.
            if let Some(t) = conn.transport_of(&active) {
                if offer_link_half_open(unanswered, receiver_asking, t.keepalive_silence_ms())
                    && !Conn::transport_severed(t.as_ref())
                {
                    ui::debug(&format!(
                        "  no word from the receiver for {}s while an offer waits: severing the link to re-dial",
                        t.keepalive_silence_ms().unwrap_or_default() / 1000
                    ));
                    conn.sever_after_notice(&active).await;
                }
            }
            let severed = conn
                .transport_of(&active)
                .is_some_and(|t| Conn::transport_severed(t.as_ref()));
            let in_flight = {
                let out = outgoing.lock().await;
                let streaming = out.iter().any(|o| o.accepted_once && !o.sent);
                stall_watch_in_flight(streaming, unanswered, severed)
            };
            // A dead channel is a stall here: the sender owns re-establishing it.
            if let Some(idle) = conn.detect_stall(&active, in_flight, true) {
                let transport_dead = conn.link_ended(&active);
                // A structurally dead transport (I/O error, not a vanished
                // peer) IS repairable via the ladder's re-dial rung. Only
                // suppress the stall when the transport has NOT ended AND the
                // peer is not answering (the registry's verdict), which means
                // the peer itself is gone (the C3/C4 establishment path owns
                // that case).
                // The daemon's warm link has no C3/C4 path of its own here,
                // and its probe can sit behind a data write the daemon is not
                // taking: the stall always goes to the warm grace (the
                // TransferStalled arm), never to "the peer is gone".
                let warm_active = warm_pid.as_deref() == Some(active.as_str());
                if transport_dead || warm_active || conn.link_answers(&active) {
                    let _ = tx.send(Ev::TransferStalled(active, idle));
                } else {
                    conn.note_progress(&active);
                }
            }
        }
        // P5 (GAP-6): relay->direct upgrade prober (send side). Probe for a direct
        // path while serving on relay; verify-before-upgrade cuts over only when a
        // direct standby is confirmed stable. No-op unless a peer is relay-committed
        // on an eligible session.
        conn.tick_upgrade_prober().await;
        let Some(ev) = ev else { continue };

        let Some((ev, event_source)) = conn.stage_event(ev) else { continue };
        // The one place the send loop receives a control frame from a link:
        // say what arrived, so a send that logs "no answer" can be told apart
        // from one whose answers never reached the loop.
        if let Ev::Control(pid, v) = &ev {
            ui::debug(&format!(
                "send: control frame from {pid}: type={} active={}",
                v["type"].as_str().unwrap_or("?"),
                conn.active.as_deref() == Some(pid.as_str())
            ));
        }
        // A frame from the receiver on the active link: it is talking.
        if let Ev::Control(pid, _) | Ev::Chunk(pid, ..) = &ev {
            if conn.active.as_deref() == Some(pid.as_str()) {
                if let Some(t) = conn.transport_of(pid) {
                    link_heard.heard(crate::send_liveness::link_identity(&t), Instant::now());
                }
            }
        }
        // The ceremony authenticates one signaling peer, not its room or the
        // UID a later room member advertises. A replacement needs a fresh code.
        if use_code {
            match &ev {
                Ev::Control(pid, v)
                    if !code_peer_event_allowed(
                        use_code,
                        pake_done,
                        pake_peer.as_deref(),
                        pid,
                        CodePeerEvent::Control,
                    ) =>
                {
                    if !pake_done && held_pre_auth.len() < HELD_PRE_AUTH_MAX {
                        if let Some(source) = event_source {
                            ui::debug(&format!(
                                "send: holding a pre-auth {} from {pid} until its ceremony confirms",
                                v["type"].as_str().unwrap_or("?")
                            ));
                            held_pre_auth.push((pid.clone(), source, v.clone()));
                        }
                    }
                    continue
                }
                Ev::ChannelReady(pid, _)
                    if !code_peer_event_allowed(
                        use_code,
                        pake_done,
                        pake_peer.as_deref(),
                        pid,
                        CodePeerEvent::Channel,
                    ) =>
                {
                    continue
                }
                _ => {}
            }
        }
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                sess.note_issued(&v);
                // P5 (GAP-6): a fresh signaling welcome (reconnect) is a moment a
                // new direct path may have appeared, re-probe immediately for any
                // relay-committed peer rather than waiting out the backoff.
                conn.reprobe_on_network_event();
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        if !code_peer_event_allowed(
                            use_code,
                            pake_done,
                            pake_peer.as_deref(),
                            p["id"].as_str().unwrap_or_default(),
                            CodePeerEvent::Adoption,
                        ) {
                            if let Some(ceremony) = pake_peer.as_deref() {
                                let _ = conn.code_reconnect_kept(ceremony, p["uid"].as_str());
                            }
                            continue;
                        }
                        conn.maybe_adopt(p, adopt_wants_active(code_used, use_code, pake_done)).await?;
                    }
                }
                // C30 (dissolves the C28 belt): fresh sid = everything
                // sid-keyed is gone; invalidate and let the session re-assert.
                sess.invalidate();
            }
            // C30: server confirmed our session digest. Phase 2: reconcile the
            // roster it carries, so a `welcome` or `peer-joined` we never
            // received self-corrects. Without this the sender waits out the
            // full 600s claim deadline while the peer can see it, which is the
            // one-directional presence failure the macOS smoke job hits: the
            // receiver recovers via this same digest (it already reconciles),
            // the sender never did because it discarded the roster.
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        if !code_peer_event_allowed(
                            use_code,
                            pake_done,
                            pake_peer.as_deref(),
                            p["id"].as_str().unwrap_or_default(),
                            CodePeerEvent::Adoption,
                        ) {
                            if let Some(ceremony) = pake_peer.as_deref() {
                                let _ = conn.code_reconnect_kept(ceremony, p["uid"].as_str());
                            }
                            continue;
                        }
                        conn.maybe_adopt_from(p, adopt_wants_active(code_used, use_code, pake_done), AdoptSource::Digest)
                            .await?;
                    }
                    if let Some((name, secret)) = &known_target {
                        let channel = channel_of(secret);
                        let present: std::collections::HashSet<String> = roster
                            .channel_peers
                            .iter()
                            .filter_map(|p| p["id"].as_str().map(String::from))
                            .collect();
                        let stale: Vec<String> = conn
                            .links
                            .iter()
                            .filter_map(|(pid, link)| {
                                // The daemon's warm link is not on the server
                                // at all: its absence from the digest says
                                // nothing about it.
                                let matches = warm_pid.as_deref() != Some(pid.as_str())
                                    && link
                                        .expected_secret
                                        .as_ref()
                                        .map(|(_, s)| channel_of(s) == channel)
                                        .unwrap_or(false);
                                if matches && !present.contains(pid) {
                                    let count =
                                        channel_digest_absent.entry(pid.clone()).or_insert(0);
                                    *count += 1;
                                    (*count >= 2).then(|| pid.clone())
                                } else {
                                    channel_digest_absent.remove(pid);
                                    None
                                }
                            })
                            .collect();
                        for pid in stale {
                            channel_digest_absent.remove(&pid);
                            conn.retire_link(&pid, filament_peerloop::conn::DropReason::PeerGone);
                        }
                        for p in &roster.channel_peers {
                            if p["channel"].as_str() != Some(channel.as_str())
                                || is_self_uid(&conn.my_uid, p["uid"].as_str())
                            {
                                continue;
                            }
                            let pid = p["id"].as_str().unwrap_or_default().to_string();
                            // Same claim-before-establish rule as the KnownPeer
                            // arm: an in-flight candidate keeps its answered
                            // channel and a live-but-unbound link is announced.
                            conn.note_binding(&pid, (name.clone().address_form().to_string(), secret.clone()));
                            conn.start_direct(&pid, secret).await;
                            conn.maybe_adopt_from(p, true, AdoptSource::Digest).await?;
                            if let Some(l) = conn.link_mut(&pid) {
                                l.expected_secret = Some((name.clone().address_form().to_string(), secret.clone()));
                            }
                        }
                    }
                }
            }
            // L1-a: the server allocated our v2 nameplate. Display the FULL
            // `words-nameplate` code assembled from OUR OWN local mint (the
            // server never echoes any words). The receiver runs the SAME
            // ephemeral SPAKE2 ceremony before any byte flows.
            Ev::PairOk(v) => {
                let ttl = code_expiry_secs(v["ttl"].as_u64().unwrap_or(600), establish_deadline);
                let full = format!("{send_words}-{send_nameplate}");
                // Under --json the code is data a script needs BEFORE the
                // send ends: an event line on stdout now, the result object
                // at the end (docs/ui/OUTPUT.md). It was on stderr only.
                if exit_codes::json_mode() {
                    ui::json_event(&json!({
                        "event": "code",
                        "verb": "send",
                        "code": full,
                        "expires_in_secs": ttl,
                        "receive": format!("tunlion receive {full}"),
                    }));
                }
                let site = if server == DEFAULT_SERVER {
                    "https://tunlion.autumated.com".to_string()
                } else {
                    server.to_string()
                };
                // Claim the copy only where a clipboard can exist: on a headless
                // box or over a plain ssh login the OSC 52 write lands nowhere.
                let copied = ui::clipboard(&full);
                ui::say("");
                ui::say(&format!(
                    "  code   {}   {}",
                    ui::paint(ui::Tone::Brand, &full),
                    ui::paint(ui::Tone::Dim, if copied { "(copied to clipboard)" } else { "" })
                ));
                ui::say(&format!(
                    "         {}",
                    ui::paint(
                        ui::Tone::Dim,
                        &format!(
                            "terminal: tunlion receive {full}   browser: {} (RECEIVE WITH CODE)",
                            ui::link(&site, &site.replace("https://", ""))
                        )
                    )
                ));
                ui::say(&format!(
                    "         {}",
                    ui::paint(
                        ui::Tone::Dim,
                        &format!(
                            "one claim · expires in {} · authenticated end-to-end (no key crosses the server)",
                            code_expiry_words(ttl)
                        )
                    )
                ));
                ui::say("");
            }
            // A legacy server (or a v2-stripping one) minted a whole code: it
            // can't run the secure ceremony. Refuse rather than fall back to an
            // unauthenticated transfer (mirrors `pair`'s downgrade-refusal).
            Ev::PairCode(_v) => {
                bail!(
                    "this server returned a legacy transfer code and can't authenticate the transfer. Update the server (or the peer) to transfer securely."
                );
            }
            Ev::PairError(v) => {
                // Nameplate collision on create: re-mint a FRESH nameplate (and
                // fresh words when we minted them) and retry, never reuse a
                // burned code. The ephemeral ceremony restarts with the new pair.
                if use_code && v["error"].as_str() == Some("taken") {
                    if word.is_none() {
                        send_words = crate::pake::words::mint_words();
                    }
                    send_nameplate = crate::pake::words::mint_nameplate();
                    if let Some(cer) = send_cer.as_mut() {
                        cer.restart(&send_words, &send_nameplate);
                    }
                    sio.emit(
                        "pair-create",
                        json!({ "nameplate": send_nameplate, "v": 2 }),
                    )
                    .await
                    .ok();
                    continue;
                }
                bail!("pairing failed: {}", v["error"].as_str().unwrap_or("?"));
            }
            Ev::PairUsed(_) => {
                ui::say("code claimed, connecting...");
                code_used = true;
            }
            Ev::PeerJoined(v) => {
                if !code_peer_event_allowed(
                    use_code,
                    pake_done,
                    pake_peer.as_deref(),
                    v["id"].as_str().unwrap_or_default(),
                    CodePeerEvent::Adoption,
                ) {
                    // A same-device reconnect while the authenticated link is
                    // alive is kept deliberately (#28), not silently ignored.
                    // A dead one is refused: a spent code cannot be handed to
                    // a replacement receiver.
                    if let Some(ceremony) = pake_peer.as_deref() {
                        let _ = conn.code_reconnect_kept(ceremony, v["uid"].as_str());
                    }
                    continue;
                }
                conn.maybe_adopt(&v, adopt_wants_active(code_used, use_code, pake_done)).await?;
            }
            Ev::KnownPeer(v) => {
                if is_self_uid(&conn.my_uid, v["uid"].as_str()) {
                    continue; // our own daemon shares this channel
                }
                if let Some((n, sec)) = &known_target {
                    if v["channel"].as_str() == Some(channel_of(sec).as_str()) {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        // Riding the daemon's live link to this device: one
                        // link per send. The loop subscribes again (and is
                        // told again) if that link fails.
                        if warm_pid.is_some() {
                            saw_known_peer.insert(n.address_form().to_string());
                            continue;
                        }
                        // Already linked over local discovery (only ever formed
                        // when the server looked unreachable): one link per send,
                        // or the file could be offered twice. Scoped to that
                        // case: a name-wide check here also matched a dead
                        // link that has not timed out yet, and swallowed the
                        // restarted receiver's presence (gate 14b).
                        if lan_offline && conn.has_link_to(n.address_form()) {
                            saw_known_peer.insert(n.address_form().to_string());
                            continue;
                        }
                        // Liveness-aware: skip only if a healthy link already exists.
                        // If the link is dead or absent, re-establish (reconnect-after-loss).
                        let link_alive = conn.link_liveness(&pid).usable_for_continuity();
                        if link_alive {
                            if !saw_known_peer.contains(n.address_form()) {
                                saw_known_peer.insert(n.address_form().to_string());
                            }
                            continue;
                        }
                        if !saw_known_peer.contains(n.address_form()) {
                            // Presence on the server, not an answer: a frozen
                            // or killed daemon stays listed there for a while,
                            // so this must not claim the peer is online.
                            ui::say(&format!("found '{n}' on the tunlion server, connecting", n = n.shown()));
                        }
                        saw_known_peer.insert(n.address_form().to_string());
                        // rung-1: both ends are CLIs (known device), try direct
                        // QUIC FIRST. start_direct records the pending so the
                        // maybe_adopt->establish below skips the WebRTC offer
                        // until the budget expires (then it falls back).
                        let (n, sec) = (n.clone(), sec.clone());
                        // Declare the store-authorized binding BEFORE the
                        // establish, not by patching the Link afterwards. A
                        // candidate that is already building (an inbound
                        // responder the peer is answering right now) must
                        // inherit this claim instead of being retired by a
                        // rival outbound build; a LIVE but unbound link is
                        // re-announced with it. Patching after the fact only
                        // reaches a link that already exists.
                        conn.note_binding(&pid, (n.clone().address_form().to_string(), sec.clone()));
                        conn.start_direct(&pid, &sec).await;
                        conn.maybe_adopt(&v, true).await?;
                        if let Some(l) = conn.link_mut(&pid) {
                            l.expected_secret = Some((n.clone().address_form().to_string(), sec.clone()));
                        }
                    }
                }
            }
            Ev::Signal(v) => {
                let from = v["from"].as_str().unwrap_or_default().to_string();
                // A spent code authorizes exactly the peer its PAKE ceremony
                // confirmed. A late transport offer or control frame from a
                // different sid must not build a link, and must not keep the
                // send alive past its rejoin window: gate 11 measured the
                // sender still retrying after 90 s because a replacement
                // receiver's offers kept resetting activity. This is the same
                // rule the event filter applies to Control/ChannelReady, now
                // applied before a signal can be staged for a build.
                if use_code && pake_done && pake_peer.as_deref() != Some(from.as_str()) {
                    continue;
                }
                if conn.stage_signal(&v) { continue; }
                let data = v["data"].clone();
                // A browser's PeerLink sends its transport hint BEFORE any SDP.
                // Apply it first so a WebRTC-only peer does not sit out the
                // direct-QUIC budget before we answer its offer.
                if data["type"].as_str() == Some("transport-hint") {
                    conn.accept_transport_hint(&from, &data).await;
                    continue;
                }
                // The device we dialed answered that it does not recognize us (it
                // forgot this one while it ran). Only from a peer met on the
                // target's own meeting place, and never on a brokered one, whose
                // secret the far side does not hold by design.
                if data["type"].as_str() == Some("not-recognized") && brokered_target.is_none() {
                    if let Some((n, sec)) = &known_target {
                        let on_target = conn
                            .roster
                            .get(&from)
                            .and_then(|r| r["channel"].as_str())
                            == Some(channel_of(sec).as_str());
                        if on_target && !use_code {
                            ui::clear_sticky();
                            let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                            return Err(exit_codes::err(
                                ExitKind::Denied,
                                unrecognized_message(n, data["reason"].as_str()),
                            ));
                        }
                    }
                    continue;
                }
                // rung-1: a relayed transport-offer carries the peer's direct
                // candidates, kick off the simultaneous-open + auth race.
                if data["type"].as_str() == Some("transport-offer") {
                    let cands: Vec<String> = data["addrs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    // rung-2: optional server-reflexive candidate for hole-punch.
                    let srflx = data["srflx"].as_str().map(String::from);
                    // #237: the candidate the peer adopted on the server's say-so
                    // alone (the one OUR race will dial and may have to name),
                    // and the peer's protocol version (gates the observed-address
                    // exchange; an offer without `proto` is an older build).
                    let peer_server_public = data["server_public"].as_str().map(String::from);
                    let peer_proto = data["proto"].as_u64().unwrap_or(1).clamp(1, 255) as u8;
                    // P5 (GAP-6): a `probe:true` offer is a relay->direct UPGRADE
                    // probe from the other end. If we're serving this peer on relay
                    // and have no probe of our own yet, ARM one so the symmetric
                    // direct dial can complete (a later re-send of the offer, the
                    // peer re-emits 6x, is consumed by our now-armed pending). The
                    // winner posts DirectUpgradeReady (verify-before-upgrade), never
                    // clobbering the serving relay link.
                    if data["probe"].as_bool() == Some(true) {
                        // `relay_only`: the peer's stall ladder is moving the
                        // link onto the relay (rung d over QUIC).
                        let relay_only = data["relay_only"].as_bool() == Some(true);
                        conn.answer_upgrade_probe(&from, None, relay_only).await;
                    }
                    // Bug 2: same buffer-and-replay as the recv-side handler.
                    // The receiver's re-dial transport-offer may arrive before
                    // our DirectPending exists (our start_direct hasn't returned
                    // yet, or PeerLeft dropped the link before the repair).
                    if conn.direct_pending.contains_key(&from) {
                        conn.on_transport_offer(
                            &from,
                            cands,
                            srflx,
                            peer_server_public,
                            peer_proto,
                        );
                    } else {
                        let known = conn.links.get(&from).and_then(|l| crate::device_names::pairing_of(&l.name));
                        if let Some((name, secret)) = known {
                            conn.start_direct(&from, &secret).await;
                        }
                        if conn.direct_pending.contains_key(&from) {
                            conn.on_transport_offer(
                                &from,
                                cands,
                                srflx,
                                peer_server_public,
                                peer_proto,
                            );
                        } else {
                            conn.buffer_offer(
                                &from,
                                (
                                    cands,
                                    srflx,
                                    peer_server_public,
                                    peer_proto,
                                    data["ch"].as_str().map(String::from),
                                ),
                            );
                        }
                    }
                    continue;
                }
                // L1-a: PAKE messages ride the opaque `signal` relay. Route them
                // OUT of the WebRTC path into the ephemeral ceremony (code path).
                // On confirm the secret is agreed; we record auth done and then
                // DISCARD the secret (transfer never persists it).
                if matches!(
                    data["type"].as_str(),
                    Some("pake-msg") | Some("pake-confirm") | Some("pake-refused")
                ) {
                    if let Some(cer) = send_cer.as_mut() {
                        // Concurrent code sends on one device share the auto
                        // room, so a receiver claiming ANOTHER code meets this
                        // sender too and runs its ceremony at us. That peer is
                        // not ours: it must never feed our one ceremony, never
                        // take the slot, and never fail this transfer. Only the
                        // claimer of OUR nameplate may (see `pake_partner`).
                        pake_heard.insert(from.clone());
                        match pake_partner(
                            pake_peer.as_deref(),
                            &from,
                            data["type"].as_str() == Some("pake-msg"),
                            crate::pake_ceremony::addressed_to(&data, &send_nameplate),
                            code_used,
                        ) {
                            PakePartner::Ours => {}
                            PakePartner::Latch => {
                                pake_peer = Some(from.clone());
                                // The budget runs for THIS peer's ceremony.
                                pake_deadline = Some(Instant::now() + pake_budget);
                                ui::say(&ui::paint(ui::Tone::Dim, "  authenticating..."));
                            }
                            PakePartner::NotOurs => {
                                ui::debug(&format!(
                                    "send: PAKE from {from} is not for this code's ceremony; ignored"
                                ));
                                continue;
                            }
                        }
                        let fps = match conn.link(&from) {
                            Some(l) => match &l.peer {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            },
                            None => None,
                        };
                        let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                        match cer.on_signal(&data, fp_ref) {
                            PakeInbound::Consumed => {
                                if let Some(sec) = cer.secret() {
                                    if !pake_done {
                                        pake_done = true;
                                        ui::say(&ui::paint(
                                            ui::Tone::Dim,
                                            "  authenticated, sending",
                                        ));
                                        // Make-before-break: race direct-quic BESIDE the
                                        // authenticated WebRTC link, which starts the
                                        // transfer now (rearm below). When direct wins, we
                                        // lead the handoff and the stream continues on
                                        // QUIC from the next chunk; if it never wins,
                                        // WebRTC simply keeps serving. A browser cannot
                                        // take direct QUIC, so it is not raced at all.
                                        let promo = if cer.peer_supports_direct() {
                                            conn.start_direct_promote(
                                                &from,
                                                &from,
                                                &sec,
                                                crate::conn::PromoteRole::Lead,
                                                cer.peer_supports_handoff(),
                                            )
                                            .await
                                        } else {
                                            crate::conn::Promotion::Retained
                                        };
                                        // THE AUTHENTICATED PEER IS THE TARGET: it
                                        // takes the slot, which no peer was given
                                        // before this point on the code path.
                                        // A different receiver must authenticate
                                        // a fresh send, even if it kept a partial.
                                        if let Some(old) = conn.active.clone().filter(|a| a != &from) {
                                            ui::debug(&format!(
                                                "send: {from} authenticated this code; releasing the slot held by {old}"
                                            ));
                                        }
                                        conn.active = Some(from.clone());
                                        // The confirmed session: this sid, the DTLS
                                        // fingerprint pair the confirmation bound and
                                        // the promotion just armed. Offers, accepts and
                                        // remember all check the current link against it.
                                        if let Some((mine, theirs)) = cer.confirmed_fingerprints() {
                                            conn.bind_code_session(&from, (mine, theirs), sec);
                                        }
                                        // Offers were deferred pending this confirm, and
                                        // the ChannelReady handler ignores a non-active
                                        // pid, so this must follow the claim above.
                                        conn.rearm_channel_ready(&from, promo);
                                        // The frames this link sent before the confirm,
                                        // in order, through the exact-source gate again:
                                        // a frame from a link replaced since is dropped
                                        // there.
                                        for (pid, source, v) in held_pre_auth.drain(..) {
                                            if pid == from {
                                                let _ = tx.send(Ev::Sourced {
                                                    pid: pid.clone(),
                                                    source,
                                                    inner: Box::new(Ev::Control(pid, v)),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                            PakeInbound::Abort(why) => {
                                // Tell the other side the code did not match, so it ends with
                                // that instead of waiting out its deadline.
                                if let Some(refusal) = cer.take_refusal() {
                                    sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                                }
                                ui::clear_sticky();
                                bail!(
                                    "transfer REFUSED: {why}. Nothing was sent; ask for a FRESH code."
                                );
                            }
                            PakeInbound::Ignored => {}
                            // Our confirmation was lost: answer the receiver's re-send.
                            PakeInbound::Reply(reply) => {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                        continue;
                    }
                }
                // C18: an offer from an unlinked roster peer creates a polite
                // responder link (browsers mesh-dial everyone, fix #7 rules).
                conn.ensure_responder(&from, &data).await?;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            // rung-1: the authenticated direct-QUIC connection won the race.
            // Create the (pre-trusted) Link, then funnel into the SAME ready
            // handler the WebRTC path uses (announce + offers) by re-emitting
            // ChannelReady, the transfer logic rides the trait unchanged.
            Ev::DirectReady(pid, t, route) => {
                let verdict = conn.adopt_direct(&pid, t.clone(), route);
                let tkey = match verdict {
                    crate::conn::DirectAdoption::Adopted { tkey, .. } => tkey,
                    _ => continue,
                };
                if let Some(k) = tkey.filter(|_| route != filament_transport::lan::ROUTE_LAN) {
                    conn.spawn_direct_workers(&pid, &t, k);
                }
                let _ = tx.send(Ev::sourced_channel_ready(pid, t));
            }
            Ev::Lan(e) => match e {
                filament_transport::lan::LanEvent::Found { name, addr } => {
                    if let Some((n, sec)) = lan_target.as_ref().filter(|(n, _)| lan_offline && n.address_form().eq_ignore_ascii_case(&name)) {
                        if !conn.has_link_to(n.address_form()) {
                            conn.lan_dial(n.address_form(), sec, false, &[addr], &crate::lan_send::ownership(n.address_form()));
                        }
                    }
                }
                e @ filament_transport::lan::LanEvent::Linked { .. } => {
                    // A one-shot send links only to its target: anything else
                    // that answered is dropped.
                    let ours = matches!(&e, filament_transport::lan::LanEvent::Linked { name, .. }
                        if lan_target.as_ref().is_some_and(|(n, _)| n.address_form().eq_ignore_ascii_case(name)));
                    if ours && !lan_target.as_ref().is_some_and(|(n, _)| conn.has_link_to(n.address_form())) {
                        filament_peerloop::lan_glue::on_linked(&mut conn, &tx, e, send_log.as_ref());
                    }
                }
                filament_transport::lan::LanEvent::PairingNearby { .. } => {}
            },
            Ev::DirectWorkersReady(pid, workers, primary_source) => {
                if conn.accept_workers_ready(&pid, workers, primary_source) {
                    let count = conn.link(&pid).map(|l| l.workers.len()).unwrap_or(0);
                    crate::ui::debug(&format!("worker transports ready: {pid} {count} workers"));
                }
            }
            // P5 (GAP-6): a relay->direct upgrade probe's direct standby connected
            // ALONGSIDE the live relay link. Do NOT adopt it (that would clobber the
            // serving relay link); stash it as a warm standby and enter VERIFY. The
            // per-tick prober (judge_upgrade_standby) decides whether to cut over
            // (sustained progress) or discard (no flap).
            Ev::DirectUpgradeReady(pid, t, route) => {
                conn.stash_upgrade_standby(&pid, t, route);
            }
            Ev::ChannelReady(pid, t) => {
                // Already proved itself to be a DIFFERENT sibling. Stay polite,
                // never target: re-running the handshake here is what looped.
                if fleet_target && fleet_sess.is_wrong(&pid) {
                    if conn.is_active(&pid) {
                        conn.active = None;
                    }
                    conn.retire_link(&pid, filament_peerloop::conn::DropReason::Refused);
                    continue;
                }
                conn.mark_ready(&pid, &t, false);
                // A known device can sit on the server under MORE than one
                // session: the one its daemon lost (a socket the network
                // dropped without a close, listed until the server's ping
                // timeout) and the one it reconnected on. The slot went to
                // whichever the server listed first, so a ghost could hold it
                // while the real daemon's link came up here as a mere responder
                // and was never offered anything: the daemon logged the sender
                // as verified, and the send waited out its window as "no peer
                // connected". The session that actually connects and holds the
                // target's secret IS the target, so it takes the slot.
                //
                // The same holds once the send is established, when the link
                // it was using is gone: a send that met its target on the
                // local network during a server outage lost that link, and the
                // LAN re-dial (send_redial.rs) linked to the target again under
                // a NEW pid. That link was kept as a mere responder while the
                // stall ladder went on rebuilding the dead pid, which nothing
                // can rebuild (a LAN pid is not on the server), until the down
                // clock ended the send with its receiver online and linked
                // (chaos corpus send-lan-link-lost-during-server-outage, 12/12).
                let active_lost = conn.active.as_ref().is_none_or(|a| {
                    !conn.link_liveness(a).usable_for_continuity()
                });
                if !conn.is_active(&pid) && (!established || warm_fell_back || active_lost) && !use_code && !fleet_target {
                    // A pair-proof link matches on `expected_secret`; a LAN link
                    // matches on its exact authenticated DEVICE reservation while
                    // that binding is still the store's. Either way this decides
                    // which link is the target, not what it may do.
                    // A member through a join key has no secret to match: its
                    // target is the daemon's link to it, which the daemon placed
                    // by the key that link authenticated.
                    let proves_target = known_target
                        .as_ref()
                        .is_some_and(|(n, sec)| conn.link_matches_device(&pid, n.address_form(), sec))
                        || (key_target.is_some() && warm_pid.as_deref() == Some(pid.as_str()));
                    // Prove ourselves BEFORE asking for the slot. Our proof
                    // carries no file information (it is an HMAC over this
                    // link's fingerprints), and a receiver that never bound the
                    // link answers only in response to it. Nothing is offered
                    // until the peer proves back.
                    if proves_target && !use_code {
                        if let Some(l) = conn.link(&pid) {
                            let creds = (!l.direct)
                                .then(|| l.expected_secret.clone())
                                .flatten()
                                .map(|(_, sec)| (sec, l.uid.clone().unwrap_or_default()));
                            if let Some((sec, peer_uid)) = creds {
                                // The prover and the verifier hash the SAME
                                // source: the DTLS peer fingerprints.
                                let fps = match &l.peer {
                                    Some(p) => p.fingerprints().await,
                                    None => None,
                                };
                                if let Some((my_fp, their_fp)) = fps {
                                    let mac = proof_for(
                                        &sec,
                                        &conn.my_uid,
                                        &conn.my_uid,
                                        &peer_uid,
                                        &my_fp,
                                        &their_fp,
                                    );
                                    let _ = t
                                        .send_control(&json!({ "type": "pair-proof", "mac": mac }))
                                        .await;
                                }
                            }
                        }
                    }
                    // A link that only matched a channel hash may be claimed
                    // only when it needs to be, to run the key-possession
                    // challenge below; it still carries no offer until proven.
                    let may_claim = conn.link_may_carry(&pid, use_code, known_target_pair.as_ref()) || key_gate.is_some();
                    if proves_target && may_claim {
                        if let Some(old) = conn.active.clone() {
                            ui::debug(&format!(
                                "send: {pid} connected as the target; releasing the slot held by {old}, {}",
                                if established { "whose link is gone" } else { "which never did" }
                            ));
                            conn.retire_link(&old, filament_peerloop::conn::DropReason::ReplacementProven);
                        }
                        conn.active = Some(pid.clone());
                        warm_fell_back = false;
                    }
                }
                // Code path: a channel came up after our code was claimed.
                // Bound how long it may take for SOMEONE to run our ceremony,
                // so a receiver too old to run it fails loudly. Which peer it
                // is gets settled by the ceremony, not by this channel.
                if use_code && !pake_done && code_used && pake_deadline.is_none() {
                    pake_deadline = Some(Instant::now() + pake_budget);
                }
                // Responder links stop here: connected, polite, idle. Only
                // the active target gets announcements + offers.
                if !conn.is_active(&pid) {
                    continue;
                }
                // Bug 6: a live channel to the active peer disarms the
                // establishment timeout, the rest of the transfer is unbounded.
                established = true;
                if let Some(a) = send_span.0.as_mut().filter(|a| !a.finished()) {
                    let direct = conn.link(&pid).is_some_and(|l| l.direct);
                    a.up(
                        if direct { "direct" } else { "relayed" },
                        if direct { "direct-quic" } else { "datachannel" },
                    );
                }
                waiting.store(false, std::sync::atomic::Ordering::Relaxed);
                // Fleet target: present our certificate and demand theirs before
                // anything is offered. Fails closed, including on a transport with
                // no channel binding, because there is nothing to bind a proof to.
                //
                // Greeting EVERY fleet link rather than only the active one was
                // tried (a receiver cannot verify a sender that never introduced
                // itself) and measured 17/20 and 7/20 across two rigs against a
                // committed baseline of 15/15 and 16/20. Not shipped: it is
                // plausible but unproven, and rig-to-rig variance is larger than
                // the effect. Settle the measurement before revisiting it.
                if fleet_target && !fleet_sess.proved(&pid) {
                    match fleet_sess.greet(&pid, t.proof_exporter(), link_nonce, |cb| {
                        fleet::make_hello(cb, &display_name())
                    }) {
                        fleet_session::Action::Send(msg) => {
                            let _ = t.send_control(&msg).await;
                        }
                        fleet_session::Action::Idle => {}
                    }
                }
                // By name only: a link built from a bare signal is filed under
                // its signaling id, and the lab read "ok FfcE6CxL__13XT3tAAXB".
                let shown = conn.display_name_of(&pid);
                if let Some(l) = conn.link(&pid) {
                    match &shown {
                        Some(n) => ui::say(&format!(
                            "  {} {}",
                            ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                            ui::paint(ui::Tone::Bold, n)
                        )),
                        None => ui::debug(&format!("link ready: pid {pid}, no name to show")),
                    }
                    let is_direct = l.direct;
                    let direct_route = l.direct_route.clone();
                    if let Some(p) = l.peer.clone() {
                        tokio::spawn(async move {
                            // ICE may renominate; retry briefly (mirrors the
                            // browser's _detectRoute attempts) so fast transfers
                            // still get a route line before the process exits.
                            for _ in 0..6 {
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                if let Some(r) = p.route().await {
                                    // CRITICAL: the route label is the value-prop,
                                    // direct vs relayed. Always shown, even under -q.
                                    ui::debug(&format!(
                                        "    {}",
                                        ui::paint(ui::Tone::Dim, &format!("route: {}", p.route_shown(&r).await))
                                    ));
                                    // Relay honesty (§3.3): the quiet `route:` line
                                    // is legible but not loud. When the route is
                                    // actually the TURN relay, print the honest
                                    // one-line banner so the user is never unaware
                                    // they're on a middleman path. CRITICAL.
                                    if r == filament_transport::net::ROUTE_RELAY {
                                        ui::critical(&format!("    {}", relay_banner()));
                                    }
                                    break;
                                }
                            }
                        });
                    } else if is_direct {
                        // The words reach and doctor use (RouteKind::reach_words),
                        // so a relayed QUIC link reads "relay (tunlion)".
                        let label = crate::conn::shown_direct_route(&direct_route, &t);
                        ui::debug(&format!(
                            "    {}",
                            ui::paint(
                                ui::Tone::Dim,
                                &format!("route: {}", filament_peerloop::route_kind::RouteKind::reach_words(&label))
                            )
                        ));
                        // Relay honesty (§3.3) holds on a relayed QUIC link too.
                        if filament_peerloop::route_kind::RouteKind::is_relay(&label) {
                            ui::critical(&format!("    {}", relay_banner()));
                        }
                    }
                    // L1-a: on the `--code` path, run the ephemeral SPAKE2
                    // ceremony BEFORE offering any byte. While auth is pending,
                    // mark this peer as our PAKE counterpart, arm the bounded
                    // budget, and DEFER offers. The progression block (top of
                    // loop) drives the ceremony; on confirm the Signal handler
                    // sets `pake_done` and re-emits ChannelReady to fall through
                    // here and offer. The secret is DISCARDED after auth.
                    // The partner is chosen by the ceremony (the Signal arm),
                    // never by whichever channel came up first: in a shared
                    // room that was another code's receiver.
                    if use_code && !is_direct && !pake_done {
                        continue; // offers/remember wait for PAKE confirm
                    }
                    // A code offers only on the link its ceremony confirmed (or
                    // that ceremony's own direct promotion), never on a rebuilt one.
                    // Offers are bound to the code-authorized link.
                    if use_code && !conn.holds_code_authority(&pid).await {
                        if pake_done {
                            ui::clear_sticky();
                            bail!(
                                "transfer stopped: the connection to the receiver was rebuilt after the code was confirmed, so nothing more is sent on this code. Run the send again for a FRESH code."
                            );
                        }
                        continue;
                    }
                    // Same rule for a FLEET target, for the same reason: the link
                    // is authenticated but the PEER is not yet identified, and
                    // every sibling shares the secret that got us here. Presenting
                    // our certificate is not enough; nothing is offered until
                    // THEIRS has verified (the Control arm sets `fleet_proven`,
                    // and a mismatch bails there rather than falling through).
                    if fleet_target && !fleet_sess.proved(&pid) {
                        ui::debug(&format!(
                            "fleet-send: deferring offer to pid={pid} (identity unproven)"
                        ));
                        fleet_sess.arm_deadline(&pid, fleet_proof_budget);
                        ui::say(&ui::paint(ui::Tone::Dim, "  verifying fleet identity..."));
                        continue;
                    }
                    if fleet_target {
                        ui::debug(&format!(
                            "fleet-send: OFFERING to pid={pid} (identity proven)"
                        ));
                    }
                    // C12: prove identity to a known device (their daemon
                    // auto-accepts only after verifying); or hand over a new
                    // pair secret when the user asked to --remember. A DIRECT
                    // link already proved the secret via the QUIC keying-material
                    // MAC (>= the DTLS pair-proof), so it skips this dance.
                    if is_direct {
                        // pre-authenticated; nothing to prove over the channel.
                    } else if let Some((_n, sec)) = &l.expected_secret {
                        if let Some((my_fp, their_fp)) = match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        } {
                            let proof = json!({
                                "type": "pair-proof",
                                "mac": proof_for(sec, &conn.my_uid, &conn.my_uid, l.uid.as_deref().unwrap_or(""), &my_fp, &their_fp),
                            });
                            // Same as the offer below: a link that died
                            // before this write is lost, not the send's end.
                            if let Err(e) = t.send_control(&proof).await {
                                ui::debug(&format!("send: proving identity on {pid} failed ({e}); the link is lost"));
                                conn.retire_link(&pid, filament_peerloop::conn::DropReason::VerdictDown);
                                if conn.is_active(&pid) {
                                    conn.active = None;
                                }
                                continue;
                            }
                        } else {
                            ui::say(&ui::paint(
                                ui::Tone::Warn,
                                "no DTLS fingerprints available, skipping identity proof",
                            ));
                        }
                    }
                    if let Some(gate) = key_gate.as_mut() {
                        let fps = filament_peerloop::conn::proof_fps(l).await;
                        let fps = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                        if !gate.proven_on(&pid, fps) {
                            if let Some(challenge) = gate.challenge(&pid, fps) {
                                let _ = t.send_control(&challenge).await;
                            }
                            ui::debug(&format!("send: waiting for {pid} to prove the device key it was paired with"));
                            continue;
                        }
                    }
                    // Point of use: EVERY offer and all file metadata wait for
                    // this. A link that only matched a channel hash is a dial
                    // hint, so it is offered nothing until the peer proves (the
                    // pair-proof arm) or answers the key challenge. `proven_send`
                    // is fed only by those two proofs.
                    let fleet_proven = fleet_proven_now(
                        fleet_target,
                        &fleet_sess,
                        &fleet_epoch,
                        &pid,
                        conn.transport_epoch(&pid),
                    );
                    let proven_here = proven_on(&proven_send, &pid, conn.transport_epoch(&pid));
                    // A room send names no device: the room is the rendezvous
                    // the user chose, and the offer goes to whoever joined it,
                    // as before. The proof gate is for DEVICE-targeted sends.
                    // A fleet transfer is authorized ONLY by the fleet session's
                    // proof: the shared rendezvous secret is not an identity.
                    let may = if room_send(
                        known_target.is_some(),
                        key_target.is_some(),
                        fleet_target,
                    ) {
                        true
                    } else if fleet_target {
                        fleet_proven
                    } else {
                        may_offer_on(
                            conn.link_may_carry(&pid, use_code, known_target_pair.as_ref()),
                            proven_here,
                        )
                    };
                    if !may {
                        ui::debug(&format!(
                            "send: {pid} has not proved it is the target; nothing is offered on it"
                        ));
                        continue;
                    }
                    // Everything unfinished is offered again below, so it will be
                    // streamed again from the receiver's offset: its delivery-ack
                    // wait starts over, instead of inheriting a window that ran
                    // out while the previous receiver was gone (which failed a
                    // send to a daemon restarted within seconds). Only for a NEW
                    // receiver: the same one re-announcing its link may still be
                    // verifying what it has, and then ignores the re-offer.
                    if offered_to.as_deref().is_some_and(|prev| prev != pid) {
                        {
                            let mut out = outgoing.lock().await;
                            for o in out.iter_mut().filter(|o| !o.done) {
                                o.sent = false;
                            }
                        }
                        sent_all_at = None;
                        ack_reprobed = false;
                        reprobed_at = None;
                    }
                    offered_to = Some(pid.clone());
                    // (Re-)offer everything unfinished; resume:true after a
                    // prior accept so receivers continue from their partial.
                    // (The `--code` path offers later, post-PAKE; this is the
                    // local-network / known-device / direct path.)
                    // A link can die between coming up and this write (a LAN
                    // link reset in the same second the warm send adopted it).
                    // That is a lost link like any other, not the end of the
                    // send: drop it and let the loop repair or re-dial, which
                    // re-offers everything unfinished. Ending the send here
                    // failed it with "the warm link to the daemon is closed"
                    // after heal while its retry succeeded.
                    let mut offer_failed = None;
                    for o in outgoing.lock().await.iter() {
                        if o.done {
                            continue;
                        }
                        let offer = protocol::offer_msg(
                            &o.id,
                            o.sid,
                            &o.name,
                            o.size,
                            o.head.as_deref(),
                            o.full.as_deref(),
                            o.accepted_once,
                        );
                        if let Err(e) = t.send_control(&offer).await {
                            offer_failed = Some(e);
                            break;
                        }
                        owed.insert(o.id.clone());
                        if answer_clock.is_none() {
                            answer_clock = Some(Instant::now());
                        }
                    }
                    if let Some(e) = offer_failed {
                        ui::debug(&format!("send: offering on {pid} failed ({e}); the link is lost"));
                        if warm_pid.as_deref() != Some(pid.as_str()) {
                            // The warm link's death is handled at the top of the
                            // loop (repaired link, then our own); any other link
                            // goes the way a dead link does.
                            conn.retire_link(&pid, filament_peerloop::conn::DropReason::VerdictDown);
                            if conn.is_active(&pid) {
                                conn.active = None;
                            }
                        }
                        offered_to = None;
                    }
                }
            }
            Ev::Control(pid, v) => match v["type"].as_str() {
                // The post-PAKE promotion's handoff (crate::conn, `handoff`).
                Some("path-promote" | "path-promoted" | "path-declined" | "path-stay") => {
                    let _ = conn.on_promote_control(&pid, &v).await;
                    // The remember offer is sent when the file is accepted,
                    // which can be just BEFORE a direct-path handoff. The old
                    // single send was then read on neither path and the
                    // receiver never stored its half (gate 14). The new
                    // transport is current now, so re-offer on it. Idempotent:
                    // the receiver stores a repeated secret without a suffix,
                    // and only the ceremony peer is allowed to answer.
                    if !remember_acked {
                        if let (Some((_, secret)), Some(peer)) =
                            (remember_offer.as_ref(), pake_peer.as_deref())
                        {
                            let _ = offer_pair_keep(&conn, peer, secret).await;
                        }
                    }
                }
                // Fleet target: the peer's certificate. The fleet secret proved
                // it is IN the fleet; this proves WHICH member. The device key it
                // names must resolve to the local record the user typed, or we
                // refuse and send nothing.
                // The fleet handshake, delegated. Both arms of the conversation
                // (their challenge, their certificate) are ONE call into
                // `FleetSession`, which owns the per-peer binding, the per-peer
                // retry budget and the proven/wrong verdict. This block used to
                // be ~150 lines duplicating the daemon's, and every place the two
                // drifted was a bug.
                Some("l3-nonce") | Some(fleet::HELLO)
                    if fleet_target && !fleet_sess.proved(&pid) =>
                {
                    let tr = conn.transport_of(&pid);
                    let exporter = tr.as_ref().and_then(|t| t.proof_exporter());
                    // H1: with no exporter, the nonce is bound to this link's
                    // DTLS fingerprints (same rule as the daemon's in/out_binding).
                    let link_fps = crate::link_fingerprints(&conn, &pid).await;
                    let bind = |n: &[u8]| {
                        tr.as_ref()
                            .and_then(|t| crate::nonce_binding(t, link_fps.as_ref(), n))
                    };
                    let outcome = fleet_sess.on_control(
                        &pid,
                        &v,
                        exporter,
                        fleet::my_owner_pub(),
                        Some(fleet_target_name.address_form()),
                        identity::now_secs(),
                        link_nonce,
                        |cb| fleet::make_hello(cb, &display_name()),
                        |pubk| device_name_for_pub(pubk),
                        bind,
                    );
                    match outcome {
                        fleet_session::Outcome::Ignored => {}
                        fleet_session::Outcome::Send(msg) => {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t.send_control(&msg).await;
                            }
                        }
                        fleet_session::Outcome::WrongPeer { proved } => {
                            // Not an attack and not fatal: every fleet member sits
                            // on this channel, so whoever answered first is simply
                            // not the one asked for. Drop it, free the slot, keep
                            // waiting. Bailing here would make `send --to` fail
                            // whenever a sibling answered sooner.
                            ui::debug(&format!(
                                "fleet: '{}' answered for '{fleet_target_name}'; not the target, waiting",
                                proved.as_deref().unwrap_or("an unknown device"),
                                fleet_target_name = fleet_target_name.address_form()
                            ));
                            if conn.is_active(&pid) {
                                conn.active = None;
                            }
                            conn.retire_link(&pid, filament_peerloop::conn::DropReason::Refused);
                            established = false;
                            continue;
                        }
                        fleet_session::Outcome::Proved { .. } => {
                            ui::debug(&format!(
                                "fleet target '{fleet_target_name}' proved its certificate on pid={pid}",
                                fleet_target_name = fleet_target_name.address_form()
                            ));
                            // THE PROVEN PEER IS THE TARGET. On a fleet send
                            // identity is the selector: a peer whose certificate
                            // names the device the user asked for IS that device.
                            //
                            // Without this the re-emit below is thrown away one
                            // line into the ChannelReady handler, which opens with
                            // `if !conn.is_active(&pid) { continue }`. Whoever won
                            // the slot first keeps it, and on this channel that is
                            // routinely some OTHER sibling, so the real target
                            // proved itself into a slot it did not own and its
                            // offer was never made. That was the whole "sibling
                            // send is unreliable" symptom.
                            conn.active = Some(pid.clone());
                            // RE-EMIT ChannelReady, exactly as the PAKE path does
                            // on confirm: the offer lives in that handler, which
                            // already ran and deferred while identity was unproven.
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = tx.send(Ev::sourced_channel_ready(pid.clone(), t));
                            }
                        }
                        fleet_session::Outcome::Refused(e) => bail!(
                            "refusing to send to '{fleet_target_name}': its certificate did not verify ({e})",
                                fleet_target_name = fleet_target_name.shown()
                        ),
                    }
                }
                Some("worker-ports") => {
                    let pid = v["for"].as_str().unwrap_or_default();
                    ui::trace(&format!(
                        "[T:SERVE] worker-ports handler: looking up key={pid}"
                    ));
                    if let Some(tx) = conn.worker_port_tx.remove(pid) {
                        ui::trace(&format!("[T:SERVE] worker-ports handler: FOUND key={pid}"));
                        let ports: Vec<u16> = v["ports"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|p| p.as_u64().map(|x| x as u16))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = tx.send(ports);
                    }
                }
                // #30 GAP 1: a one-shot sender must ANSWER the receiver's
                // identity-nonce-challenge (prove device-key possession) so the
                // receiver can upgrade the sender's binding to Proven and an
                // authoritative cap gate can ALLOW the transfer. Placed before
                // the is_active guard so it fires as soon as the challenge lands.
                Some("identity-nonce-challenge") => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let fps = conn.proof_fps(&pid).await;
                        respond_to_identity_challenge(&identity, &t, &v, fps).await;
                    }
                }
                // A browser's answer to the key challenge above: proven, the
                // link comes up again and is offered to; anything else ends
                // the send with nothing sent.
                // The receiver's proof for the remember: its device key, to
                // record the introduction under once it accepted.
                Some("identity-expose") if remember_nonce.as_ref().is_some_and(|(p, _)| *p == pid) => {
                    // Taken only on the code ceremony's confirmed link (its
                    // fingerprints are the ones the code confirmation bound),
                    // and the proof is bound to them.
                    let fps = conn.proof_fps(&pid).await;
                    let (_, nonce) = remember_nonce.clone().expect("checked");
                    let own = crate::overlay::overlay_pubkey_bytes().ok();
                    match filament_peerloop::recv::identity::check_remember_expose(
                        conn.holds_code_authority(&pid).await,
                        &v,
                        &nonce,
                        own,
                        fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
                    ) {
                        Ok(cert) => {
                            remember_cert = Some(cert);
                            remember_introduce(remember_accepted, remember_cert.as_ref(), remembered_as.as_deref(), remember_offer.as_ref().map(|(_, s)| s.as_str()));
                        }
                        Err(why) => ui::debug(&format!("send: the receiver's key proof for the remember refused: {why}")),
                    }
                }
                Some("identity-expose" | "identity-unavailable") if key_gate.is_some() => {
                    let fps = conn.proof_fps(&pid).await;
                    let gate = key_gate.as_mut().expect("checked");
                    match gate.answer(&pid, &v, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))) {
                        filament_peerloop::send::engine::KeyAnswer::Proven => {
                            if let Some(epoch) = conn.transport_epoch(&pid) {
                                proven_send.insert(pid.clone(), epoch);
                            }
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = tx.send(Ev::sourced_channel_ready(pid.clone(), t));
                            }
                        }
                        filament_peerloop::send::engine::KeyAnswer::Refused(why) => {
                            ui::clear_sticky();
                            return Err(crate::exit_codes::err(
                                crate::exit_codes::ExitKind::Denied,
                                format!("nothing was sent: {peer_label} did not prove the device key it was paired with ({why}). Pair it again"),
                            ));
                        }
                        filament_peerloop::send::engine::KeyAnswer::Ignored => {}
                    }
                }
                // Enroller receives the daemon's nonce challenge — build
                // EnrollmentPayload and send the response.
                Some("identity-auth-key-enroll-challenge") => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let nonce_hex = v["nonce"].as_str().unwrap_or_default();
                        let verifier_hex = v["verifier_pub"].as_str().unwrap_or_default();
                        if let (Ok(nonce_bytes), Ok(verifier_bytes)) =
                            (hex::decode(nonce_hex), hex::decode(verifier_hex))
                        {
                            if let (Ok(nonce_arr), Ok(verifier_pub)) = (
                                nonce_bytes.as_slice().try_into().map(|a: &[u8; 32]| *a),
                                verifier_bytes.as_slice().try_into().map(|a: &[u8; 32]| *a),
                            ) {
                                let device_cert = v
                                    .get("device_cert")
                                    .cloned()
                                    .unwrap_or(serde_json::Value::Null);
                                if let Some(response) = crate::ephemeral::build_enrollment_response(
                                    &pid,
                                    nonce_arr,
                                    verifier_pub,
                                    &device_cert,
                                ) {
                                    let mut msg =
                                        json!({ "type": "identity-auth-key-enroll-response" });
                                    if let Some(obj) = response.as_object() {
                                        for (k, v) in obj {
                                            msg[k] = v.clone();
                                        }
                                    }
                                    let _ = t.send_control(&msg).await;
                                }
                            }
                        }
                    }
                }
                // The peer proves the pairing secret over THIS link's
                // fingerprints. Only a passing proof makes a channel-bound link
                // the target; the channel hash alone is a dial hint.
                Some("pair-proof") if !fleet_target => {
                    let Some((target_name, secret)) = known_target.clone() else { continue };
                    if !conn.link_matches_device(&pid, target_name.address_form(), &secret) {
                        continue;
                    }
                    let Some(l) = conn.link(&pid) else { continue };
                    if l.direct || l.lan_binding.is_some() {
                        // Born verified by the transport itself.
                        continue;
                    }
                    let peer_uid = l.uid.clone().unwrap_or_default();
                    // Our own install's proof is not evidence: a self-connect
                    // never names the target.
                    let host = crate::host_impl::cli_host();
                    if peer_uid.is_empty() || host.is_self_uid(&conn.my_uid, Some(peer_uid.as_str())) {
                        continue;
                    }
                    // The SAME fingerprint source the prover used: the DTLS
                    // peer fingerprints, not the identity channel binding.
                    let Some((my_fp, their_fp)) = (match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    }) else {
                        continue;
                    };
                    let Some(offered) = v["mac"].as_str() else { continue };
                    if !filament_peerloop::send::engine::peer_proof_ok(
                        &secret,
                        &peer_uid,
                        &conn.my_uid,
                        &my_fp,
                        &their_fp,
                        offered,
                    ) {
                        continue;
                    }
                    // A provesKey record (a browser) is proved only by the key
                    // challenge: its page can read the pair secret.
                    if !filament_peerloop::conn::link_proves_recorded_key(
                        host.as_ref(),
                        l,
                        Some((my_fp.as_str(), their_fp.as_str())),
                    ) {
                        continue;
                    }
                    // Stamp the exact transport the proof arrived on: a
                    // rebuilt or replaced transport has a new epoch and must
                    // prove again.
                    if let Some(epoch) = conn.transport_epoch(&pid) {
                        proven_send.insert(pid.clone(), epoch);
                    }
                    if !conn.is_active(&pid) {
                        if let Some(old) = conn.active.clone() {
                            ui::debug(&format!(
                                "send: {pid} proved it is the target; releasing the slot held by {old}"
                            ));
                            conn.retire_link(&old, filament_peerloop::conn::DropReason::ReplacementProven);
                        }
                        conn.active = Some(pid.clone());
                        warm_fell_back = false;
                    }
                    // Re-run the ready arm so our proof and the offers go out
                    // on this link through the one path that owns them.
                    if let Some(t) = conn.transport_of(&pid) {
                        let _ = tx.send(Ev::sourced_channel_ready(pid.clone(), t));
                    }
                }
                // File bytes and delivery truth belong to the PROVED target
                // only. A rebuilt transport has a new epoch and must prove
                // again; a channel match alone accepts nothing.
                Some("file-accept" | "delivery-ack" | "file-decline")
                    if !(conn.is_active(&pid)
                        && if room_send(
                            known_target.is_some(),
                            key_target.is_some(),
                            fleet_target,
                        ) {
                            true
                        } else if fleet_target {
                            fleet_proven_now(
                                fleet_target,
                                &fleet_sess,
                                &fleet_epoch,
                                &pid,
                                conn.transport_epoch(&pid),
                            )
                        } else {
                            proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                        }) =>
                {
                    ui::debug(&format!(
                        "send: ignoring {} from {pid}: the link has not proved it is the target",
                        v["type"].as_str().unwrap_or("control")
                    ));
                    continue;
                }
                _ if !conn.is_active(&pid) => {}
                Some("brb") => {
                    let ttl = v["ttl"].as_u64().unwrap_or(120).min(300);
                    conn.rejoin.away =
                        Some((pid.clone(), Instant::now() + Duration::from_secs(ttl)));
                    let n = conn.link_presence(&pid, Presence::Away);
                    ui::say(&conn.roster(&pid, "●", ui::Tone::Warn, "away, holding the line", &n));
                }
                Some("back") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid);
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        ui::say(&conn.roster(&pid, ui::glyph_ok(), ui::Tone::Ok, "back", &n));
                    }
                }
                // C30 phase 3: the peer's periodic truth, correct one-sided
                // beliefs instead of letting them persist.
                Some("state") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid); // a state ping proves they're not frozen
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        ui::say(&conn.roster(&pid, ui::glyph_ok(), ui::Tone::Ok, "back", &n));
                    }
                    // Transfer divergence: I believe it complete; the peer
                    // holds fewer bytes, the END/tail was lost. Re-offer.
                    let trusted = conn.is_active(&pid)
                        && (room_send(
                            known_target.is_some(),
                            key_target.is_some(),
                            fleet_target,
                        ) || if fleet_target {
                            fleet_proven_now(
                                fleet_target,
                                &fleet_sess,
                                &fleet_epoch,
                                &pid,
                                conn.transport_epoch(&pid),
                            )
                        } else {
                            proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                        });
                    if let (true, Some(obj)) = (trusted, v["transfers"].as_object()) {
                        let mut out = outgoing.lock().await;
                        for o in out.iter_mut() {
                            if let Some(b) = obj.get(&o.id).and_then(|x| x.as_u64()) {
                                // The receiver's own count of what it took:
                                // progress when it grew, on the active link.
                                if conn.active.as_deref() == Some(pid.as_str()) {
                                    owed_progress.reported(&o.id, b, Instant::now());
                                }
                                if o.done && b < o.size {
                                    o.done = false; // not actually done
                                    // DEBUG, resilience internal (state-divergence re-offer).
                                    ui::debug(&ui::paint(
                                        ui::Tone::Warn,
                                        &format!(
                                            "  state-diverged: {}, peer holds {b}/{}; re-offering",
                                            o.name, o.size
                                        ),
                                    ));
                                    let may = if room_send(
                                        known_target.is_some(),
                                        key_target.is_some(),
                                        fleet_target,
                                    ) {
                                        true
                                    } else if fleet_target {
                                        fleet_proven_now(
                                            fleet_target,
                                            &fleet_sess,
                                            &fleet_epoch,
                                            &pid,
                                            conn.transport_epoch(&pid),
                                        )
                                    } else {
                                        proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                            || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                                    };
                                    if !may {
                                        ui::debug(&format!(
                                            "  state-diverged: {pid} has not proved it is the target; not re-offering"
                                        ));
                                        continue;
                                    }
                                    if let Some(t) = conn.transport_of(&pid) {
                                        let offer = protocol::offer_msg(
                                            &o.id,
                                            o.sid,
                                            &o.name,
                                            o.size,
                                            o.head.as_deref(),
                                            o.full.as_deref(),
                                            true,
                                        );
                                        let _ = t.send_control(&offer).await;
                                    }
                                }
                            }
                        }
                    }
                    // Trust divergence: they don't recognize us but we hold a
                    // pair secret for them, re-prove ONCE per link.
                    if v["trusted"].as_bool() == Some(false) && !reproved.contains(&pid) {
                        let proof = match conn.link(&pid) {
                            Some(l) => match &l.expected_secret {
                                Some((_n, sec)) => (match &l.peer {
                                    Some(p) => p.fingerprints().await,
                                    None => None,
                                })
                                .map(|(my_fp, their_fp)| {
                                    proof_for(
                                        sec,
                                        &conn.my_uid,
                                        &conn.my_uid,
                                        l.uid.as_deref().unwrap_or(""),
                                        &my_fp,
                                        &their_fp,
                                    )
                                }),
                                None => None,
                            },
                            None => None,
                        };
                        if let Some(mac) = proof {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({ "type": "pair-proof", "mac": mac }))
                                    .await;
                                reproved.insert(pid.clone());
                                ui::debug(&ui::paint(
                                    ui::Tone::Dim,
                                    "  state-diverged: re-proving identity",
                                ));
                            }
                        }
                    }
                }
                // C27: the human on the other side answered our remember offer.
                Some("pair-keep-ack") => {
                    let holds = !use_code || conn.holds_code_authority(&pid).await;
                    let effect = remember_ack_effect(use_code, holds, v["ok"].as_bool());
                    if effect == RememberAck::Ignore {
                        ui::debug(&format!(
                            "send: ignoring {} from {pid}: not the code's confirmed link",
                            v["type"].as_str().unwrap_or_default()
                        ));
                        continue;
                    }
                    remember_acked = true;
                    if let Some(name) = remembered_as.clone() {
                        let n = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        crate::shared_defs::REMEMBER_ANSWERED
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        if effect == RememberAck::Remove {
                            crate::devices_store::store().devices_remove(&name)?;
                            crate::shared_defs::REMEMBER_STORED
                                .store(false, std::sync::atomic::Ordering::Relaxed);
                            // The one outcome line: nothing said "remembered"
                            // before this (see file-accept), so it cannot be
                            // contradicted.
                            ui::say(&conn.roster(
                                &pid,
                                ui::glyph_err(),
                                ui::Tone::Warn,
                                "declined to be remembered, nothing stored",
                                &n,
                            ));
                        } else {
                            remember_accepted = true;
                            remember_introduce(remember_accepted, remember_cert.as_ref(), remembered_as.as_deref(), remember_offer.as_ref().map(|(_, s)| s.as_str()));
                            ui::say(&conn.roster(
                                &pid,
                                ui::glyph_ok(),
                                ui::Tone::Ok,
                                &format!("mutually remembered as '{name}', you'll reconnect automatically"),
                                &n,
                            ));
                        }
                    }
                }
                Some("link-revoked") if filament_peerloop::conn::PathRefusal::from_frame(&v).is_some() => {
                    // This is a path decision, not a denial of the transfer.
                    let _ = filament_peerloop::l2::mux::answer_link_revoked(
                        None, conn.reply_transports(&pid, event_source), &v,
                    ).await;
                }
                // The receiver forgot or revoked this device while the send ran
                // and is closing the link: a refusal (exit 4), not a lost peer.
                Some("link-revoked")
                    if conn.is_active(&pid)
                        && (room_send(
                            known_target.is_some(),
                            key_target.is_some(),
                            fleet_target,
                        ) || proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                            || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())) =>
                {
                    ui::clear_sticky();
                    let n = known_target
                        .as_ref()
                        .map(|(n, _)| n.clone())
                        .unwrap_or_else(|| DeviceAddr::new("the receiver"));
                    let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                    return Err(exit_codes::err(
                        ExitKind::Denied,
                        unrecognized_message(&n, v["reason"].as_str()),
                    ));
                }
                // C27: their verdict on our identity proof. false = they have
                // no memory of us, stop acting like a known device.
                Some("pair-proof-ack") => {
                    if v["ok"].as_bool() == Some(false) {
                        let trusted = conn.is_active(&pid)
                            && (room_send(
                                known_target.is_some(),
                                key_target.is_some(),
                                fleet_target,
                            ) || if fleet_target {
                                fleet_proven_now(
                                    fleet_target,
                                    &fleet_sess,
                                    &fleet_epoch,
                                    &pid,
                                    conn.transport_epoch(&pid),
                                )
                            } else {
                                proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                    || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                            });
                        if !trusted {
                            continue;
                        }
                        // Our target refused the identity proof: it holds no
                        // record of this device. Nothing it would answer to an
                        // offer can be a yes, so end here with the reason (exit
                        // 4), as `exec` does, instead of re-offering into it.
                        if let (Some((n, _)), None, false) = (&known_target, &brokered_target, use_code) {
                            if conn.is_active(&pid) {
                                ui::clear_sticky();
                                let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                                return Err(exit_codes::err(
                                    ExitKind::Denied,
                                    unrecognized_message(n, None),
                                ));
                            }
                        }
                        let n = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        if let Some(l) = conn.link_mut(&pid) {
                            l.expected_secret = None;
                        }
                        ui::say(&conn.roster(
                            &pid,
                            ui::glyph_err(),
                            ui::Tone::Warn,
                            "doesn't recognize this device, re-pair with --remember",
                            &n,
                        ));
                    }
                }
                Some("file-accept") => {
                    // A code streams only to the confirmed session on a link
                    // its ceremony covers.
                    if use_code
                        && !code_answer_admitted("file-accept", conn.holds_code_authority(&pid).await)
                    {
                        ui::debug(&format!(
                            "send: ignoring file-accept from {pid}: not the code's confirmed link"
                        ));
                        continue;
                    }
                    answer_clock = Some(Instant::now());
                    receiver_asking = false;
                    owed.remove(v["id"].as_str().unwrap_or_default());
                    owed_progress.answered(Instant::now());
                    // `--remember <name>`: hand the code's peer a FRESH long-lived
                    // pair secret over this mutually authenticated link, and keep
                    // our half under <name>. This is a separate, explicit trust
                    // grant: the ephemeral PAKE secret is still discarded.
                    //
                    // It was deleted by accident in 583a11b9 (the direct-QUIC
                    // rewrite of the PAKE-confirm arm), and `send --remember` then
                    // stored nothing on either side and said nothing: gate 14 has
                    // been red since, its later `send --to boxB` refused as an
                    // unknown device. Offered on the peer's FIRST accept, not on
                    // our own PAKE confirm: the receiver only accepts after ITS
                    // ceremony confirmed, and it remembers a secret only from its
                    // confirmed ceremony peer, so offering any earlier raced that
                    // check. Only the ceremony peer is ever offered one.
                    if let Some(name) = remember.as_deref() {
                        if use_code
                            && pake_done
                            && remembered_as.is_none()
                            && pake_peer.as_deref() == Some(pid.as_str())
                        {
                            let sec = crate::fresh_secret();
                            let handed = offer_pair_keep(&conn, &pid, &sec).await;
                            if handed {
                                // Ask the receiver to prove its device key: the
                                // remember records an introduction of that key.
                                if let (Some(t), Ok(own)) = (conn.transport_of(&pid), crate::overlay::overlay_pubkey_bytes()) {
                                    let mut nonce = [0u8; 32];
                                    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).ok();
                                    let _ = t
                                        .send_control(&json!({
                                            "type": "identity-nonce-challenge",
                                            "nonce": hex::encode(nonce),
                                            "receiver_device_pub": hex::encode(own),
                                            "binding_type": 0x03,
                                        }))
                                        .await;
                                    remember_nonce = Some((pid.clone(), nonce));
                                }
                                // A NEW record, suffixed when <name> is taken: a
                                // remember never re-keys an existing device (C1).
                                let stored = crate::devices_store(name, &sec)?;
                                // Not said yet: the receiver's answer decides
                                // what is true (pair-keep-ack), and the summary
                                // after the transfer says it if none comes.
                                ui::debug(&format!("stored our half of the remember as '{stored}'"));
                                if let Ok(mut g) = crate::shared_defs::REMEMBER_STORED_AS.lock() {
                                    *g = Some(stored.clone());
                                }
                                remembered_as = Some(stored.clone());
                                remember_offer = Some((stored, sec));
                                remember_retry_at = Some(Instant::now() + Duration::from_secs(2));
                                crate::shared_defs::REMEMBER_STORED
                                    .store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                    let Some(t) = conn.transport() else { continue };
                    // Build transport list: primary + any parallel QUIC workers.
                    let workers = conn
                        .link(&pid)
                        .map(|l| l.workers.clone())
                        .unwrap_or_default();
                    let mut transports = vec![t];
                    // A receiver writing to a stream (`receive -o -`, a pipe)
                    // asks for one in-order stream; splitting the file across
                    // parallel links would make it hold the later ranges.
                    if !crate::transfer_truth::accept_is_sequential(&v) {
                        transports.extend(workers);
                    }
                    let offset = v["offset"].as_u64().unwrap_or(0);
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    {
                        let mut out = outgoing.lock().await;
                        if let Some(o) = out.iter_mut().find(|o| o.id == id) {
                            o.accepted_once = true;
                        }
                    }
                    let out = outgoing.clone();
                    // Use the transport's OWN max payload, not conn.chunk_size:
                    // chunk_size is pinned to the 60 KiB WebRTC DataChannel limit
                    // (MAX_DC_PAYLOAD), which needlessly throttled the direct-QUIC
                    // path to tiny chunks. On QUIC max_payload() is far larger, so
                    // far fewer chunks pass through the receiver's single event-loop
                    // consumer (record_range + seek + write) per byte.
                    let chunk = transports[0].max_payload();
                    let tx2 = tx.clone();
                    // #28 test hook: the active peer's sid, so the streamer can
                    // synthesize a peer-left for it mid-flight (see stream_one).
                    let active_sid = conn.active.clone();
                    let source_failed = source_failed.clone();
                    let stream_log = send_log.clone();
                    let stream_present = send_present.clone();
                    let stream_id = id.clone();
                    stream_tasks.start(stream_id, |stop| tokio::spawn(async move {
                        let replaced = stop.clone();
                        match filament_peerloop::send::stream::stream_one(
                            out,
                            transports,
                            id.clone(),
                            offset,
                            chunk,
                            active_sid,
                            tx2.clone(),
                            stream_log,
                            stream_present,
                            stop,
                        )
                        .await
                        {
                            // Replaced by a later accept: the new stream reports.
                            _ if replaced.load(std::sync::atomic::Ordering::SeqCst) => {}
                            Ok(()) => {
                                let _ = tx2.send(Ev::TransferDone(id));
                            }
                            Err(e) => {
                                // C10: surface through the loop; the transfer
                                // stays pending and re-offers on reconnect,
                                // unless the SOURCE failed (recorded here).
                                if let Some(why) = crate::send_source::as_source_read(&e) {
                                    if let Ok(mut m) = source_failed.lock() {
                                        m.insert(id.clone(), why);
                                    }
                                }
                                let _ = tx2.send(Ev::TransferFailed {
                                    id,
                                    err: e.to_string(),
                                });
                            }
                        }
                    }));
                }
                // The receiver has no stream for this sid (the link switched
                // under the transfer): surface it at once into the stall
                // ladder's resume instead of streaming into the void until
                // the idle watchdog notices.
                Some("l2-close") => {
                    let sid = v["sid"].as_u64().unwrap_or(0) as u32;
                    let hit = {
                        let out = outgoing.lock().await;
                        out.iter().any(|o| o.sid == sid && o.accepted_once && !o.done)
                    };
                    if hit {
                        ui::critical(&ui::paint(
                            ui::Tone::Warn,
                            &format!(
                                "  receiver has no stream {sid} (link switched under the transfer); resuming from its offset"
                            ),
                        ));
                        warm_stall_since =
                            Some(Instant::now() - (WARM_STALL_GRACE + Duration::from_secs(1)));
                    }
                }
                Some("file-decline") => {
                    let holds = !use_code || conn.holds_code_authority(&pid).await;
                    let id = v["id"].as_str().unwrap_or_default();
                    let mut out = outgoing.lock().await;
                    let effect = admit_file_decline(use_code, holds, &mut out[..], id);
                    if effect == AnswerEffect::Ignored {
                        ui::debug(&format!(
                            "send: ignoring {} from {pid}: not the code's confirmed link",
                            v["type"].as_str().unwrap_or_default()
                        ));
                        continue;
                    }
                    answer_clock = Some(Instant::now());
                    receiver_asking = false;
                    owed.remove(id);
                    owed_progress.answered(Instant::now());
                    if let AnswerEffect::Applied { index, was_settled } = effect {
                        let o = &out[index];
                        // A refusal carries the receiver's reason: say it, in its
                        // words, instead of a bare "declined" that reads as a person
                        // saying no.
                        match refusal_text(&v) {
                            Some(why) => {
                                ui::critical(&ui::paint(
                                    ui::Tone::Err,
                                    &format!("  {} not delivered: {why}", o.name),
                                ));
                                // The typed reason and the sentence, for
                                // `send --json` (files[].refusal, error.reason).
                                crate::send_report::note_refused(id, v["reason"].as_str(), &why);
                                if !was_settled {
                                    refused.push(format!("{}: {why}", o.name));
                                }
                                // The same remedy exec, forward and mount give
                                // for this cause, once per send.
                                if !remedy_said {
                                    if let Some(peer) = known_target.as_ref().map(|(n, _)| n.clone()) {
                                        if let Some(text) = final_refusal_remedy(&peer, v["reason"].as_str().and_then(crate::refusal::Code::from_wire), &why) {
                                            ui::critical(&text);
                                            remedy_said = true;
                                        }
                                    }
                                }
                            }
                            None => {
                                crate::send_report::note_refused(id, None, "the receiver declined it");
                                ui::say(&format!("declined: {}", o.name))
                            }
                        }
                    }
                }
                // The receiver parked the offer for a person's yes/no; silence
                // from here on is someone deciding, so the no-answer clock stops.
                Some("file-pending") => {
                    if !(conn.is_active(&pid)
                        && (room_send(
                            known_target.is_some(),
                            key_target.is_some(),
                            fleet_target,
                        ) || if fleet_target {
                            fleet_proven_now(
                                fleet_target,
                                &fleet_sess,
                                &fleet_epoch,
                                &pid,
                                conn.transport_epoch(&pid),
                            )
                        } else {
                            proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                        }))
                    {
                        continue;
                    }
                    // Acted on only from the code's confirmed link.
                    if use_code
                        && !code_answer_admitted(
                            v["type"].as_str().unwrap_or_default(),
                            conn.holds_code_authority(&pid).await,
                        )
                    {
                        ui::debug(&format!(
                            "send: ignoring {} from {pid}: not the code's confirmed link",
                            v["type"].as_str().unwrap_or_default()
                        ));
                        continue;
                    }
                    receiver_asking = true;
                    answer_clock = Some(Instant::now());
                    owed.remove(v["id"].as_str().unwrap_or_default());
                    owed_progress.answered(Instant::now());
                }
                // P4 (delivery-ack): the receiver computed the whole-file sha256
                // of every byte it received and it MATCHED our offered digest,
                // the bytes landed INTACT. Only now is the transfer truly `done`
                // (vs the old fire-and-forget where `file-end` alone "completed"
                // it). This closes the loop the runner had to fake above the
                // transport: the sender deterministically KNOWS it landed whole.
                Some("delivery-ack") => {
                    let holds = !use_code || conn.holds_code_authority(&pid).await;
                    let id = v["id"].as_str().unwrap_or_default();
                    let mut out = outgoing.lock().await;
                    let effect = admit_delivery_ack(use_code, holds, &mut out[..], id);
                    if effect == AnswerEffect::Ignored {
                        ui::debug(&format!(
                            "send: ignoring {} from {pid}: not the code's confirmed link",
                            v["type"].as_str().unwrap_or_default()
                        ));
                        continue;
                    }
                    answer_clock = Some(Instant::now());
                    owed.remove(id);
                    owed_progress.answered(Instant::now());
                    // Additive: a receiver that reports the name it stored the
                    // file under says so here; an older one omits it.
                    if let Some(stored) = v["stored"].as_str() {
                        crate::send_report::note_stored(id, stored);
                    }
                    if let AnswerEffect::Applied { index, was_settled } = effect {
                        let o = &out[index];
                        if !was_settled {
                            // #262: THIS is the instant the bytes are known to be
                            // on the far side, so this is the interval the
                            // throughput line is entitled to divide by. Printing
                            // it at `flush()` measured the send buffer filling.
                            // Name what LANDED: the receiver may store it under
                            // another name (shortened past its limit, stripped of
                            // a path, renamed on a collision), and "ok <name>"
                            // about a name that does not exist there was false.
                            let renamed = crate::send_report::delivered_as(
                                &o.name,
                                v["stored"].as_str(),
                            );
                            if let Some(t0) = o.stream_started {
                                ui::transfer_summary(
                                    &crate::send_report::summary_label(&o.name, renamed.as_deref()),
                                    o.stream_bytes,
                                    t0.elapsed().as_secs_f64(),
                                );
                            }
                            ui::say(&ui::paint(
                                ui::Tone::Dim,
                                &crate::send_report::delivered_line(&o.name, renamed.as_deref()),
                            ));
                            // gate 18: vanish here, with the delivery acked and
                            // nothing closed, as a peer that loses power does.
                            if crate::test_hooks::silent_after_delivery() {
                                crate::platform::stop_self();
                            }
                        }
                    }
                    // Keep the report current per file, so a send that fails
                    // later still reports (and records) what did land.
                    crate::send_report::record(&out);
                }
                _ => {}
            },
            Ev::TransferFailed { id, err } => {
                let local = source_failed.lock().ok().and_then(|mut m| m.remove(&id));
                if let Some(why) = local {
                    // The source stopped being readable. Tell the receiver to
                    // discard what it has (its partial can never be completed
                    // from this source), then end as a local problem: exit 2,
                    // never "lost the peer", never a resume that cannot work.
                    let (sid, offered) = outgoing
                        .lock()
                        .await
                        .iter()
                        .find(|o| o.id == id)
                        .map(|o| (o.sid, o.name.clone()))
                        .unwrap_or_default();
                    // A cancel names the file, so it goes only to a link that
                    // proved it is the target.
                    let cancel_ok = if room_send(
                        known_target.is_some(),
                        key_target.is_some(),
                        fleet_target,
                    ) {
                        true
                    } else {
                        conn.active.as_ref().is_some_and(|p| {
                            proven_on(&proven_send, p, conn.transport_epoch(p))
                                || conn.link_may_carry(p, use_code, known_target_pair.as_ref())
                        })
                    };
                    if cancel_ok {
                        if let Some(t) = conn.transport() {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                t.send_control(&crate::send_source::cancel_msg(&id, sid, &offered, &why)),
                            )
                            .await;
                            let _ = tokio::time::timeout(Duration::from_secs(2), t.flush()).await;
                        }
                    } else {
                        ui::debug(
                            "source unreadable: the active link has not proved it is the target; not naming the file",
                        );
                    }
                    ui::clear_sticky();
                    let _ = tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                    return Err(exit_codes::err(
                        ExitKind::Usage,
                        format!(
                            "{why}. The transfer was cancelled and the receiver told to discard \
                             its partial (a local file problem; re-running cannot help until the \
                             file is readable)"
                        ),
                    ));
                }
                let out = outgoing.lock().await;
                let name = out
                    .iter()
                    .find(|o| o.id == id)
                    .map(|o| o.name.as_str())
                    .unwrap_or("?");
                // DEBUG, resilience internal (transfer interrupted, will resume).
                ui::debug(&format!(
                    "{name}: interrupted ({err}), will resume on reconnect"
                ));
                drop(out);
                // The reconnect may already have happened. A daemon receiver
                // that was killed and restarted dials us again on its own, and
                // its new link can come up while the old one is still timing
                // out: that ChannelReady found the old link still active and
                // stayed idle, so when the old one then died nothing was left
                // to re-offer on, and its eventual file-accept was dropped
                // (`conn.transport()` is the dead active link). Measured in CI
                // (gate 14b at -vv, 3 of 3): a new QUIC link up within a second
                // of the restart, then 60 s stalls, a relay escalation, and the
                // sender still running at 120 s. When the active link is dead
                // and another live link to the same known device exists, that
                // link becomes the target and gets the full ChannelReady path
                // (offers with resume, a fresh delivery-ack wait).
                if let Some((_, secret)) = &known_target {
                    let channel = channel_of(secret);
                    let active_dead = conn
                        .active
                        .as_ref()
                        .and_then(|a| conn.transport_of(a))
                        .is_none_or(|t| Conn::transport_severed(t.as_ref()));
                    let successor = if active_dead {
                        conn.links
                            .iter()
                            .filter(|(pid, _)| conn.active.as_deref() != Some(pid.as_str()))
                            .find(|(_, l)| {
                                l.expected_secret
                                    .as_ref()
                                    .is_some_and(|(_, s)| channel_of(s) == channel)
                                    && l.transport.as_ref().is_some_and(|t| {
                                        !Conn::transport_severed(t.as_ref())
                                    })
                            })
                            .map(|(pid, l)| (pid.clone(), l.transport.clone()))
                    } else {
                        None
                    };
                    if let Some((next, Some(t))) = successor {
                        ui::debug(&format!(
                            "  {next} is a live link to the same device; resuming there"
                        ));
                        // Not active on the channel hash: its ChannelReady proves
                        // us, and the slot moves when the peer proves back.
                        let _ = tx.send(Ev::sourced_channel_ready(next, t));
                    }
                }
            }
            // P0 (GAP-1): the bytes-moved watchdog declared this transfer stalled.
            // Drive the least-disruptive correction ladder, preserving the on-disk
            // partial at every rung (C7 resume).
            Ev::TransferStalled(pid, idle_ms) => {
                if !conn.is_active(&pid) {
                    continue; // only the transfer-target peer's stall matters
                }
                // The daemon's link is not this process's to repair: the
                // ladder would re-dial a link it never dialed. A slow link
                // gets WARM_STALL_GRACE to move bytes again; then the top of
                // the loop drops it and the send builds its own.
                if warm_pid.as_deref() == Some(pid.as_str()) {
                    if warm_stall_since.is_none() {
                        ui::debug(&format!(
                            "  stall on the daemon's warm link: {idle_ms}ms with no data"
                        ));
                        warm_stall_since = Some(Instant::now());
                    }
                    continue;
                }
                // DEBUG, resilience internal (stall detection).
                ui::debug(&ui::paint(
                    ui::Tone::Warn,
                    &format!("  stall detected: {idle_ms}ms with no data, correcting"),
                ));
                match conn.correct_stall(&pid).await {
                    Rung::Resume => {
                        // Rung (a): re-issue every unfinished transfer with
                        // resume:true on the SAME transport. The receiver's
                        // file-accept carries its `.part` offset, so streaming
                        // continues from where it stalled (no restart-from-zero).
                        // If the link has no live transport, Resume is futile.
                        if conn.transport_of(&pid).is_none() {
                            ui::debug(&format!(
                                "  resume skipped: no live transport for {pid}, awaiting next repair cycle"
                            ));
                        } else if !(if room_send(
                            known_target.is_some(),
                            key_target.is_some(),
                            fleet_target,
                        ) {
                            true
                        } else if fleet_target {
                            fleet_proven_now(
                                fleet_target,
                                &fleet_sess,
                                &fleet_epoch,
                                &pid,
                                conn.transport_epoch(&pid),
                            )
                        } else {
                            proven_on(&proven_send, &pid, conn.transport_epoch(&pid))
                                || conn.link_may_carry(&pid, use_code, known_target_pair.as_ref())
                        })
                        {
                            ui::debug(&format!(
                                "  resume skipped: {pid} has not proved it is the target"
                            ));
                        } else if let Some(t) = conn.transport_of(&pid) {
                            let out = outgoing.lock().await;
                            for o in out.iter().filter(|o| o.accepted_once && !o.done) {
                                let offer = protocol::offer_msg(
                                    &o.id,
                                    o.sid,
                                    &o.name,
                                    o.size,
                                    o.head.as_deref(),
                                    o.full.as_deref(),
                                    true,
                                );
                                if t.send_control(&offer).await.is_ok() {
                                    owed.insert(o.id.clone());
                                }
                            }
                        }
                    }
                    // Rung (c): the transport was repaired in place inside
                    // correct_stall (fresh direct dial / ICE-restart). The new
                    // transport's ChannelReady re-offers the unfinished transfers
                    // (resume:true), nothing more to do here.
                    Rung::Repaired => {}
                    // Rung (d) P1: correct_stall re-established this transfer over
                    // the TURN relay (relay-only ICE), preserving the partial. The
                    // fresh relay link's ChannelReady re-offers the unfinished
                    // transfers (resume:true) and prints the route, nothing more
                    // to do here.
                    Rung::Relayed => {}
                    // Direct rungs spent AND relay forbidden (--no-relay) or relay
                    // itself stalled: the ladder failed CLEANLY (a kept partial, the
                    // clear cause already shown in correct_stall). PROMPTLY end the
                    // send rather than letting the frozen transfer hang to a timeout,
                    // the hard direct-only promise is "fail clean, fast", never a
                    // hang. The receiver kept its `.part`, so re-running resumes.
                    Rung::Exhausted => {
                        // The hard direct-only promise is "fail clean AND FAST", never
                        // a hang. A signaling socket wedged by the same frozen path can
                        // make `disconnect()` itself block, so BOUND it: a 2s cap keeps
                        // the exit prompt (we're tearing down anyway; the OS reaps the
                        // socket). This only affects the already-failing path, it can
                        // never delay or alter a successful send.
                        let _ =
                            tokio::time::timeout(Duration::from_secs(2), sio.disconnect()).await;
                        if relay_forbidden() {
                            bail!(
                                "couldn't establish a direct path and relay is disabled (--no-relay), partial kept; re-run to resume, or drop --no-relay"
                            );
                        }
                        bail!(
                            "transfer stalled and no usable path remains, partial kept; re-run to resume"
                        );
                    }
                }
            }
            // Ctrl-C while only the remember answer is awaited: every file is
            // delivered, so stop waiting and finish (the remember is undone).
            Ev::Interrupted if remember_wait_since.is_some() => {
                remember_wait_since = Some(Instant::now() - REMEMBER_ANSWER_WAIT);
            }
            Ev::Interrupted => {
                // Only a transfer that started can have left a partial there.
                let started_any = {
                    let out = outgoing.lock().await;
                    crate::send_report::record(&out);
                    out.iter().any(|o| o.accepted_once || o.sent)
                };
                ui::say(&format!(
                    "  {} {}",
                    ui::paint(ui::Tone::Warn, "!"),
                    if started_any {
                        "interrupted, the receiver keeps its partial; re-run the same command to resume"
                    } else {
                        "interrupted before any file was sent; nothing reached the receiver"
                    }
                ));
                let _ = sio.disconnect().await;
                crate::exit_codes::interrupted_exit(130);
            }
            Ev::Stuck(pid, generation) => {
                // Bug 5: if we keep getting stuck BEFORE a channel ever came up,
                // surface the single-host mDNS hint once.
                if !established {
                    stuck_while_connecting += 1;
                    if stuck_while_connecting >= 2 {
                        maybe_hint_local_wedge(&mut wedge_hint_shown);
                    }
                }
                if conn
                    .on_stuck(&pid, generation, "stuck while connecting")
                    .await?
                {
                    bail!(ladder_exhausted(established, link_down_since, use_code && known_target.is_none()));
                }
            }
            Ev::RetryLink(pid, generation) => {
                if conn.on_retry_due(&pid, generation).await? {
                    bail!(ladder_exhausted(established, link_down_since, use_code && known_target.is_none()));
                }
            }
            Ev::GraceExpired(pid, generation) => {
                if conn.on_stuck(&pid, generation, "lost").await? {
                    bail!(ladder_exhausted(established, link_down_since, use_code && known_target.is_none()));
                }
            }
            Ev::PcState(pid, s) => conn.on_pc_state(&pid, &s).await,
            Ev::PeerLeft(v) => {
                if let Some(p) = v["id"].as_str() {
                    fleet_sess.forget(p);
                    fleet_epoch.remove(p);
                    proven_send.remove(p);
                }
                let gone = v["id"]
                    .as_str()
                    .and_then(|p| conn.link(p))
                    .map(|l| l.name.clone());
                if conn.on_peer_left(&v) {
                    let all_done = outgoing.lock().await.iter().all(|o| o.done);
                    if !all_done {
                        // The window `on_peer_left` just opened is the one the
                        // loop enforces; REJOIN_WINDOW (120 s) was printed while
                        // the unannounced wait was 45 s. And a plain sentence,
                        // not a roster entry: with no name the entry read as an
                        // empty name ("the other device  disconnected").
                        let secs = conn.rejoin.rejoin_window.as_secs();
                        let by_code = use_code && known_target.is_none();
                        ui::say(&ui::paint(
                            ui::Tone::Dim,
                            &crate::send_liveness::disconnect_line(gone.as_deref(), secs, by_code),
                        ));
                    }
                }
            }
            Ev::SignalingDown(reason, closed) => {
                if redial.on_close(closed, sio.id(), Instant::now()) {
                    ui::debug(&format!("send: signaling closed ({reason}); re-dialing the server"));
                }
            }
            _ => {}
        }
        // P4 (silent-data-loss fix): every transfer's BYTES have left this side
        // (`sent`), but a transfer is only truly `done` once the receiver returns a
        // whole-file-verified `delivery-ack`. Drain the wire first, then WAIT for
        // the ack, bounded by `ack_wait`. If the window elapses with no ack we do
        // NOT declare success (the old bug): we decide via decide_ack_fallback,
        // re-probe ONCE (re-send file-end to prompt a possibly-lost ack), and if
        // the ack still never lands we FAIL the send below (nonzero, partial kept
        // resumable). Only the real `delivery-ack` handler may set `o.done`.
        {
            let all_sent;
            let all_acked;
            let mut do_flush = false;
            let mut do_reprobe = false;
            let mut give_up = false;
            {
                let out = outgoing.lock().await;
                all_sent = !out.is_empty() && out.iter().all(|o| o.sent);
                all_acked = !out.is_empty() && out.iter().all(|o| o.done);
                if all_sent && !all_acked {
                    if sent_all_at.is_none() {
                        sent_all_at = Some(Instant::now());
                        do_flush = true;
                    }
                    let window_elapsed = sent_all_at
                        .map(|t| t.elapsed() >= ack_wait)
                        .unwrap_or(false);
                    let reprobe_elapsed = reprobed_at
                        .map(|t| t.elapsed() >= ack_reprobe)
                        .unwrap_or(false);
                    // Only act once a window has elapsed: the first ack_wait, or
                    // (after a re-probe) the shorter ack_reprobe window.
                    // Not while a rejoin window is open: the receiver left and may
                    // come back (a restarted daemon, a reconnecting receiver),
                    // and the window has its own bounded, honest ending. Giving
                    // up on the ack first is what ended a send ~15 s into a
                    // "waiting up to 120s", and what made a send ignore a
                    // replacement daemon that was up 4 s after the kill.
                    let rejoin_open = conn.rejoin.waiting_rejoin.is_some();
                    if !rejoin_open
                        && ((!ack_reprobed && window_elapsed) || (ack_reprobed && reprobe_elapsed))
                    {
                        // A live transport attached is the "link alive" signal
                        // (mirrors the browser's data-channel-open check). A
                        // black-hole that QUIC hasn't noticed still reports a
                        // transport, so the re-probe path is what catches it.
                        let link_alive = conn.transport().is_some();
                        match protocol::decide_ack_fallback(link_alive, ack_reprobed) {
                            protocol::AckFallback::Reprobe => do_reprobe = true,
                            protocol::AckFallback::FailUnconfirmed => give_up = true,
                        }
                    }
                }
            }
            if do_flush {
                // Flush (NOT drain_finish) on first reaching the all-sent point:
                // push the wire so the receiver can finish + verify + ack. We do
                // NOT call drain_finish here because on direct-QUIC that ends the
                // send half (`finish()`), which would block a corrupt-case
                // RE-FETCH that needs to stream more bytes. The final exit block
                // does the authoritative drain_finish once the ack lands (no more
                // re-fetch possible by then). On a DataChannel both are just
                // flush(); on QUIC this keeps the stream open for a resume.
                if let Some(t) = conn.transport() {
                    let _ = bounded_flush(&t, warm_rides(&conn, warm_pid.as_deref())).await;
                }
            }
            if do_reprobe {
                // The ack may have been lost on a still-alive link. Re-send file-end
                // for every unacked transfer to prompt the receiver to re-ack, then
                // wait one more (shorter) window. Never completes anything.
                ack_reprobed = true;
                reprobed_at = Some(Instant::now());
                let pending: Vec<(String, u32, String)> = {
                    let out = outgoing.lock().await;
                    out.iter()
                        .filter(|o| !o.done)
                        .map(|o| (o.id.clone(), o.sid, o.name.clone()))
                        .collect()
                };
                if let Some(t) = conn.transport() {
                    for (id, sid, name) in &pending {
                        ui::debug(&format!(
                            "  {name}: no delivery-ack yet, re-probing (re-sending file-end)"
                        ));
                        let _ = t.send_control(&protocol::end_msg(id, *sid)).await;
                    }
                    let _ = bounded_flush(&t, warm_rides(&conn, warm_pid.as_deref())).await;
                }
            }
            if give_up {
                // No delivery-ack after the window + re-probe (or the link is gone).
                // Do NOT claim success: the receiver may have gotten nothing. Fail
                // honestly. The on-disk source is untouched and the outgoing entry
                // is preserved for resume; a fresh `send`/reconnect re-offers it.
                let (names, confirmed): (Vec<String>, usize) = {
                    let out = outgoing.lock().await;
                    (
                        out.iter()
                            .filter(|o| !o.done)
                            .map(|o| o.name.clone())
                            .collect(),
                        out.iter().filter(|o| o.done && !o.declined).count(),
                    )
                };
                for name in &names {
                    ui::critical(&ui::paint(
                        ui::Tone::Warn,
                        &format!(
                            "  {name}: delivery not confirmed (no whole-file delivery-ack), the receiver may have gotten nothing; NOT marking complete"
                        ),
                    ));
                }
                let _ = sio.disconnect().await;
                // No whole-file ack came back. With NOTHING confirmed this is the
                // receiver gone or not answering (exit 6, unreachable): exit 8
                // means "some moved, some did not", which a single unconfirmed
                // file is not. Some confirmed and some not is that partial (8).
                // The source is untouched either way.
                let kind = crate::send_source::unconfirmed_kind(confirmed, names.len().max(1));
                let msg = if kind == ExitKind::Partial {
                    format!(
                        "delivery not confirmed: {confirmed} file(s) confirmed, {} sent but never delivery-acked by the receiver (treating those as not delivered)",
                        names.len().max(1)
                    )
                } else {
                    format!(
                        "delivery not confirmed: the receiver is unreachable or stopped answering, and acknowledged none of the {} file(s) sent; nothing is confirmed delivered",
                        names.len().max(1)
                    )
                };
                return Err(exit_codes::err(kind, msg));
            }
        }
        // Exit when every transfer reached a terminal state (`done` = acked, or the
        // bounded-fallback / un-hashable cases above).
        {
            let out = outgoing.lock().await;
            if !out.is_empty() && out.iter().all(|o| o.done) {
                // A remember is kept only with the receiver's answer: wait for
                // it, bounded, before finishing (an unanswered one is undone).
                let first_wait = remember_wait_since.is_none();
                if remember_answer_pending(remember_offer.is_some(), remember_acked, &mut remember_wait_since, Instant::now()) {
                    if first_wait {
                        ui::say(&ui::paint(
                            ui::Tone::Dim,
                            &format!(
                                "  waiting up to {}s for the receiver to answer the offer to remember it (Ctrl-C stops waiting; nothing is kept without an answer)",
                                REMEMBER_ANSWER_WAIT.as_secs()
                            ),
                        ));
                    }
                    continue;
                }
                if let Some(t) = conn.transport() {
                    // Surface a drain failure rather than silently reporting
                    // "done" on a partial transfer.
                    if let Err(e) = exit_drain(&out, &t).await {
                        // CRITICAL, a possibly-incomplete delivery; must-see even under -q.
                        ui::critical(&ui::paint(
                            ui::Tone::Warn,
                            &format!("warning: transfer may be incomplete, {e}"),
                        ));
                    }
                }
                for o in out.iter().filter(|o| o.temp) {
                    let _ = std::fs::remove_file(&o.path);
                }
                let completed = out.iter().filter(|o| o.done && !o.declined).count();
                let declined = out.iter().filter(|o| o.declined).count();
                crate::send_report::record(&out);
                match send_outcome(completed, declined) {
                    SendOutcome::Complete { .. } => ui::say("done."),
                    SendOutcome::Declined {
                        completed: 0,
                        declined,
                    } => {
                        ui::say(&format!("no files delivered ({declined} declined)."));
                    }
                    SendOutcome::Declined {
                        completed,
                        declined,
                    } => {
                        ui::say(&format!(
                            "partial: {completed} delivered, {declined} declined."
                        ));
                    }
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = sio.disconnect().await;
                if !refused.is_empty() {
                    ui::critical(&format!(
                        "send failed: the receiver refused {} file(s):\n  {}",
                        refused.len(),
                        refused.join("\n  ")
                    ));
                    // Said above; the receiver refused it, so exit as denied,
                    // carrying the sentences for a --json result.
                    return Err(exit_codes::reported_because(
                        ExitKind::Denied,
                        format!("the receiver refused {}", refused.join("; ")),
                    ));
                }
                match send_outcome(completed, declined) {
                    SendOutcome::Complete { .. } => return Ok(()),
                    SendOutcome::Declined {
                        completed,
                        declined,
                    } => {
                        return Err(crate::send_report::incomplete(completed, declined));
                    }
                }
            }
        }
    }
}

/// The sender's final teardown drain, run once every transfer reached a
/// terminal state and just before the process exits.
///
/// Block until the peer has acked every byte before we exit: a torn-down QUIC
/// connection drops un-acked send-buffer bytes and truncates the last file.
///
/// Except when the receiver has already confirmed everything: a whole-file
/// verified `delivery-ack` for every file it accepted means every byte that
/// matters is on the far side, so a transport whose drain only waits for its
/// own ack of the tail (WebRTC's SCTP SACK, about 1 s late cross-network) is
/// not waited on. A file done without that ack (no digest, so size-only) still
/// drains, as does an empty send.
async fn exit_drain(out: &[Outgoing], t: &Arc<dyn Transport>) -> Result<()> {
    if receiver_confirmed_all(out) && !t.drain_after_delivery_ack() {
        return Ok(());
    }
    t.drain_finish().await
}

/// Did the receiver itself confirm every file: a digest-verified delivery-ack,
/// or its refusal (it answered, and nothing of that file is owed)? A file with
/// no `full` digest is `acked` on send without the receiver saying anything,
/// so it never counts.
fn receiver_confirmed_all(out: &[Outgoing]) -> bool {
    !out.is_empty()
        && out
            .iter()
            .all(|o| o.declined || (o.acked && o.full.is_some()))
}

/// How long an offer may go unanswered before the send fails. Long enough for
/// any receiver that is working; a person deciding stops the clock entirely.
const SEND_ANSWER_WAIT: Duration = Duration::from_secs(60);
/// How long the daemon's warm link may move no bytes mid-transfer before the
/// send drops it and builds its own link. Longer than the stall threshold a
/// link this process owns gets (it repairs those in place), shorter than the
/// QUIC idle timeout that would end a dead one anyway.
const WARM_STALL_GRACE: Duration = Duration::from_secs(15);
/// After the daemon's warm link died mid-send, how long the send keeps asking
/// the daemon for its repaired link before it builds its own. The daemon (and
/// the device, which repairs from its end too) rebuilds that link anyway; a
/// second build from this process raced it, and on a lossy path neither won
/// (chaos replay of send-stuck-reconnecting-after-heal).
const WARM_RETRY_WINDOW: Duration = Duration::from_secs(30);
/// How long the send loop waits on a flush of the daemon's warm link. That
/// flush answers only once the daemon has put every earlier frame on its link,
/// and a daemon writing into a link that takes nothing never answers it: the
/// loop then stopped running its own clocks (no heartbeat, no down clock, no
/// answer bound). Nothing waits on it for correctness: the receiver's
/// whole-file `delivery-ack` decides what is done.
const WARM_FLUSH_BOUND: Duration = Duration::from_secs(5);

/// May files be offered on this link yet? ONE decision, used at the point of
/// use so no state transition (adoption, a reconnect, a channel match) can
/// stand in for proof. `link_may_carry` covers transports that authenticated
/// themselves (a direct link is keyed by the pair secret, a LAN link carries
/// its reservation) or a link whose identity is proven; `proven` is a passing
/// pair-proof or a key-possession answer received on THIS link; `fleet_proven`
/// is a verified fleet hello. A roster channel hash is a dial hint and appears
/// nowhere in this input.
pub(crate) fn may_offer_on(link_may_carry: bool, proven: bool) -> bool {
    link_may_carry || proven
}

/// A send that names no device: the room is the rendezvous the user chose, so
/// the device-target proof gate does not apply (the offer goes to whoever
/// joined the room, as it always did).
pub(crate) fn room_send(known_target: bool, key_target: bool, fleet: bool) -> bool {
    !known_target && !key_target && !fleet
}

/// Is this pid a fleet sibling that proved on THIS exact transport? The shared
/// rendezvous secret is not an identity; only the fleet hello is, and it is
/// bound to the link it was proved on.
pub(crate) fn fleet_proven_now(
    fleet_target: bool,
    sess: &fleet_session::FleetSession,
    proved_epoch: &HashMap<String, (u32, u64)>,
    pid: &str,
    current: Option<(u32, u64)>,
) -> bool {
    fleet_target && sess.proved(pid) && current.is_some() && proved_epoch.get(pid).copied() == current
}

/// Did THIS link generation prove? A replacement link under the same pid has a
/// new generation, so it inherits nothing.
pub(crate) fn proven_on(
    proven: &HashMap<String, (u32, u64)>,
    pid: &str,
    epoch: Option<(u32, u64)>,
) -> bool {
    epoch.is_some() && proven.get(pid).copied() == epoch
}

/// Whether the active link is the daemon's warm link.
fn warm_rides(conn: &Conn, warm_pid: Option<&str>) -> bool {
    warm_pid.is_some_and(|w| conn.is_active(w))
}

/// The send loop's flush: bounded on the daemon's warm link (see
/// `WARM_FLUSH_BOUND`), as it was everywhere else.
async fn bounded_flush(t: &Arc<dyn Transport>, warm: bool) -> Result<()> {
    if !warm {
        return t.flush().await;
    }
    match tokio::time::timeout(WARM_FLUSH_BOUND, t.flush()).await {
        Ok(r) => r,
        Err(_) => Err(anyhow::anyhow!(
            "the daemon did not finish flushing its warm link in {}s",
            WARM_FLUSH_BOUND.as_secs()
        )),
    }
}

/// Event wait while a code ceremony is in flight (see the send loop).
const CEREMONY_TICK: Duration = Duration::from_millis(100);

/// The connect span of one `send` to a known device. A send that returns
/// before its channel opened (offline, timed out, refused) records `fail`
/// when this drops, so `doctor`'s history counts it.
struct SendSpan(Option<crate::diag::Attempt>);

impl Drop for SendSpan {
    fn drop(&mut self) {
        if let Some(a) = self.0.as_mut().filter(|a| !a.finished()) {
            a.fail("send ended before a channel to the device opened");
        }
    }
}

/// Whether the receiver owes this send the taking of bytes: a file it
/// accepted whose bytes have not all left (send_liveness::OwedProgress). Pure.
fn streaming_owed(out: &[Outgoing]) -> bool {
    out.iter().any(|o| o.accepted_once && !o.sent && !o.done && !o.declined)
}

/// Whether the receiver owes this send an answer: an offer (first or resume)
/// it has not answered (`offered`, pruned here of files that finished), or the
/// delivery-ack for a file whose bytes have all left. While one is owed, a
/// link that came back after an outage is not the receiver back
/// (send_liveness::DownClock::observe_owed). Pure.
fn answer_owed(out: &[Outgoing], offered: &mut std::collections::HashSet<String>) -> bool {
    let open = |o: &Outgoing| !o.done && !o.declined;
    offered.retain(|id| out.iter().any(|o| o.id == *id && open(o)));
    !offered.is_empty() || out.iter().any(|o| o.sent && open(o))
}

/// The device name to ask the local daemon for a link to, when `to` names a
/// device it may hold one to: a paired device (its stored name) or a fleet
/// sibling. Both ride the daemon's link the same way (#930).
fn daemon_link_name(to: &str, pairing: Option<(String, String)>, fleet_indexed: impl Fn(&str) -> bool) -> Option<String> {
    pairing
        .map(|(n, _)| n)
        .or_else(|| fleet_indexed(to).then(|| to.to_string()))
}

/// May this target be reached only over the daemon's link? A join-key member
/// always; an owner device this device met only when there is no fleet secret
/// and indexed record to dial it cold. Pure.
fn daemon_link_only(key_member_only: bool, unpaired_owner_device: bool, fleet_dialable: bool) -> bool {
    key_member_only || (unpaired_owner_device && !fleet_dialable)
}

/// [`daemon_link_only`] over the local stores for a target address. Pure over
/// what the stores answer now.
fn daemon_link_only_target(name: &str) -> bool {
    daemon_link_only(
        crate::device_names::is_key_member_only(name),
        crate::device_names::is_unpaired_owner_device(name),
        fleet_indexed_name(name) && fleet::rv().is_some(),
    )
}

/// Does a fleet-indexed target get refused here for want of a daemon? Only a
/// fleet device with a cold fleet path needs one; a member reached over the
/// daemon's link has its own member refusal below. Pure.
fn cold_fleet_refusal(fleet_indexed: bool, daemon_link_only: bool, fleet_path_available: bool) -> bool {
    fleet_indexed && !daemon_link_only && !fleet_path_available
}

/// May this send broker a private rendezvous for the target? Only a fleet
/// target with a cold path; a daemon-link-only member rides the daemon's held
/// link and has no cold dial to broker. Pure.
fn brokers_rendezvous(fleet_indexed: bool, daemon_link_only: bool) -> bool {
    fleet_indexed && !daemon_link_only
}

#[cfg(test)]
mod answer_owed_tests {
    use super::{answer_owed, Outgoing};
    use std::collections::HashSet;

    fn file(id: &str) -> Outgoing {
        Outgoing {
            id: id.into(),
            sid: 1,
            name: format!("{id}.bin"),
            size: 4,
            head: None,
            full: Some("digest".into()),
            path: std::path::PathBuf::from(id),
            temp: false,
            accepted_once: true,
            sent: false,
            acked: false,
            declined: false,
            done: false,
            stream_started: None,
            stream_bytes: 0,
        }
    }

    /// The 2026-11-28 replays: a re-offer the receiver never answered, then
    /// (once that was counted) the delivery-ack for a resumed file whose bytes
    /// all left. Each is owed; an answered, streaming file is not; a finished
    /// or refused one drops out.
    #[test]
    fn an_unanswered_offer_and_an_unacked_sent_file_are_owed() {
        let mut offered = HashSet::new();
        let mut out = vec![file("a")];
        assert!(!answer_owed(&out, &mut offered), "nothing offered yet");
        offered.insert("a".to_string());
        assert!(answer_owed(&out, &mut offered), "the re-offer is unanswered");
        offered.remove("a");
        assert!(!answer_owed(&out, &mut offered), "accepted and streaming");
        out[0].sent = true;
        assert!(answer_owed(&out, &mut offered), "all bytes left, the delivery-ack is owed");
        out[0].done = true;
        assert!(!answer_owed(&out, &mut offered), "delivered");
        let mut out = vec![file("b")];
        offered.insert("b".to_string());
        out[0].declined = true;
        assert!(!answer_owed(&out, &mut offered), "refused");
        assert!(offered.is_empty(), "a finished file is pruned");
    }
}

#[cfg(test)]
mod exit_drain_tests {
    use super::{exit_drain, Outgoing, Transport};
    use serde_json::Value;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// A link whose tail never drains: the peer's transport-level ack of the
    /// last bytes is late (the WebRTC SCTP SACK the D harness measured at ~1 s),
    /// or never comes. Counts how often the exit drain was entered.
    struct SlowTail {
        drains: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Transport for SlowTail {
        async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn drain_finish(&self) -> anyhow::Result<()> {
            self.drains.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn slow_tail() -> (Arc<dyn Transport>, Arc<AtomicUsize>) {
        let drains = Arc::new(AtomicUsize::new(0));
        (Arc::new(SlowTail { drains: drains.clone() }), drains)
    }

    fn file(name: &str, full: Option<&str>) -> Outgoing {
        Outgoing {
            id: format!("id-{name}"),
            sid: 1,
            name: name.into(),
            size: 4,
            head: None,
            full: full.map(str::to_string),
            path: std::path::PathBuf::from(name),
            temp: false,
            accepted_once: true,
            sent: true,
            acked: false,
            declined: false,
            done: false,
            stream_started: None,
            stream_bytes: 4,
        }
    }

    /// The receiver's whole-file-verified delivery-ack (what the event loop's
    /// `delivery-ack` arm records).
    fn delivered(name: &str) -> Outgoing {
        let mut o = file(name, Some("digest"));
        o.acked = true;
        o.done = true;
        o
    }

    async fn finishes_within(out: &[Outgoing], t: &Arc<dyn Transport>, wall: Duration) -> bool {
        tokio::time::timeout(wall, exit_drain(out, t)).await.is_ok()
    }

    /// Every file came back delivery-acked: the receiver hashed every byte and
    /// matched the digest, so nothing a transport-level ack could add is owed.
    /// The sender exits on the ack, not ~1 s later on the WebRTC tail drain.
    #[tokio::test]
    async fn a_delivery_acked_send_does_not_wait_for_the_link_tail() {
        let (t, _) = slow_tail();
        let out = vec![delivered("a.bin"), delivered("b.bin")];
        assert!(
            finishes_within(&out, &t, Duration::from_millis(500)).await,
            "every file was delivery-acked, yet the exit waited on the transport drain"
        );
    }

    /// A file with no whole-file digest completes on send (the size-only path)
    /// without the receiver confirming anything: its bytes are only safe once
    /// the link has drained, so the exit still waits for that.
    #[tokio::test]
    async fn a_file_done_without_a_delivery_ack_still_drains() {
        let (t, drains) = slow_tail();
        let mut size_only = file("c.bin", None);
        size_only.acked = true;
        size_only.done = true;
        let out = vec![delivered("a.bin"), size_only];
        assert!(
            !finishes_within(&out, &t, Duration::from_millis(300)).await,
            "a file the receiver never confirmed must not skip the drain"
        );
        assert_eq!(drains.load(Ordering::SeqCst), 1);
    }

    /// A link whose drain is also the receiver's clean end of stream (direct
    /// QUIC) still drains after a full set of delivery-acks.
    #[tokio::test]
    async fn a_link_that_needs_its_drain_keeps_it_after_the_ack() {
        struct EndsStream(SlowTail);
        #[async_trait::async_trait]
        impl Transport for EndsStream {
            async fn send_control(&self, m: &Value) -> anyhow::Result<()> {
                self.0.send_control(m).await
            }
            async fn send_frame(&self, sid: u32, off: u64, p: &[u8]) -> anyhow::Result<()> {
                self.0.send_frame(sid, off, p).await
            }
            async fn flush(&self) -> anyhow::Result<()> {
                self.0.flush().await
            }
            async fn drain_finish(&self) -> anyhow::Result<()> {
                self.0.drain_finish().await
            }
            fn drain_after_delivery_ack(&self) -> bool {
                true
            }
            fn max_payload(&self) -> usize {
                self.0.max_payload()
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }
        let drains = Arc::new(AtomicUsize::new(0));
        let t: Arc<dyn Transport> = Arc::new(EndsStream(SlowTail { drains: drains.clone() }));
        let out = vec![delivered("a.bin")];
        assert!(!finishes_within(&out, &t, Duration::from_millis(300)).await);
        assert_eq!(drains.load(Ordering::SeqCst), 1);
    }

    /// A refusal is the receiver answering: with every other file
    /// delivery-acked there is nothing left to wait for.
    #[tokio::test]
    async fn a_declined_file_counts_as_answered() {
        let (t, _) = slow_tail();
        let mut no = file("d.bin", Some("digest"));
        no.declined = true;
        no.done = true;
        let out = vec![delivered("a.bin"), no];
        assert!(finishes_within(&out, &t, Duration::from_millis(500)).await);
    }

    /// Nothing to confirm is never "everything confirmed".
    #[tokio::test]
    async fn an_empty_send_still_drains() {
        let (t, drains) = slow_tail();
        assert!(!finishes_within(&[], &t, Duration::from_millis(300)).await);
        assert_eq!(drains.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod daemon_link_name_tests {
    use super::{brokers_rendezvous, cold_fleet_refusal, daemon_link_name, daemon_link_only};

    /// A fleet sibling, which holds no pair secret, is a device the daemon
    /// may hold a link to, exactly like a paired one (#930). Before, a fleet
    /// sibling never asked and met its peer on the server.
    #[test]
    fn paired_devices_and_fleet_siblings_both_ask_the_daemon() {
        let laptop = Some(("Laptop".to_string(), "ab".repeat(32)));
        let fleet = |n: &str| n.eq_ignore_ascii_case("charlie");
        assert_eq!(daemon_link_name("laptop", laptop.clone(), fleet).as_deref(), Some("Laptop"), "the stored name");
        assert_eq!(daemon_link_name("charlie", None, fleet).as_deref(), Some("charlie"));
        assert_eq!(daemon_link_name("stranger", None, fleet), None);
    }

    /// A member reached only over the daemon's link is the send's whole path:
    /// a join-key member always, and an owner device this device met when it
    /// has no fleet secret and indexed record to dial cold. A fleet-dialable
    /// owner device keeps the fleet path.
    #[test]
    fn a_member_without_a_cold_route_is_reached_over_the_daemon_link() {
        assert!(daemon_link_only(true, false, true), "a join-key member");
        assert!(daemon_link_only(false, true, false), "an owner device with no fleet secret");
        assert!(!daemon_link_only(false, true, true), "a fleet-dialable owner device");
        assert!(!daemon_link_only(false, false, false));
    }

    /// A member that rides the daemon's held link is never refused as a fleet
    /// device without a daemon, and never brokers a cold rendezvous; a fleet
    /// device with a cold path is refused without one and brokers with one.
    #[test]
    fn a_member_that_rides_the_daemon_link_is_not_a_cold_fleet_target() {
        assert!(!cold_fleet_refusal(true, true, false), "a daemon-link-only member has its own refusal");
        assert!(cold_fleet_refusal(true, false, false), "a cold fleet target needs the daemon");
        assert!(!cold_fleet_refusal(true, false, true), "a cold fleet target with a daemon works");
        assert!(!cold_fleet_refusal(false, false, false), "not fleet-indexed");
        assert!(!brokers_rendezvous(true, true), "a daemon-link-only member never brokers");
        assert!(brokers_rendezvous(true, false), "a cold fleet target brokers");
        assert!(!brokers_rendezvous(false, false), "a paired target does not broker");
    }
}

/// The sender's `--remember` capture asks the link's code authority itself:
/// the receiver's key proof is checked by `check_remember_expose` with
/// `Conn::holds_code_authority` for that very link (the pure check is tested
/// in filament-peerloop's recv::identity).
#[cfg(test)]
mod remember_capture_pin {
    #[test]
    fn the_remember_proof_is_checked_with_the_links_code_authority() {
        let src = tunlion_source_scan::source!("send_cmd.rs");
        let src: String = src.split("mod remember_capture_pin").next().unwrap().split_whitespace().collect();
        let start = src.find("Some(\"identity-expose\")ifremember_nonce").expect("the remember arm");
        let arm = &src[start..];
        let arm = &arm[..arm.find("Some(\"identity-expose\"|\"identity-unavailable\")").expect("the next arm")];
        assert!(
            arm.contains("check_remember_expose(conn.holds_code_authority(&pid).await,"),
            "the remember arm must pass this link's code authority to the check"
        );
        assert!(!arm.contains("check_expose("), "the remember arm checks only through check_remember_expose");
    }
}

/// The gate's contract, as a matrix. The first row is the 2026-12-07 incident:
/// only the roster channel matched, nothing was proved, so no offer may leave.
/// Revert arm: let the ready arm offer on `is_active` alone (true when adoption
/// claimed the slot); the first row then fails.
#[cfg(test)]
mod offer_gate_tests {
    use super::may_offer_on;

    #[test]
    fn nothing_is_offered_on_a_channel_match_that_never_proved() {
        assert!(!may_offer_on(false, false), "a channel match alone must offer nothing");
        assert!(may_offer_on(false, true), "a passing pair-proof may offer");
        assert!(may_offer_on(true, false), "a direct or LAN link authenticates itself");
        // A direct link and a proof together are still fine.
        assert!(may_offer_on(true, true));
    }
}

/// The fleet gate's contract: a shared rendezvous secret is never an identity,
/// and a proof only counts on the transport epoch it was made on.
#[cfg(test)]
mod fleet_gate_tests {
    use super::fleet_proven_now;
    use std::collections::HashMap;

    #[test]
    fn a_fleet_transfer_needs_a_proof_and_that_proofs_epoch() {
        let sess = crate::fleet_session::FleetSession::new(None);
        let mut epochs = HashMap::new();
        epochs.insert("p".to_string(), (1u32, 2u64));
        // Unproven: never.
        assert!(!fleet_proven_now(true, &sess, &epochs, "p", Some((1, 2))));
        // Not a fleet target: the fleet rule never grants.
        assert!(!fleet_proven_now(false, &sess, &epochs, "p", Some((1, 2))));
        // No current transport: never.
        assert!(!fleet_proven_now(true, &sess, &epochs, "p", None));
    }
}
