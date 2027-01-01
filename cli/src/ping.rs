// `tunlion reach <peer>`: show the live link to a known device, including route, RTT, and
// whether ssh/pty will be instant. Mirrors `tailscale ping` and elevates it with
// two things Tailscale has no concept of: WARM vs COLD (is a link already held by
// the local `up` daemon, so ssh/pty is instant?) and VERIFIED identity (paired +
// proof-verified, not merely reachable). A warm direct link reports quinn's RTT
// and the real remote IP:port; with no live link it reports the cold establish
// cost (what ssh/pty would actually pay) instead of a fake latency.
//
// Every probe renders through one shape, `probe_line`: `pong via <where> <n> ms`.
// `reach` prints it once; `reach --until-direct` prints it once a second until the
// daemon's link to the peer is no longer relayed.
//
// Color is restrained: one accent (Brand mint = warm), amber only for the relay
// caveat, green for a good pong, red for unreachable, dim for metadata.

use crate::exit_codes::{self, ExitKind};
use crate::ui::{self, Tone};
use crate::device_names::DeviceAddr;
use anyhow::{bail, Result};
use serde_json::{json, Value};

/// What ONE probe observed. Every field is read off the link the daemon holds
/// (quinn's RTT and 5-tuple, the link's own route label, the selected ICE pair),
/// never inferred: `relayed` in particular is the link's state, so a direct line
/// can never be reported for a path that is actually turning through a relay.
#[derive(Debug, Clone, PartialEq)]
pub enum Probe {
    /// A link the local `up` daemon already holds.
    Warm {
        relayed: bool,
        route: String,
        addr: Option<String>,
        rtt_ms: Option<u64>,
    },
    /// No held link. `--until-direct` watches the daemon's state and never
    /// establishes a link of its own, so this is what a miss looks like.
    NoLink,
}

impl Probe {
    /// Did this probe see a live path with no relay in it?
    pub fn is_direct(&self) -> bool {
        matches!(self, Probe::Warm { relayed: false, .. })
    }
}

/// The one-line result shape, uncoloured. `reach` and `reach --until-direct`
/// both render through this, so the two read identically and one unit test
/// covers both.
pub fn probe_line(p: &Probe) -> String {
    match p {
        Probe::Warm {
            relayed,
            route,
            addr,
            rtt_ms,
        } => {
            let route = filament_peerloop::route_kind::RouteKind::reach_words(route);
            let via = match (relayed, addr) {
                (true, Some(a)) => format!("relay({a})"),
                (true, None) => "relay".to_string(),
                (false, Some(a)) => format!("{a} ({route})"),
                (false, None) => route,
            };
            match rtt_ms {
                Some(ms) => format!("pong via {via} {ms} ms"),
                None => format!("pong via {via}"),
            }
        }
        Probe::NoLink => "no warm link to this peer".to_string(),
    }
}

/// Tone for a probe line: green for a direct pong, amber for a relayed one,
/// red when nothing answered.
fn probe_tone(p: &Probe) -> Tone {
    match p {
        Probe::Warm { relayed: false, .. } => Tone::Ok,
        Probe::Warm { relayed: true, .. } => Tone::Warn,
        Probe::NoLink => Tone::Err,
    }
}

/// Read a warm daemon reply into a `Probe`. `relayed` is the link's own state
/// (its route label, or the ICE pair's relayed flag), not a guess from the
/// address.
fn probe_from_warm(v: &Value) -> Probe {
    let r = filament_peerloop::daemon_ctl::warm_reach(v);
    Probe::Warm {
        relayed: r.relayed,
        route: r.route,
        addr: r.addr,
        rtt_ms: r.rtt_ms,
    }
}

/// The per-probe `--json` envelope for this verb: one object per probe, so a
/// script watching `--until-direct` reads a line per second and the exit code.
fn probe_envelope(p: &Probe) -> Value {
    let (ok, route, direct, rtt, addr) = match p {
        Probe::Warm { relayed, route, addr, rtt_ms } => {
            (true, json!(route), !*relayed, json!(rtt_ms), json!(addr))
        }
        Probe::NoLink => (false, Value::Null, false, Value::Null, Value::Null),
    };
    json!({
        "ok": ok,
        "verb": "reach",
        "data": { "route": route, "direct": direct, "rtt_ms": rtt, "addr": addr },
    })
}

/// How this device reaches `peer` now: THE decision `reach` and `doctor`
/// share, and the one `exec`, `shell` and `send` follow (the daemon places
/// each of them with `warm_link_for`, the rule its `ping` answer uses).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reached {
    /// The daemon holds a link to it at the Up verdict (its peer answers): every
    /// verb rides it. The daemon's `ping` reply: route, RTT, path, verified name.
    Daemon(Value),
    /// No such link, and a cold path exists (a pairing here): a verb dials it.
    Cold,
    /// No such link and no cold path: a member is reached only over the
    /// daemon's link, so there is nothing a fresh dial could try.
    MemberNoLink,
}

/// [`Reached`] from what is known. `relay` forces a fresh relayed dial, so it
/// never reads the daemon's link. A daemon that said it holds no link, or
/// gave no answer, leaves the cold path when there is one; a member has none,
/// and [`crate::l2::key_member_error_now`] then says which of the two it was.
/// Pure.
pub(crate) fn reached_from(daemon_link: crate::ctl::DaemonReply<Value>, relay: bool, dials_cold: bool) -> Reached {
    match daemon_link {
        crate::ctl::DaemonReply::Answered(v) if !relay => Reached::Daemon(v),
        crate::ctl::DaemonReply::Answered(_) | crate::ctl::DaemonReply::Refused(_) | crate::ctl::DaemonReply::NoAnswer(_) => {
            if dials_cold {
                Reached::Cold
            } else {
                Reached::MemberNoLink
            }
        }
    }
}

/// [`Reached`] for `peer` now: the daemon's answer, then the cold-dial rule
/// (`l2::dials_cold_to`, the gate every verb's own dial passes).
pub(crate) async fn how_reached(peer: &DeviceAddr, relay: bool) -> Reached {
    let daemon_link = if relay {
        crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotUsed)
    } else {
        crate::ctl::try_ping(peer.address_form()).await
    };
    reached_from(daemon_link, relay, crate::l2::dials_cold_to(peer))
}

/// `reach <device>`. Exit 0 when the peer answered (warm link, or a cold probe
/// that established), 6 (`ExitKind::Unreachable`) when it did not, 7 when the
/// tunlion server itself could not be reached. `timeout` bounds the cold probe.
pub async fn ping_cmd(
    server: &str,
    peer: &DeviceAddr,
    count: u32,
    json_out: bool,
    relay: bool,
    timeout: Option<u64>,
) -> Result<()> {
    let count = count.max(1);

    // The daemon's link (synchronous and exact: quinn already measured
    // RTT/addr), else the cold dial a pairing allows, else nothing: a member
    // has no cold path.
    let way = how_reached(peer, relay).await;

    if json_out {
        return ping_json(server, peer, relay, way, timeout).await;
    }

    crate::render::ping_header(peer, None);

    match way {
        Reached::Daemon(mut v) => {
            for i in 0..count {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                    // Re-sample so repeated pings show live RTT drift (quinn keeps
                    // it fresh via the keepalive); keep the prior facts on a miss.
                    if let Reached::Daemon(nv) = how_reached(peer, relay).await {
                        v = nv;
                    }
                }
                print_warm_line(&v);
            }
            print_warm_verdict(peer, &v);
            Ok(())
        }
        Reached::Cold => match print_cold(server, peer, relay, timeout).await {
            None => Ok(()),
            // The lines above already said why; exit with the kind, quietly.
            Some(kind) => Err(exit_codes::reported(kind)),
        },
        Reached::MemberNoLink => {
            let (kind, why) = crate::l2::key_member_error_now(&peer).await;
            ui::critical(&format!(
                "  {}   {}",
                ui::paint(Tone::Err, "✗ unreachable"),
                ui::paint(Tone::Dim, &shown_text(&why))
            ));
            Err(exit_codes::reported(kind))
        }
    }
}

/// A sentence from a lower layer that names devices by the address a verb
/// used (a key name), shown with their names: the one display edge
/// (`device_names::named_for_display`).
pub(crate) fn shown_text(text: &str) -> String {
    crate::device_names::named_for_display(text, &crate::device_names::known_shown())
}

/// `reach <sibling>`: a same-owner device this one never paired with.
///
/// A sibling's only link is the one the local `up` daemon formed on the fleet
/// channel (admitted on the sibling's owner-signed certificate), so that link
/// is the only thing to probe. Waits briefly for it, because a daemon that just
/// started may still be meeting its siblings; never attempts a cold dial, which
/// needs a pair secret a sibling does not have.
pub async fn reach_sibling(peer: &DeviceAddr, json_out: bool, timeout: Option<u64>) -> Result<()> {
    let budget = std::time::Duration::from_secs(timeout.unwrap_or(15).max(1));
    let deadline = std::time::Instant::now() + budget;
    if !json_out {
        crate::render::ping_header(peer, None);
    }
    let warm = loop {
        let reply = crate::ctl::try_ping(peer.address_form()).await;
        if matches!(reply, crate::ctl::DaemonReply::Answered(_)) || std::time::Instant::now() >= deadline {
            break reply;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    };
    let shown = peer.shown();
    match warm {
        crate::ctl::DaemonReply::Answered(v) if json_out => {
            ui::json_out(&reach_json_warm(v));
            Ok(())
        }
        crate::ctl::DaemonReply::Answered(v) => {
            print_warm_line(&v);
            print_warm_verdict(peer, &v);
            Ok(())
        }
        not_linked => {
            let why = match not_linked {
                // The daemon answered: it holds no link to the sibling.
                crate::ctl::DaemonReply::Answered(_) | crate::ctl::DaemonReply::Refused(_) => format!(
                    "'{shown}' is in your mesh, but this device has no connection to it right now. \
                     Sibling devices connect through the background service on both ends; check \
                     that `tunlion up` is running on '{shown}'."
                ),
                crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning | crate::ctl::NoAnswer::NotUsed) => format!(
                    "'{shown}' is in your mesh, and sibling devices connect through the background \
                     service. Start it here with `tunlion up`."
                ),
                crate::ctl::DaemonReply::NoAnswer(no) => format!(
                    "'{shown}' is in your mesh, and sibling devices connect through the background \
                     service here, which gave no answer: {no}"
                ),
            };
            let e = exit_codes::err(exit_codes::ExitKind::Unreachable, why);
            if json_out {
                let message = exit_codes::human_message(&e);
                ui::json_out(&reach_json_cold(
                    false,
                    0,
                    None,
                    Some(&message),
                    Some(exit_codes::ExitKind::Unreachable),
                    None,
                ));
                return Err(exit_codes::reported(exit_codes::ExitKind::Unreachable));
            }
            Err(e)
        }
    }
}

/// `reach <device> --until-direct`: print one line per probe and stop as soon as
/// the daemon's link to the peer stops being relayed (exit 0), or at the timeout
/// (exit 5). It WATCHES the local `up` daemon's link rather than establishing one
/// of its own, so a second of waiting costs one unix-socket round trip and the
/// "direct" it reports is the link ssh/pty would actually ride.
pub async fn reach_until_direct(
    peer: &DeviceAddr,
    timeout_s: u64,
    json_out: bool,
    relay: bool,
) -> Result<()> {
    if relay {
        bail!("`--relay` forces the relay path, so it cannot be combined with `--until-direct`");
    }
    // Portable: `ctl::daemon_present` is the adapter (false where the platform
    // has no control socket), so the same error covers "not running" and
    // "cannot run here" without a platform branch in this file.
    if !crate::ctl::daemon_present().await {
        bail!(
            "no local `tunlion up` daemon: `--until-direct` watches the daemon's link to {}. Start `tunlion up` first.",
            peer.shown()
        );
    }
    if !json_out {
        crate::render::ping_header(peer, Some(&format!("(until direct, {timeout_s}s)")));
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
    let last = loop {
        let p = match crate::ctl::try_ping(peer.address_form()).await {
            crate::ctl::DaemonReply::Answered(v) => probe_from_warm(&v),
            crate::ctl::DaemonReply::Refused(_) => Probe::NoLink,
            // The watch needs the daemon: a silent one ends it, said.
            crate::ctl::DaemonReply::NoAnswer(why) => bail!("`--until-direct` watches this device's daemon, which gave no answer: {why}"),
        };
        emit_probe(&p, json_out);
        if p.is_direct() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            break p;
        }
        // Ctrl-C ends the watch here, between lines, so no half-written
        // line and no orphaned probe.
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            _ = tokio::signal::ctrl_c() => crate::exit_codes::interrupted_exit(130),
        }
    };
    let kind = until_direct_verdict(&last);
    // The answer is the exit code whatever happens to the output: decide it
    // first, so a reader that closed the pipe does not turn it into 0.
    ui::exit_code_on_closed_pipe(kind.code());
    if !json_out {
        let verdict = match kind {
            ExitKind::StillRelayed => format!("still on relay after {timeout_s}s"),
            _ => format!(
                "no link to {} after {timeout_s}s (offline, or not running `tunlion up`)",
                peer.shown()
            ),
        };
        ui::critical(&format!("  {}", ui::paint(Tone::Warn, &verdict)));
    }
    Err(exit_codes::reported(kind))
}

/// How a `--until-direct` watch that timed out ends, from the LAST probe: a
/// link still up but relayed is exit 5 (the documented meaning); no link at
/// all means the peer is gone, which is exit 6 like every other unreachable
/// peer. Both used to be 5, so a script could not tell "keep waiting" from
/// "it is offline".
pub(crate) fn until_direct_verdict(last: &Probe) -> ExitKind {
    match last {
        Probe::Warm { .. } => ExitKind::StillRelayed,
        Probe::NoLink => ExitKind::Unreachable,
    }
}

/// The exit kind for a probe outcome that did not establish. A probe that
/// failed in the signaling phase never reached the tunlion server, whatever
/// its error text says: that is 7, not the peer's 6 (a blackholed --server
/// said failed_phase "signaling" and exited 6).
pub(crate) fn probe_outcome_kind(o: &crate::l2::ProbeOutcome) -> ExitKind {
    cold_kind(o.failed_phase.map(|p| p.label()), o.error.as_deref())
}

/// [`probe_outcome_kind`] from the outcome's phase label and error. Pure.
/// An untrusted server certificate is 13 in any phase: the server answered.
pub(crate) fn cold_kind(phase: Option<&str>, error: Option<&str>) -> ExitKind {
    if error.is_some_and(exit_codes::is_certificate_text) {
        return ExitKind::TlsCertificate;
    }
    if phase == Some("signaling") {
        return ExitKind::Network;
    }
    cold_failure_kind(error)
}

/// The exit kind for a cold probe that did not establish: the tunlion server
/// when that is what failed (unreachable, or its certificate untrusted),
/// otherwise the peer.
pub(crate) fn cold_failure_kind(error: Option<&str>) -> ExitKind {
    match error.map(exit_codes::classify_text) {
        Some(ExitKind::Network) => ExitKind::Network,
        Some(ExitKind::TlsCertificate) => ExitKind::TlsCertificate,
        _ => ExitKind::Unreachable,
    }
}

/// One probe, for whichever audience asked: the envelope on stdout under
/// `--json`, the one-line shape otherwise. A route label is must-see output
/// (docs/contributing/output-rules.md), so it goes through `ui::critical`.
fn emit_probe(p: &Probe, json_out: bool) {
    if json_out {
        crate::render::raw_out(&probe_envelope(p).to_string());
    } else {
        ui::critical(&format!("  {}", ui::paint(probe_tone(p), &probe_line(p))));
    }
}

/// A relay/TURN path (no direct line of sight), the only case we tint amber.
fn is_relay(route: &str) -> bool {
    filament_peerloop::route_kind::RouteKind::is_relay(route)
}

/// Compact the doctor's address class for the one-line ping ("private (RFC1918)"
/// → "private", "CGNAT (100.64/10)" → "CGNAT"). Doctor keeps the full form.
fn short_class(class: &str) -> &str {
    class.split(" (").next().unwrap_or(class)
}

fn fmt_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// One result line for a held (warm) link: the shared `probe_line` shape, then
/// the detail only `reach` shows - the local network INTERFACE, the remote
/// address class, the verified name, and the warm badge. So you can see exactly
/// which route the link takes (e.g. `tailscale0 · CGNAT` means the tailnet,
/// stated as data, not guessed). A relay/TURN path has no line of sight, so it
/// reads "relay" with the encrypted caveat instead of an interface.
fn print_warm_line(v: &Value) {
    ui::critical(&warm_line(v));
}

/// The warm line itself: the one rendering `reach` and `doctor` print for the
/// daemon's link to a device.
pub(crate) fn warm_line(v: &Value) -> String {
    let p = probe_from_warm(v);
    let verified = v["verified"].as_str();
    let path = &v["path"];

    let mut line = format!("  {}", ui::paint(probe_tone(&p), &probe_line(&p)));

    if p.is_direct() {
        // Interface · class, the heart of "show the path". When the interface
        // is a VPN/tailscale tunnel, tint it mint so the tunnel is obvious.
        if let Some(iface) = path["iface"].as_str() {
            let vpn = path["vpn"].as_bool().unwrap_or(false);
            let iface_tone = if vpn { Tone::Brand } else { Tone::Dim };
            line.push_str(&format!("   {}", ui::paint(iface_tone, iface)));
            if let Some(class) = path["class"].as_str() {
                line.push_str(&format!(" {} {}", ui::paint(Tone::Dim, "·"), ui::paint(Tone::Dim, short_class(class))));
            }
        } else if let Some(class) = path["class"].as_str() {
            line.push_str(&format!("   {}", ui::paint(Tone::Dim, short_class(class))));
        }
    } else {
        line.push_str(&format!("  {}", ui::paint(Tone::Dim, "(encrypted, not direct)")));
    }

    if let Some(name) = verified {
        line.push_str(&format!("   {}", ui::paint(Tone::Ok, &verified_mark(name, &crate::device_names::given_names_here()))));
    }
    line.push_str(&format!("   {}", ui::paint(Tone::Brand, "⚡ warm")));
    line.push_str(&format!(" {}", ui::paint(Tone::Dim, &format!("over {}", Carrier::of(v).words()))));
    line
}

/// The verified-name mark of a warm line. The daemon names a link by the
/// name its record carries, which for a device with no pairing name is its key
/// name; the screen shows the name the owner gave it ([`device_names::shown_in`]).
/// Pure over the given names.
fn verified_mark(name: &str, given: &std::collections::HashMap<[u8; 32], String>) -> String {
    format!("✓ {}", crate::device_names::shown_in(name, given))
}

fn print_warm_verdict(peer: &DeviceAddr, v: &Value) {
    let route = v["route"].as_str().unwrap_or("?");
    if is_relay(route) {
        let cause = serde_json::from_value::<filament_peerloop::relay_cause::RelayCause>(v["relay_cause"].clone()).ok();
        crate::render::ping_relay_warn(peer, cause.as_ref());
    }
    crate::render::dim_indented(&warm_verdict_line(&peer.shown(), is_relay(route), Carrier::of(v)));
}

/// What carries the daemon's link: a direct QUIC connection, or a WebRTC
/// peer connection. The route says only whether the path is relayed: a WebRTC
/// link over a host-to-host ICE pair reads "direct over eth0" too, and `reach`
/// said "warm direct link" for it, so a WebRTC link was taken for a direct-QUIC
/// one (dovm to the Mac and to build-1 on 0.9.7). Read from the link's own
/// `direct` flag (`daemon_ctl::handle_list_warm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    Quic,
    WebRtc,
}

impl Carrier {
    pub(crate) fn of(v: &Value) -> Carrier {
        if v["direct"].as_bool() == Some(true) { Carrier::Quic } else { Carrier::WebRtc }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Carrier::Quic => "quic",
            Carrier::WebRtc => "webrtc",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Carrier::Quic => "direct QUIC",
            Carrier::WebRtc => "WebRTC",
        }
    }
}

/// What a warm link buys, without promising what this device may not do. A
/// held link makes every verb start at once, but whether `shell`/`exec`/ssh
/// are ALLOWED is the peer's grant, which this side does not hold: `reach`
/// used to say "ssh/pty to beta will be instant" to a device beta then
/// refused. So the shell verbs are named with their condition.
fn warm_verdict_line(shown: &str, relayed: bool, carrier: Carrier) -> String {
    let how = match (relayed, carrier) {
        (true, _) => "over the relay",
        (false, Carrier::Quic) => "warm direct link (QUIC)",
        (false, Carrier::WebRtc) => "warm WebRTC link, peer to peer (not direct QUIC)",
    };
    format!(
        "─ {how}: transfers to {shown} start at once; so do shell, exec and ssh where {shown} has granted this device shell"
    )
}

/// No live link held locally: measure what a fresh connect would cost (the honest
/// number (that IS what ssh/pty would pay), via the same establish-then-drop
/// probe `tunlion doctor` uses.
async fn print_cold(server: &str, peer: &DeviceAddr, relay: bool, timeout: Option<u64>) -> Option<ExitKind> {
    let shown = peer.shown();
    match crate::l2::establish_probe_within(server, &peer, relay, timeout).await {
        Ok(o) if o.established => {
            ui::critical(&format!(
                "  {}   {}",
                ui::paint(Tone::Warn, "○ cold"),
                ui::paint(Tone::Dim, &format!("no warm link · would connect in ~{}", fmt_ms(o.total_ms)))
            ));
            // "run `tunlion up`" only when no daemon runs: with one up, the
            // advice was to start what was already running. A running daemon
            // just has no link to this peer yet.
            let advice = if crate::daemon_alive().is_some() {
                format!("─ ssh/pty to {shown} would establish a fresh link; the running daemon holds no link to it yet")
            } else {
                format!("─ ssh/pty to {shown} would establish a fresh link; run `tunlion up` to keep it warm")
            };
            crate::render::dim_indented(&advice);
            None
        }
        Ok(o) => {
            let phase = o.failed_phase.map(|p| p.label()).unwrap_or("establishing");
            ui::critical(&format!(
                "  {}   {}",
                ui::paint(Tone::Err, "✗ unreachable"),
                ui::paint(Tone::Dim, &format!("gave up at the {phase} phase (~{})", fmt_ms(o.total_ms)))
            ));
            let kind = probe_outcome_kind(&o);
            if let Some(line) = exit_codes::summary_line(kind, o.error.as_deref().unwrap_or_default()) {
                crate::render::dim_indented(line);
            } else {
                let own = own_link_state(&o).await;
                crate::render::dim_indented(&format!("─ {}", unreachable_hint(&shown, o.failed_phase, own)));
            }
            Some(kind)
        }
        Err(e) => {
            ui::critical(&format!(
                "  {}   {}",
                ui::paint(Tone::Err, "✗ unreachable"),
                ui::paint(Tone::Dim, &shown_text(&exit_codes::human_message(&e)))
            ));
            ui::debug(&format!("  cause: {e:#}"));
            Some(exit_codes::classify(&e))
        }
    }
}

/// Machine-readable output. ONE shape for both paths, and the same envelope
/// `--until-direct` emits per probe: `ok`, `verb`, and
/// `data: {route, direct, rtt_ms, addr}`. The flat fields scripts already read
/// (`warm`, `route`, `established`, `total_ms`, `failed_phase`, and the warm
/// daemon's own reply fields) are kept alongside.
///
/// `ok` is the ANSWER, not the invocation: true only when the peer was
/// reached. It used to be true for an offline peer (`established: false,
/// ok: true`, exit 0), which is the opposite of what a script asked.
async fn ping_json(
    server: &str,
    peer: &DeviceAddr,
    relay: bool,
    way: Reached,
    timeout: Option<u64>,
) -> Result<()> {
    let (out, kind) = match way {
        Reached::Daemon(v) => (reach_json_warm(v), None),
        Reached::MemberNoLink => {
            let (kind, why) = crate::l2::key_member_error_now(&peer).await;
            (reach_json_cold(false, 0, None, Some(&shown_text(&why)), Some(kind), None), Some(kind))
        }
        Reached::Cold => match crate::l2::establish_probe_within(server, &peer, relay, timeout).await {
            Ok(o) => {
                let kind = (!o.established).then(|| probe_outcome_kind(&o));
                (
                    reach_json_cold(
                        o.established,
                        o.total_ms,
                        o.failed_phase.map(|p| p.label()),
                        o.error.as_deref(),
                        kind,
                        o.path.as_ref().map(|p| p.to_json()).as_ref(),
                    ),
                    kind,
                )
            }
            Err(e) => {
                let kind = exit_codes::classify(&e);
                let message = exit_codes::human_message(&e);
                (reach_json_cold(false, 0, None, Some(&message), Some(kind), None), Some(kind))
            }
        },
    };
    ui::json_out(&out);
    match kind {
        None => Ok(()),
        Some(k) => Err(exit_codes::reported(k)),
    }
}

/// A warm daemon reply, wrapped in the reach envelope. Pure.
pub(crate) fn reach_json_warm(mut v: Value) -> Value {
    let env = probe_envelope(&probe_from_warm(&v));
    v["ok"] = json!(true);
    v["verb"] = json!("reach");
    v["warm"] = json!(true);
    v["data"] = env["data"].clone();
    v["data"]["carrier"] = json!(Carrier::of(&v).label());
    v
}

/// A cold probe's result in the reach envelope. Pure.
///
/// No warm link means the probe established a fresh link and dropped it (the
/// human line: "cold, would connect in ~N ms"). The JSON says the same thing:
/// `warm: false`, `link: "cold"`, `connect_ms` the measured establish time, and
/// `data` filled from the path the probe link actually took. It used to carry
/// `data: {route: null, direct: false, addr: null}` next to `established:
/// true`, which read as "connected, but over nothing, and not directly".
/// `rtt_ms` stays null: a cold probe measures an establish, not a round trip,
/// and inventing one from the establish time would be a different number under
/// the same name. `path` is `PathInfo::to_json` of the probe's link.
pub(crate) fn reach_json_cold(
    established: bool,
    total_ms: u64,
    failed_phase: Option<&str>,
    error: Option<&str>,
    kind: Option<ExitKind>,
    path: Option<&Value>,
) -> Value {
    let data = match path.filter(|_| established) {
        Some(p) => {
            let relayed = p["relay"].as_bool().unwrap_or(false);
            let route = if relayed {
                "relay".to_string()
            } else {
                p["class"]
                    .as_str()
                    .map(|c| format!("direct ({})", short_class(c)))
                    .unwrap_or_else(|| "direct".to_string())
            };
            json!({
                "route": route,
                "direct": !relayed,
                "rtt_ms": Value::Null,
                "addr": p["remote"].clone(),
                "connect_ms": total_ms,
            })
        }
        None => json!({
            "route": Value::Null,
            "direct": false,
            "rtt_ms": Value::Null,
            "addr": Value::Null,
            "connect_ms": if established { json!(total_ms) } else { Value::Null },
        }),
    };
    let mut v = json!({
        "ok": established,
        "verb": "reach",
        "warm": false,
        "link": if established { "cold" } else { "none" },
        "established": established,
        "connect_ms": if established { json!(total_ms) } else { Value::Null },
        "total_ms": total_ms,
        "failed_phase": failed_phase,
        "data": data,
    });
    if established {
        v["path"] = path.cloned().unwrap_or(Value::Null);
    }
    if let Some(k) = kind.filter(|_| !established) {
        let message = match exit_codes::summary_line(k, error.unwrap_or_default()) {
            Some(line) => line.to_string(),
            None => error.unwrap_or("the peer did not answer").to_string(),
        };
        v["error"] = json!({ "code": k.token(), "exit": k.code(), "message": message });
    }
    v
}

/// What is known about THIS machine's own link to the tunlion server when a
/// probe failed: slow to connect (the probe's own signaling phase was over
/// budget), or down (the local daemon reports its server link reconnecting
/// or flapping). A silently cut machine keeps an existing socket "connected"
/// until a silence timeout notices, so the probe's phase timings alone can
/// look healthy; the daemon's own view catches that (chaos fuzzer, machine
/// fully isolated: the probe failed at presence with a fast signaling phase).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum OwnLink {
    Slow { signaling_ms: u64 },
    Down { for_secs: u64 },
}

/// The probe-only half of [`own_link_state`]. Pure.
pub(crate) fn slow_own_link(o: &crate::l2::ProbeOutcome) -> Option<OwnLink> {
    slow_own_link_in(&o.timings)
}

/// [`slow_own_link`] over any attempt's phase timings (exec has no probe
/// outcome, only its `diag::Attempt`). Pure.
pub(crate) fn slow_own_link_in(timings: &[crate::diag::PhaseTiming]) -> Option<OwnLink> {
    timings
        .iter()
        .find(|t| t.phase == crate::diag::Phase::Signaling && t.over_budget)
        .map(|t| OwnLink::Slow { signaling_ms: t.dur_ms })
}

/// The daemon-reported half: `Some(Down)` when this machine's daemon answers
/// and says its server link is not connected. Pure.
pub(crate) fn own_link_from_daemon(sig: Option<&serde_json::Value>) -> Option<OwnLink> {
    let sig = sig?;
    crate::daemon_health::degraded_reason(sig)?;
    Some(OwnLink::Down { for_secs: sig["for_secs"].as_u64().unwrap_or(0) })
}

/// Both views; the daemon's "down" wins over the probe's "slow".
pub(crate) async fn own_link_state(o: &crate::l2::ProbeOutcome) -> Option<OwnLink> {
    let sig = crate::daemon_health::signaling().await;
    own_link_from_daemon(sig.as_ref()).or_else(|| slow_own_link(o))
}

/// The sentence for a presence failure while this machine's own link to the
/// server was slow or down: the peer may be fine. Never the reset/forget
/// advice. Pure.
pub(crate) fn own_link_hint(shown: &str, own: OwnLink) -> String {
    let why = own_link_why(own);
    format!(
        "{shown} did not appear on the tunlion server in time, but {why}, so {shown} may be fine: check this \
         machine's network, then retry. `tunlion doctor` checks it"
    )
}

/// The clause naming what is wrong with this machine's own link. Pure.
pub(crate) fn own_link_why(own: OwnLink) -> String {
    match own {
        OwnLink::Slow { signaling_ms } => format!(
            "this machine's own connection to the server is slow (connecting took {:.1} s)",
            signaling_ms as f64 / 1000.0
        ),
        OwnLink::Down { for_secs } => format!(
            "this machine's own connection to the server is down (its daemon has been reconnecting for {for_secs} s)"
        ),
    }
}

/// What `exec` says when the peer never said a word within its silence bound
/// while THIS machine's own link was slow or down. The old sentence ("it is
/// offline, or `tunlion up` is not running there") blamed a peer that was up:
/// the chaos fuzzer found it with 50% loss and 400 ms delay on the exec side.
/// Pure.
pub(crate) fn exec_silent_peer_own_link(shown: &str, secs: u64, own: OwnLink) -> String {
    format!(
        "'{shown}' did not answer within {secs}s, but {}, so '{shown}' may be fine: check this machine's \
         network, then retry. `tunlion doctor` checks it",
        own_link_why(own)
    )
}

/// What a failed reach says about the cause. Failing at `establishing` or
/// later means the peer already appeared on the tunlion server, so "may be
/// offline, or not running `tunlion up`" pointed the user at a machine that
/// was up: the chaos fuzzer found it with only UDP blocked between the two.
/// Failing earlier with our OWN server link over budget points at this
/// machine first: the fuzzer found that too, with loss and 1.5 s delay on the
/// machine running reach. Otherwise the peer really may be offline. Pure.
pub(crate) fn unreachable_hint(shown: &str, failed_phase: Option<crate::diag::Phase>, own: Option<OwnLink>) -> String {
    use crate::diag::Phase;
    match (failed_phase, own) {
        (Some(Phase::Establishing | Phase::Ready | Phase::L2Open | Phase::Up), _) => format!(
            "{shown} is listed on the tunlion server, but no connection to it came up: a firewall may block \
             every path between you (direct UDP, and the relay), or it went offline just now. \
             `tunlion doctor {}` shows which paths were tried",
            crate::refusal::word(shown)
        ),
        (_, Some(own)) => own_link_hint(shown, own),
        _ => format!("{shown} may be offline, or not running `tunlion up` / `--shell`"),
    }
}

#[cfg(test)]
mod tests {
    /// How a device is reached is one decision: the daemon's answering link
    /// first, whatever the device is; else a cold dial only where a pairing
    /// gives one; a member with no daemon link has no cold path at all.
    /// `--relay` never reads the daemon's link.
    #[test]
    fn how_a_device_is_reached_is_one_decision() {
        use super::{reached_from, Reached};
        let link = serde_json::json!({ "ok": true, "warm": true, "route": "direct-quic" });
        // A member the daemon holds a link to: that link, never a cold probe.
        assert_eq!(reached_from(crate::ctl::DaemonReply::Answered(link.clone()), false, crate::l2::dials_cold(crate::device_names::Reach::DaemonLink)), Reached::Daemon(link.clone()));
        // A paired device with a daemon link: the same link.
        assert_eq!(reached_from(crate::ctl::DaemonReply::Answered(link.clone()), false, crate::l2::dials_cold(crate::device_names::Reach::Paired)), Reached::Daemon(link.clone()));
        // No daemon link: a pairing dials cold, a member has nothing to dial.
        assert_eq!(reached_from(crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning), false, crate::l2::dials_cold(crate::device_names::Reach::Paired)), Reached::Cold);
        assert_eq!(reached_from(crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning), false, crate::l2::dials_cold(crate::device_names::Reach::Paired)), Reached::Cold, "a member that is also paired dials its pairing");
        assert_eq!(reached_from(crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning), false, crate::l2::dials_cold(crate::device_names::Reach::DaemonLink)), Reached::MemberNoLink);
        // --relay forces a fresh relayed dial: never the daemon's link, and a
        // member still has no cold path.
        assert_eq!(reached_from(crate::ctl::DaemonReply::Answered(link.clone()), true, crate::l2::dials_cold(crate::device_names::Reach::Paired)), Reached::Cold);
        assert_eq!(reached_from(crate::ctl::DaemonReply::Answered(link), true, crate::l2::dials_cold(crate::device_names::Reach::DaemonLink)), Reached::MemberNoLink);
    }

    /// The warm verdict names the device as shown, never its key.
    /// A WebRTC link over a host-to-host pair has a non-relayed route ("direct
    /// over eth0"); `reach` called it a "warm direct link", and the owner read
    /// a WebRTC link as direct QUIC. The carrier is the link's own flag.
    #[test]
    fn reach_names_the_links_carrier_not_only_its_route() {
        let webrtc = json!({"route": "direct over eth0", "direct": false});
        let quic = json!({"route": "direct-quic", "direct": true});
        assert_eq!(super::Carrier::of(&webrtc), super::Carrier::WebRtc);
        assert_eq!(super::Carrier::of(&quic), super::Carrier::Quic);
        let line = super::warm_verdict_line("mac", false, super::Carrier::of(&webrtc));
        assert!(line.contains("WebRTC") && !line.contains("warm direct link"), "{line}");
        let line = super::warm_verdict_line("mac", false, super::Carrier::of(&quic));
        assert!(line.contains("warm direct link (QUIC)"), "{line}");
        assert_eq!(super::reach_json_warm(webrtc)["data"]["carrier"], "webrtc");
        assert_eq!(super::reach_json_warm(quic)["data"]["carrier"], "quic");
    }

    #[test]
    fn the_warm_verdict_names_the_device() {
        let line = super::warm_verdict_line("build-1", false, super::Carrier::Quic);
        assert!(line.contains("transfers to build-1 start at once"), "{line}");
        assert!(line.contains("where build-1 has granted"), "{line}");
    }

    #[test]
    fn a_warm_line_names_the_device_by_its_given_name_not_its_key() {
        let key = [0x3d; 32];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let given: std::collections::HashMap<[u8; 32], String> = [(key, "dovm".to_string())].into();
        assert_eq!(super::verified_mark(&key_name, &given), "✓ dovm");
        assert_eq!(super::verified_mark("laptop", &given), "✓ laptop", "a name is shown as it is");
    }

    use super::*;

    #[test]
    fn a_reach_that_found_the_peer_blames_the_path_not_the_peer() {
        use crate::diag::Phase;
        let path = unreachable_hint("bravo", Some(Phase::Establishing), None);
        assert!(path.contains("listed on the tunlion server") && path.contains("firewall"), "{path}");
        assert!(!path.contains("not running"), "{path}");
        assert!(path.contains("`tunlion doctor bravo`"), "{path}");
        for early in [Some(Phase::Presence), Some(Phase::Signaling), None] {
            let h = unreachable_hint("bravo", early, None);
            assert!(h.contains("may be offline"), "{early:?}: {h}");
        }
    }

    #[test]
    fn a_presence_failure_on_a_slow_own_link_blames_this_machine() {
        use crate::diag::Phase;
        let slow = Some(OwnLink::Slow { signaling_ms: 3400 });
        let h = unreachable_hint("charlie", Some(Phase::Presence), slow);
        assert!(h.contains("this machine's own connection") && h.contains("3.4 s"), "{h}");
        assert!(!h.contains("may be offline") && !h.contains("forget"), "{h}");
        // Establishing still blames the path, whatever our own link did.
        assert!(unreachable_hint("charlie", Some(Phase::Establishing), slow).contains("firewall"));
    }

    #[test]
    fn an_exec_silent_peer_on_a_slow_own_link_blames_this_machine() {
        let m = exec_silent_peer_own_link("alpha", 15, OwnLink::Slow { signaling_ms: 9200 });
        assert!(m.contains("did not answer within 15s") && m.contains("this machine's own connection"), "{m}");
        assert!(!m.contains("is offline") && !m.contains("not running there"), "{m}");
    }

    #[test]
    fn a_presence_failure_while_our_daemon_is_disconnected_blames_this_machine() {
        use crate::diag::Phase;
        use serde_json::json;
        let down = own_link_from_daemon(Some(&json!({"state": "reconnecting", "for_secs": 31})));
        assert_eq!(down, Some(OwnLink::Down { for_secs: 31 }));
        let h = unreachable_hint("charlie", Some(Phase::Presence), down);
        assert!(h.contains("is down") && h.contains("31 s") && !h.contains("may be offline"), "{h}");
        // A connected daemon says nothing about our side.
        assert_eq!(own_link_from_daemon(Some(&json!({"state": "connected", "for_secs": 9}))), None);
        assert_eq!(own_link_from_daemon(None), None);
    }

    /// E3: `reach` told a device with no shell grant on beta that "ssh/pty to
    /// beta will be instant". It cannot know the grant, so it says the
    /// condition instead of the promise.
    #[test]
    fn warm_verdict_never_promises_a_shell_it_was_not_granted() {
        for relayed in [false, true] {
            let line = warm_verdict_line("beta", relayed, Carrier::Quic);
            assert!(!line.contains("will be instant"), "{line}");
            assert!(line.contains("where beta has granted this device shell"), "{line}");
        }
    }

    fn warm(relayed: bool, route: &str, addr: Option<&str>, rtt: Option<u64>) -> Probe {
        Probe::Warm { relayed, route: route.into(), addr: addr.map(str::to_string), rtt_ms: rtt }
    }

    #[test]
    fn probe_line_renders_direct_relay_and_the_no_answer_cases() {
        assert_eq!(
            probe_line(&warm(false, "direct-quic", Some("203.0.113.7:41641"), Some(9))),
            "pong via 203.0.113.7:41641 (direct) 9 ms"
        );
        // No address on the link: the route label still carries the answer,
        // in words a person reads, never the internal label.
        assert_eq!(probe_line(&warm(false, "holepunched", None, Some(12))), "pong via direct, hole-punched 12 ms");
        assert!(!probe_line(&warm(false, "direct-quic", None, Some(3))).contains("quic"));
        assert_eq!(
            probe_line(&warm(true, "relay", Some("198.51.100.4:3478"), Some(41))),
            "pong via relay(198.51.100.4:3478) 41 ms"
        );
        // A webrtc link labels its route by interface; `relayed` is the link's
        // own ICE state, and it is what decides the word "relay".
        assert_eq!(probe_line(&warm(true, "direct over eth0", None, None)), "pong via relay");
        assert_eq!(probe_line(&Probe::NoLink), "no warm link to this peer");
    }

    #[test]
    fn until_direct_tells_offline_from_still_relayed() {
        assert_eq!(until_direct_verdict(&warm(true, "relay", None, Some(40))), ExitKind::StillRelayed);
        assert_eq!(until_direct_verdict(&Probe::NoLink), ExitKind::Unreachable);
        assert_eq!(ExitKind::StillRelayed.code(), 5, "the documented --until-direct code");
        assert_ne!(ExitKind::Unreachable.code(), 5, "offline must not look like 'still relayed'");
    }

    #[test]
    fn an_offline_peer_is_not_ok_in_reach_json() {
        let kind = cold_failure_kind(Some("presence: peer never appeared"));
        assert_eq!(kind, ExitKind::Unreachable);
        let v = reach_json_cold(false, 30_000, Some("presence"), Some("peer never appeared"), Some(kind), None);
        assert_eq!(v["ok"], json!(false), "offline is not ok");
        assert_eq!(v["established"], json!(false));
        assert_eq!(v["failed_phase"], json!("presence"));
        assert_eq!(v["verb"], json!("reach"));
        assert_eq!(v["data"]["direct"], json!(false));
        assert_eq!(v["error"]["exit"], json!(6));
        let up = reach_json_cold(true, 900, None, None, None, None);
        assert_eq!(up["ok"], json!(true));
        assert!(up.get("error").is_none());
    }

    #[test]
    fn a_dead_server_is_a_network_failure_not_an_offline_peer() {
        let raw = "signaling connect to https://x: failed to lookup address information: Try again";
        assert_eq!(cold_failure_kind(Some(raw)), ExitKind::Network);
        assert_eq!(cold_kind(Some("signaling"), Some("timed out")), ExitKind::Network);
        assert_eq!(cold_kind(Some("presence"), Some("timed out")), ExitKind::Unreachable);
        let v = reach_json_cold(false, 0, None, Some(raw), Some(ExitKind::Network), None);
        assert_eq!(v["error"]["message"], json!(exit_codes::NETWORK_LINE));
    }

    /// Behind a TLS-inspecting proxy the server answers and its certificate
    /// is refused: that is 13 with the certificate sentence, never the
    /// network's 7 or the peer's 6, whichever phase it surfaced in.
    #[test]
    fn an_untrusted_server_certificate_is_not_the_network_or_the_peer() {
        let raw = "signaling connect to https://x: websocket connect to wss://x/socket.io/: IO error: invalid peer certificate: UnknownIssuer";
        assert_eq!(cold_failure_kind(Some(raw)), ExitKind::TlsCertificate);
        assert_eq!(cold_kind(Some("signaling"), Some(raw)), ExitKind::TlsCertificate);
        assert_eq!(cold_kind(Some("presence"), Some(raw)), ExitKind::TlsCertificate);
        assert_eq!(cold_kind(Some("signaling"), Some("timed out")), ExitKind::Network, "the control");
        let v = reach_json_cold(false, 0, None, Some(raw), Some(ExitKind::TlsCertificate), None);
        assert_eq!(v["error"]["code"], json!("tls_certificate"));
        assert_eq!(v["error"]["exit"], json!(13));
        assert_eq!(v["error"]["message"], json!(exit_codes::CERT_LINE));
    }

    #[test]
    fn warm_and_cold_json_share_the_envelope() {
        let w = reach_json_warm(json!({
            "ok": true, "warm": true, "route": "direct-quic", "rtt_ms": 9,
            "path": { "remote": "203.0.113.7:41641", "relay": false },
        }));
        let c = reach_json_cold(true, 900, None, None, None, None);
        for v in [&w, &c] {
            assert_eq!(v["verb"], json!("reach"));
            assert!(v["ok"].is_boolean());
            assert!(v["data"].get("direct").is_some());
            assert!(v.get("warm").is_some(), "the flat field scripts read is kept");
        }
        assert_eq!(w["route"], json!("direct-quic"), "warm keeps the daemon's flat route");
        assert_eq!(w["data"]["direct"], json!(true));
    }

    #[test]
    fn only_a_warm_unrelayed_link_counts_as_direct() {
        assert!(warm(false, "direct-quic", None, Some(1)).is_direct());
        assert!(!warm(true, "direct over eth0", None, Some(1)).is_direct());
        assert!(!Probe::NoLink.is_direct());
    }

    #[test]
    fn a_warm_reply_becomes_a_probe_with_the_links_own_facts() {
        let v = json!({
            "ok": true, "warm": true, "direct": true, "route": "direct-quic",
            "remote_addr": "203.0.113.7:41641", "rtt_ms": 9,
            "path": { "remote": "203.0.113.7:41641", "relay": false },
        });
        let p = probe_from_warm(&v);
        // The person reads "direct"; the envelope keeps the link's own token.
        assert_eq!(probe_line(&p), "pong via 203.0.113.7:41641 (direct) 9 ms");
        assert_eq!(
            probe_envelope(&p),
            json!({"ok": true, "verb": "reach", "data": {
                "route": "direct-quic", "direct": true, "rtt_ms": 9, "addr": "203.0.113.7:41641"}})
        );
        // A relayed ICE pair is relayed even though its route label is not the
        // word "relay": the flag comes from the path, never from the label.
        let r = json!({ "ok": true, "warm": true, "direct": false, "route": "direct over eth0",
                        "rtt_ms": 41, "path": { "remote": "198.51.100.4:3478", "relay": true } });
        let p = probe_from_warm(&r);
        assert!(!p.is_direct());
        assert_eq!(probe_line(&p), "pong via relay(198.51.100.4:3478) 41 ms");
        assert_eq!(probe_envelope(&p)["data"]["direct"], json!(false));
    }

    /// J2: with no daemon the cold probe established in ~858 ms and the JSON
    /// said `established: true` with `data` all null and `direct: false`,
    /// while the human line said "cold, would connect in ~858ms". The JSON
    /// must say what the human line says: a cold link, its connect time, and
    /// the path the probe actually took.
    #[test]
    fn a_cold_probe_reports_the_path_it_took_and_its_connect_time() {
        let path = json!({ "class": "private (RFC1918)", "remote": "192.168.1.9:41641", "relay": false });
        let v = reach_json_cold(true, 858, None, None, None, Some(&path));
        assert_eq!(v["ok"], json!(true), "it connected: ok, exit 0");
        assert_eq!(v["warm"], json!(false));
        assert_eq!(v["link"], json!("cold"));
        assert_eq!(v["connect_ms"], json!(858));
        assert_eq!(v["data"]["connect_ms"], json!(858));
        assert_eq!(v["data"]["direct"], json!(true));
        assert_eq!(v["data"]["route"], json!("direct (private)"));
        assert_eq!(v["data"]["addr"], json!("192.168.1.9:41641"));
        assert_eq!(v["data"]["rtt_ms"], Value::Null, "an establish time is not an RTT");
        let relayed = json!({ "remote": "198.51.100.4:3478", "relay": true });
        let r = reach_json_cold(true, 1200, None, None, None, Some(&relayed));
        assert_eq!(r["data"]["direct"], json!(false));
        assert_eq!(r["data"]["route"], json!("relay"));
        // A failed probe has no link and no connect time.
        let f = reach_json_cold(false, 30_000, Some("presence"), None, Some(ExitKind::Unreachable), Some(&path));
        assert_eq!(f["link"], json!("none"));
        assert_eq!(f["connect_ms"], Value::Null);
        assert_eq!(f["data"]["addr"], Value::Null, "a path from a failed probe is not reported");
        // ok is exactly "exit code is 0".
        for x in [&v, &r, &f] {
            assert_eq!(x["ok"].as_bool().unwrap(), x.get("error").is_none());
        }
    }
}
