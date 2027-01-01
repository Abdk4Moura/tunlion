//! `tunlion expose <port>`: publish a local service on this device's L3 overlay
//! address so paired peers reach it at `<this-device>:<port>`, like a
//! Tailscale-served port. The daemon binds every overlay address of this device
//! (its ULA and its IPv4 overlay address, both reachable only over tunlion0:
//! mesh DNS answers a name with both) and splices each connection to a local
//! target; nothing is exposed on any public or LAN interface. Config lives in `expose.json` next to
//! the other settings and is applied to the running daemon over the control
//! socket (no restart), mirroring `tunlion set`.
//!
//! Access control is the overlay's inbound gate (`filament_peerloop::l3::gate`,
//! deciding with `tunlion-access`): an exposed port is a published service,
//! granted to the peers `--peer` names (`mine`: the owner's own devices, as
//! the engine decides them when a packet arrives, so a device enrolled later
//! reaches it too; a port saved before `--peer` was required is `mine`),
//! signed into the access store by this device (by `setup` for a port exposed
//! before it). The listener relays to a target off the overlay, so the gate
//! asks the port as a localhost port: the share's grant or a shell, never the
//! LAN rule (design rule 6). The gate checks each packet's source against the
//! sending peer's own overlay address, so the allowlist holds at the packet
//! layer, in kernel and userspace mode.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::ui;

/// One exposed port: listen on the overlay `port`, forward to `target`
/// (`host:port`), optionally restricted to `peers` (petnames; `None`/empty = any
/// paired device).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub port: u16,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<String>>,
}

fn expose_path() -> PathBuf {
    crate::settings::config_dir().join("expose.json")
}

/// Read the persisted bindings; a missing or unparseable file is an empty set.
pub fn load() -> Vec<Binding> {
    std::fs::read_to_string(expose_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Where the daemon records the exposed ports it actually BOUND, so `status`
/// reports what is served rather than what `expose.json` asks for. The two
/// differ whenever a bind failed or no overlay is up.
fn bound_path() -> PathBuf {
    crate::settings::config_dir().join("expose-bound.json")
}

/// What the daemon with pid `daemon` has recorded: the ports it actually BOUND
/// and, per port, why a bind failed. Empty/ignored when no daemon runs, or when
/// the record was written by another process (a daemon that is gone serves
/// nothing, whatever its last record says).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundState {
    pub ports: Vec<u16>,
    /// The exact Binding each bound port currently serves. The port alone is not
    /// enough: `expose 8080 --to newtarget` replaces an existing listener, and an
    /// old record for :8080 must never satisfy the new request.
    pub bindings: std::collections::HashMap<u16, Binding>,
    pub errors: std::collections::HashMap<u16, String>,
    /// Per bound port, the overlay addresses it listens on (v6 first).
    pub addrs: std::collections::HashMap<u16, Vec<String>>,
    /// Per port, each overlay address that did not bind and why. A port can
    /// be bound on one family and not the other; this says which.
    pub addr_errors: std::collections::HashMap<u16, std::collections::BTreeMap<String, String>>,
}

/// Which overlay addresses to bind and which listeners to drop for one port,
/// given the addresses the device has now (`want`) and those already bound
/// (`have`). Pure: a port follows the device's addresses as they change.
pub(crate) fn addr_plan(want: &[std::net::IpAddr], have: &[std::net::IpAddr]) -> (Vec<std::net::IpAddr>, Vec<std::net::IpAddr>) {
    let bind = want.iter().filter(|a| !have.contains(a)).copied().collect();
    let drop = have.iter().filter(|a| !want.contains(a)).copied().collect();
    (bind, drop)
}

pub fn bound_state(daemon: Option<u32>) -> BoundState {
    let Some(pid) = daemon else { return BoundState::default() };
    let Some(v) = std::fs::read_to_string(bound_path())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
    else {
        return BoundState::default();
    };
    if v["pid"].as_u64() != Some(u64::from(pid)) {
        return BoundState::default();
    }
    let ports = v["ports"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok())).collect())
        .unwrap_or_default();
    let bindings = v["bindings"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, b)| {
                    Some((k.parse::<u16>().ok()?, serde_json::from_value::<Binding>(b.clone()).ok()?))
                })
                .collect()
        })
        .unwrap_or_default();
    let errors = v["errors"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, why)| {
                    Some((k.parse::<u16>().ok()?, why.as_str()?.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let addrs = v["addrs"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, a)| {
                    let list = a.as_array()?.iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
                    Some((k.parse::<u16>().ok()?, list))
                })
                .collect()
        })
        .unwrap_or_default();
    let addr_errors = v["addrErrors"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, a)| {
                    let per = a
                        .as_object()?
                        .iter()
                        .filter_map(|(addr, why)| Some((addr.clone(), why.as_str()?.to_string())))
                        .collect();
                    Some((k.parse::<u16>().ok()?, per))
                })
                .collect()
        })
        .unwrap_or_default();
    BoundState { ports, bindings, errors, addrs, addr_errors }
}

/// Where a bound port listens, for `expose --list` and `status`: each
/// address with `:port`, and each address that did not bind with why. Empty
/// when the record names none (an older daemon). Pure.
pub(crate) fn where_text(state: &BoundState, port: u16) -> String {
    let mut parts: Vec<String> = state
        .addrs
        .get(&port)
        .map(|v| v.iter().map(|a| sock_text(a, port)).collect())
        .unwrap_or_default();
    if let Some(errs) = state.addr_errors.get(&port) {
        for (a, why) in errs {
            parts.push(format!("not on {} ({why})", sock_text(a, port)));
        }
    }
    parts.join(", ")
}

fn sock_text(addr: &str, port: u16) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// The ports the daemon has recorded as bound.
pub fn bound_ports(daemon: Option<u32>) -> Vec<u16> {
    bound_state(daemon).ports
}

/// Is THIS exact binding served right now? A record is history; the endpoint
/// must be live too. Shared by `expose --list`, `status` and `expose <port>` so
/// none of them can drift into trusting a stale record.
pub fn bound_now(state: &BoundState, want: &Binding, l3_ready: bool) -> bool {
    l3_ready && state.bindings.get(&want.port) == Some(want)
}

/// Every named service this device knows of, as the core lists it
/// (`services_view::rows`): this device's shares first.
pub(crate) fn services_here() -> Vec<filament_peerloop::services_view::ServiceRow> {
    use filament_peerloop::access_store::PersistentAccessStore;
    let config_dir = crate::settings::config_dir();
    // Only a store that is there: a look never makes one.
    if !PersistentAccessStore::has_files(&config_dir) {
        return Default::default();
    }
    let (Ok(me), Ok(ps)) = (crate::overlay::existing_pubkey_bytes().ok_or(()), PersistentAccessStore::open_shared(&config_dir)) else {
        return Vec::new();
    };
    let names: std::collections::BTreeMap<[u8; 32], String> =
        crate::device_names::known_devices().into_iter().filter_map(|k| Some((k.key?, k.name))).collect();
    filament_peerloop::services_view::rows(ps.store(), ps.local_state(), &me, &names, crate::identity::now_secs())
}

/// Where a connection to `host:port` goes when `host` names a service of
/// another device: that device's name and the port the name implies
/// (`services_view::implied_port`). `None`: not a service name, or one of
/// this device's own.
pub(crate) fn service_target(host: &str, port: u16) -> Option<(String, u16)> {
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::dns::Lookup;
    let config_dir = crate::settings::config_dir();
    // Only a store that is there: a look never makes one.
    if !PersistentAccessStore::has_files(&config_dir) {
        return Default::default();
    }
    let (Ok(me), Ok(ps)) = (crate::overlay::existing_pubkey_bytes().ok_or(()), PersistentAccessStore::open_shared(&config_dir)) else {
        return None;
    };
    let names: std::collections::BTreeMap<[u8; 32], String> =
        crate::device_names::known_devices().into_iter().filter_map(|k| Some((k.key?, k.name))).collect();
    let zone = filament_peerloop::services_view::zone(ps.store(), ps.local_state(), &me, &names, crate::identity::now_secs());
    match zone.lookup(host) {
        Lookup::Service(e, s) if zone.own().is_none_or(|own| own.v6 != e.v6) => {
            Some((e.name.clone(), filament_peerloop::services_view::implied_port(port, s)))
        }
        _ => None,
    }
}

/// One service as a line, `tunlion doctor` style: the name to open, then
/// the core's words for where it is and who may use it. Pure.
pub(crate) fn service_line(r: &filament_peerloop::services_view::ServiceRow, width: usize) -> String {
    let pad = width.saturating_sub(r.name.chars().count());
    format!("    http://{}{}  {}", r.name, " ".repeat(pad), r.said)
}

/// Where this device serves its shared `port` locally: the target `expose`
/// saved for it. `None`: no binding, so the port is not shared here and the
/// front door forwards a name for it nowhere.
pub fn local_target(port: u16) -> Option<String> {
    load().into_iter().find(|b| b.port == port).map(|b| b.target)
}

fn save(bindings: &[Binding]) -> Result<()> {
    let p = expose_path();
    // Atomic replace (SecretFile also creates the directory, owner-only) so a concurrent daemon read never sees a half-written file.
    crate::platform::SecretFile::write_str(&p, &serde_json::to_string_pretty(bindings)?)?;
    Ok(())
}

/// `--to` resolves to a `host:port` target: absent => `127.0.0.1:<port>`; a bare
/// number => `127.0.0.1:<number>`; a bare host => `<host>:<port>`; otherwise the
/// verbatim `host:port`.
fn resolve_target(port: u16, to: &Option<String>) -> String {
    match to {
        None => format!("127.0.0.1:{port}"),
        Some(s) => {
            if let Ok(p) = s.parse::<u16>() {
                format!("127.0.0.1:{p}")
            } else if s.contains(':') {
                s.clone()
            } else {
                format!("{s}:{port}")
            }
        }
    }
}

/// `--peer mine`: every live member of the owner's mesh, owner-enrolled or
/// key-joined (the engine's `Grantee::All` decides at packet arrival).
pub(crate) const PEER_MINE: &str = "mine";

pub(crate) fn is_keyword(peer: &str, kw: &str) -> bool {
    peer.trim().eq_ignore_ascii_case(kw)
}

/// Who a known device is, to the share picker and the scope line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// One of this owner's own devices.
    Own,
    /// Someone else's device.
    Person,
    /// A CI runner or other short-lived device.
    Runner,
}

/// A device that could be allowed to reach a published port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reacher {
    pub(crate) name: String,
    pub(crate) key: [u8; 32],
    pub(crate) kind: Kind,
}

/// The kind a device's section is, to the share picker: the section
/// `devices` lists it under (`device_view::record_section`), never a rule of
/// its own. A runner is never `mine`; the owner's own devices are; anyone
/// else's, paired or not yet certified, is a person's. Pure.
pub(crate) fn kind_of(section: crate::device_section::Section) -> Kind {
    use crate::device_section::Section;
    match section {
        Section::Ephemeral => Kind::Runner,
        Section::Fleet => Kind::Own,
        Section::External | Section::Paired | Section::NeedsReview => Kind::Person,
    }
}

/// The devices this one knows a key for, own devices first, then people,
/// then runners, each by name. This device, removed devices and runners
/// whose time has ended are left out.
pub(crate) fn reachers() -> Vec<Reacher> {
    let me = crate::overlay::existing_pubkey_bytes();
    let now = crate::identity::now_secs();
    let mut out: Vec<Reacher> = crate::devices_store::store()
        .devices_records()
        .iter()
        .filter(|r| !filament_peerloop::recv::store::record_is_revoked(r))
        .filter(|r| !filament_peerloop::recv::store::ephemeral_record_ended(r, now))
        .filter_map(|r| {
            let name = filament_peerloop::recv::store::record_label(&r)?.to_string();
            // The record's own key; only a record with no certificate is
            // looked up, by the one name resolver.
            let key = crate::device_names::record_key(r).or_else(|| crate::owner_proof::resolve_expose_peer_device_key(&name))?;
            if Some(key) == me {
                return None;
            }
            // Not listed (the owner removed it): not offered either.
            let kind = kind_of(crate::device_view::record_section(r, Some(key))?);
            Some(Reacher { name, key, kind })
        })
        .collect();
    sort_reachers(&mut out);
    out
}

/// Own devices, then people, then runners; by name within each. Pure.
pub(crate) fn sort_reachers(r: &mut [Reacher]) {
    let rank = |k: Kind| match k {
        Kind::Own => 0,
        Kind::Person => 1,
        Kind::Runner => 2,
    };
    r.sort_by(|a, b| rank(a.kind).cmp(&rank(b.kind)).then_with(|| a.name.cmp(&b.name)));
}

/// The keys `--peer mine` grants: the owner's own devices. Pure.
pub(crate) fn own_keys(reachers: &[Reacher]) -> Vec<[u8; 32]> {
    reachers.iter().filter(|r| r.kind == Kind::Own).map(|r| r.key).collect()
}

/// Who can reach a port, in words: device names, or `mine`. A binding saved
/// before `--peer` was required (no peers at all) is `mine`. Pure.
pub(crate) fn reach_text(peers: &Option<Vec<String>>) -> String {
    match peers {
        Some(p) if !p.is_empty() => p
            .iter()
            .map(|x| if is_keyword(x, PEER_MINE) { PEER_MINE.to_string() } else { x.trim().to_string() })
            .collect::<Vec<_>>()
            .join(", "),
        _ => PEER_MINE.to_string(),
    }
}

/// The `--to` part of a command that keeps `target` as it is, or nothing for
/// the default target. Pure.
fn to_arg(port: u16, target: &str) -> String {
    if target == resolve_target(port, &None) {
        String::new()
    } else {
        format!(" --to {target}")
    }
}

/// `--peer name:<device>` names a device whose name is a keyword (a device
/// called `mine`); the prefix is never part of a device name.
pub(crate) const NAME_PREFIX: &str = "name:";

/// The device name a `--peer` value names, with any `name:` prefix removed.
/// Pure.
pub(crate) fn peer_name(peer: &str) -> &str {
    let p = peer.trim();
    p.strip_prefix(NAME_PREFIX).map(str::trim).unwrap_or(p)
}

/// The `--peer` value that names device `name`: with the `name:` prefix
/// when the name is a keyword. Pure.
pub(crate) fn peer_arg(name: &str) -> String {
    if is_keyword(name, PEER_MINE) {
        format!("{NAME_PREFIX}{name}")
    } else {
        name.to_string()
    }
}

/// The command that publishes `b` again exactly as saved: its port, its
/// target when not the default, and who can reach it (`mine` for a binding
/// saved with no `--peer`). Pure.
pub(crate) fn rerun_command(b: &Binding) -> String {
    let peers = match &b.peers {
        Some(p) if !p.is_empty() => p.join(","),
        _ => PEER_MINE.to_string(),
    };
    format!("tunlion expose {}{} --peer {peers}", b.port, to_arg(b.port, &b.target))
}

/// The refusal for `expose <port>` with no `--peer` where nothing can ask
/// (a pipe, a script, `--json`): what happened, then a command that works,
/// naming one of the owner's own devices when there is one. Pure.
pub(crate) fn refusal_text(port: u16, target: &str, reachers: &[Reacher]) -> String {
    let who = reachers
        .iter()
        .find(|r| r.kind == Kind::Own)
        .map(|r| peer_arg(&r.name))
        .unwrap_or_else(|| "<device>".to_string());
    format!(
        "Nothing was published. Say who can reach it:  tunlion expose {port}{} --peer {who}",
        to_arg(port, target)
    )
}

/// One row of the share picker. Pure.
pub(crate) fn picker_row(r: &Reacher, ticked: bool, width: usize) -> String {
    let what = match r.kind {
        Kind::Own => "your device",
        Kind::Person => "someone else's device",
        Kind::Runner => "CI runner",
    };
    let pad = width.saturating_sub(r.name.chars().count());
    format!("[{}] {}{}  {what}", if ticked { "x" } else { " " }, r.name, " ".repeat(pad))
}

/// The finish row: what choosing it publishes. Pure.
pub(crate) fn finish_row(chosen: usize) -> String {
    if chosen == 0 {
        "Publish (tick at least one device first)".to_string()
    } else {
        format!("Publish to {chosen} device{}", if chosen == 1 { "" } else { "s" })
    }
}

/// The picker's starting ticks: the owner's own devices, nothing else. Pure.
pub(crate) fn initial_ticks(reachers: &[Reacher]) -> Vec<bool> {
    reachers.iter().map(|r| r.kind == Kind::Own).collect()
}

/// What `--peer` saves for the picker's answer: `mine` for exactly the owner's own devices (so the list reads
/// "mine"), with any other ticked device by name. `None` when nothing is
/// ticked. Pure.
pub(crate) fn peers_from_ticks(reachers: &[Reacher], ticks: &[bool]) -> Option<Vec<String>> {
    let own: Vec<usize> = (0..reachers.len()).filter(|i| reachers[*i].kind == Kind::Own).collect();
    let all_own = !own.is_empty() && own.iter().all(|i| ticks.get(*i) == Some(&true));
    let mut out = Vec::new();
    if all_own {
        out.push(PEER_MINE.to_string());
    }
    for (i, r) in reachers.iter().enumerate() {
        if ticks.get(i) == Some(&true) && !(all_own && r.kind == Kind::Own) {
            out.push(peer_arg(&r.name));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The share picker: who may reach `target` once it is published. Built on
/// the shared picker (`codeentry::pick_opts`): own devices (ticked), then
/// people. Enter on a row ticks or unticks it, and
/// the finish row (selected to start, so Enter alone takes
/// the preselected own devices) publishes. Esc leaves with nothing
/// published; Ctrl-C exits 130.
fn pick_audience(port: u16, target: &str, reachers: &[Reacher]) -> Result<Option<Vec<String>>> {
    use crate::codeentry::{pick_opts, Collapse, PickOpts, Picked};
    ui::say(&format!("  {target} on this device's mesh address, as port {port}."));
    // Runners are not offered one by one (`--peer <runner>` still names one).
    let reachers: Vec<Reacher> = reachers.iter().filter(|r| r.kind != Kind::Runner).cloned().collect();
    let reachers = reachers.as_slice();
    let width = reachers.iter().map(|r| r.name.chars().count()).max().unwrap_or(0);
    let mut ticks = initial_ticks(reachers);
    let finish = reachers.len();
    let mut sel = finish;
    loop {
        let chosen = ticks.iter().filter(|t| **t).count();
        let mut rows: Vec<String> = reachers.iter().zip(&ticks).map(|(r, t)| picker_row(r, *t, width)).collect();
        rows.push(finish_row(chosen));
        let opts = PickOpts { collapse: Some(Collapse::Erase), initial: sel, ..Default::default() };
        match pick_opts("Who can reach it (Enter ticks a device)", &rows, opts)? {
            Picked::Item(i) if i < finish => {
                ticks[i] = !ticks[i];
                sel = i;
            }
            Picked::Item(_) => match peers_from_ticks(reachers, &ticks) {
                Some(p) => return Ok(Some(p)),
                None => sel = finish,
            },
            Picked::Interrupted => crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED),
            Picked::Key(_) | Picked::Cancelled => return Ok(None),
        }
    }
}

/// Should `expose` ask who can reach the port? Only at a terminal (stdin and
/// stderr both), never under `--json` or `--no-interactive`.
pub(crate) fn can_ask(interactive: bool) -> bool {
    use std::io::IsTerminal;
    interactive && std::io::stderr().is_terminal()
}

/// Ask for the service's name, offering `suggested`: Enter accepts it, or
/// type another. A name that cannot be one is refused in one sentence and
/// asked again. `None`: the person left.
fn ask_name(suggested: &str) -> Result<Option<String>> {
    use crate::codeentry::{read_line, LineAnswer, LineOpts};
    loop {
        let prompt = format!("  Name  {suggested}  (Enter keeps it, or type another): ");
        match read_line(&prompt, LineOpts::default())? {
            LineAnswer::Line(l) if l.trim().is_empty() => return Ok(Some(suggested.to_string())),
            LineAnswer::Line(l) => match filament_peerloop::share_name::problem(l.trim()) {
                None => return Ok(Some(filament_peerloop::dns::canonical(l.trim()))),
                Some(why) => ui::say(&ui::paint(ui::Tone::Warn, &format!("  {why}"))),
            },
            LineAnswer::Cancelled => return Ok(None),
            LineAnswer::Interrupted => crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED),
        }
    }
}

/// `tunlion expose [<port>] [<name>] [--to <host:port>] [--peer a,b|mine] [--list]`.
pub async fn expose_cmd(
    port: Option<u16>,
    name: Option<String>,
    to: Option<String>,
    peers: Vec<String>,
    list: bool,
    ui_caps: &crate::UiCapability,
) -> Result<()> {
    if list || port.is_none() {
        return print_list(ui_caps, list).await;
    }
    let port = port.unwrap();
    if port == filament_peerloop::services_view::HTTP_PORT || port == filament_peerloop::services_view::TLS_PORT {
        crate::bail_usage!(
            "Port {port} on the mesh address is where names without a port arrive. Share the service on another port and open it by name:  tunlion expose 8080 --to 127.0.0.1:{port}"
        );
    }
    let existing = load().into_iter().find(|b| b.port == port);
    let target = match (&to, &existing) {
        (None, Some(b)) => b.target.clone(),
        _ => resolve_target(port, &to),
    };
    if let Some(why) = name.as_deref().and_then(filament_peerloop::share_name::problem) {
        crate::bail_usage!("{why}");
    }
    // Nothing can ask who may reach a new share: say so, with a command that
    // works, before anything is opened.
    let interactive = can_ask(ui_caps.interactive);
    if peers.iter().all(|p| p.trim().is_empty()) && !interactive && existing.is_none() {
        crate::bail_usage!("{}", refusal_text(port, &target, &reachers()));
    }
    // What this port is shared as now, read from the store when there is one
    // (with none, the share is refused at the write below, as before).
    let (current, audience) = {
        use filament_peerloop::access_store::PersistentAccessStore;
        let dir = crate::settings::config_dir();
        match (PersistentAccessStore::has_files(&dir), crate::overlay::existing_pubkey_bytes()) {
            (true, Some(me)) => match PersistentAccessStore::open_shared(&dir) {
                Ok(ps) => (
                    crate::owner_proof::shared_name_of(&ps, &me, port),
                    crate::owner_proof::share_audience(&ps, &me, port),
                ),
                Err(_) => (None, Vec::new()),
            },
            _ => (None, Vec::new()),
        }
    };
    let reachers = reachers();
    let peers: Vec<String> = peers.into_iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    // Who may reach it: as named; else, for a port already shared, the same
    // devices as now (a rename keeps them); else asked, or refused.
    let (peers, grantees) = if !peers.is_empty() {
        let g = crate::owner_proof::expose_grantees(Some(&peers))?;
        (peers, g)
    } else if let (Some(b), false) = (&existing, audience.is_empty()) {
        (b.peers.clone().unwrap_or_else(|| vec![PEER_MINE.to_string()]), audience)
    } else if interactive {
        match pick_audience(port, &target, &reachers)? {
            Some(p) => {
                let g = crate::owner_proof::expose_grantees(Some(&p))?;
                (p, g)
            }
            None => {
                ui::say(&ui::paint(ui::Tone::Dim, "  Nothing was published."));
                return Err(crate::policy::cancelled());
            }
        }
    } else {
        crate::bail_usage!("{}", refusal_text(port, &target, &reachers));
    };
    // The name: as typed; else the one it is shared under; else the one the
    // port suggests (Enter accepts it at a terminal).
    let name = match (name, current.filter(|c| !c.starts_with("port-"))) {
        (Some(n), _) => filament_peerloop::dns::canonical(&n),
        (None, Some(c)) => c,
        (None, None) => {
            let suggested = filament_peerloop::share_name::suggest(&crate::platform::listeners::facts(port, &target).await);
            if interactive {
                match ask_name(&suggested)? {
                    Some(n) => n,
                    None => {
                        ui::say(&ui::paint(ui::Tone::Dim, "  Nothing was published."));
                        return Err(crate::policy::cancelled());
                    }
                }
            } else {
                suggested
            }
        }
    };
    // A share lives in the access store: with none, refuse before saying or
    // saving anything.
    let (mut ps, id) = crate::owner_proof::open_store_for_share()?;
    let me = id.public_key_bytes();
    ui::say(&format!("  Publishing {target} as {name} (port {port}), reachable by {}.", reach_text(&Some(peers.clone()))));
    let peers = Some(peers);

    let binding = Binding { port, target: target.clone(), peers: peers.clone() };
    // The command that repeats this one exactly, for the hints below: plain
    // `expose <port>` asks or refuses now, so it must carry `--peer`.
    let rerun = rerun_command(&binding);
    // The port is a share: this device publishes it under its name and grants
    // connect to exactly the peers named (`mine` is each of the owner's own
    // devices, live), before any listener exists. A name with no known key
    // refused the whole command above rather than widening or silently
    // narrowing the share.
    crate::owner_proof::share_in_store(&mut ps, me, |m| id.sign(m).to_vec(), port, &name, &grantees)?;
    drop(ps);
    let _ = crate::ctl::try_access_sync().await;
    let mut cfg = load();
    cfg.retain(|b| b.port != port);
    cfg.push(binding.clone());
    cfg.sort_by_key(|b| b.port);
    save(&cfg)?;

    // Bind BEFORE saying success. `expose.json` is a REQUEST; only the daemon's
    // `expose-bound.json` is evidence that a listener exists. This command used
    // to print the success glyph right after writing the request, so an
    // automation saw "done" while `expose --list` (and every dial) had nothing.
    let Some(daemon) = crate::daemon_alive() else {
        return Err(anyhow::anyhow!(
            "expose :{port} was saved but NOT bound: there is no running tunlion daemon, so no \
             live L3 endpoint can bind it. Start one with `tunlion up` (or `tunlion up --userspace` \
             when this host has no usable TUN) and run `{rerun}` again."
        ));
    };

    // The unix control socket is a fast wake; the bound record is the truth on
    // every platform (Windows has no control socket).
    notify_daemon().await;
    let state = wait_for_bind(daemon, &binding, std::time::Duration::from_secs(6)).await;
    match state {
        BindOutcome::Bound => {
            let bound = bound_state(Some(daemon));
            let at = where_text(&bound, port);
            ui::say(&format!(
                "  {} expose :{port} {} {}  ({}) {}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::glyph_arrow(),
                target,
                reach_text(&peers),
                ui::paint(ui::Tone::Dim, &format!("[bound on the overlay, daemon pid {daemon}]")),
            ));
            if !at.is_empty() {
                ui::say(&ui::paint(ui::Tone::Dim, &format!("    listening on {at}")));
            }
            ui::say(&format!("    open it by name: http://{name}"));
            // Without a TUN, peers reach this port as <this-device> through
            // their SOCKS proxy, and this side reaches theirs the same way; say how.
            if let Some(p) = crate::proxy_state::current() {
                ui::say(&crate::proxy_state::mesh_hint(&p));
            }
            Ok(())
        }
        BindOutcome::Failed(why) => Err(anyhow::anyhow!(
            "expose :{port} failed to bind on the overlay: {why}. It was saved in expose.json and \
             will be retried when the daemon next reconciles; fix the cause and rerun `{rerun}`."
        )),
        BindOutcome::NoEndpoint => {
            let l3 = crate::l3_state::current().await;
            let reason = l3["reason"].as_str().unwrap_or("no live L3 endpoint");
            let mode = l3["mode"].as_str().unwrap_or("none");
            Err(anyhow::anyhow!(
                "expose :{port} was saved but NOT bound: the daemon has no live L3 endpoint \
                 (state={}, mode={mode}). {reason}. Start L3 with `tunlion set tun-addr auto` and \
                 `tunlion up` (or `tunlion up --userspace` when no TUN is available), then rerun \
                 `{rerun}`.",
                l3["state"].as_str().unwrap_or("down"),
            ))
        }
        BindOutcome::TimedOut => Err(anyhow::anyhow!(
            "expose :{port} was saved but NOT bound within 6s: the daemon (pid {daemon}) did not \
             report a listener. Check `tunlion expose --list` and the daemon log; an L3 endpoint \
             that is not ready cannot bind, and this command will not claim it did."
        )),
    }
}

/// The result of waiting for the daemon to bind one port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindOutcome {
    Bound,
    Failed(String),
    /// The daemon answered but has no live L3 endpoint at all.
    NoEndpoint,
    TimedOut,
}

/// Decide from the daemon's record. Pure, so every branch is testable without
/// a listener. The EXACT binding must be present: an old listener on the same
/// port (a replaced target) is not this request's proof.
pub fn classify_bind(state: &BoundState, want: &Binding, l3_ready: bool) -> BindOutcome {
    // LIVE ENDPOINT FIRST. A stale bound record (a previous daemon incarnation,
    // or a listener from before L3 went away) must never turn a saved-only
    // request into success. `ready` is the daemon's own proof that bind/dial can
    // work; the record alone is history.
    if !l3_ready {
        return BindOutcome::NoEndpoint;
    }
    if state.bindings.get(&want.port) == Some(want) {
        return BindOutcome::Bound;
    }
    if let Some(why) = state.errors.get(&want.port) {
        return BindOutcome::Failed(why.clone());
    }
    BindOutcome::TimedOut
}

/// Poll the daemon's bound record until THIS binding is bound or failed. The
/// daemon reconciles expose.json on a 1s tick (and immediately on the unix
/// control socket), so this is a short wait, not the source of truth.
pub async fn wait_for_bind(
    daemon: u32,
    want: &Binding,
    timeout: std::time::Duration,
) -> BindOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let state = bound_state(Some(daemon));
        let l3_ready = crate::l3_state::is_ready(&crate::l3_state::read_file_for(Some(daemon)));
        let outcome = classify_bind(&state, want, l3_ready);
        if outcome != BindOutcome::TimedOut || tokio::time::Instant::now() >= deadline {
            return outcome;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// `tunlion unexpose <port>`.
pub async fn unexpose_cmd(port: u16) -> Result<()> {
    let mut cfg = load();
    let before = cfg.len();
    cfg.retain(|b| b.port != port);
    if cfg.len() == before {
        ui::say(&ui::paint(ui::Tone::Dim, &format!("  :{port} was not exposed")));
        return Ok(());
    }
    // The share leaves the store first; with no store this refuses and
    // expose.json is left as it is.
    let (mut ps, id) = crate::owner_proof::open_store_for_share()?;
    crate::owner_proof::unshare_in_store(&mut ps, id.public_key_bytes(), |m| id.sign(m).to_vec(), port)?;
    drop(ps);
    save(&cfg)?;
    let _ = crate::ctl::try_access_sync().await;
    ui::say(&format!("  {} stopped exposing :{port}", ui::paint(ui::Tone::Ok, ui::glyph_ok())));
    notify_daemon().await;
    Ok(())
}

/// Ports on this host worth sharing that are not shared yet, each with the
/// name it would be offered under: "found 3 things you could share". Never
/// shares anything.
pub(crate) async fn discover() -> Vec<(u16, String)> {
    use filament_peerloop::share_name::{suggest, worth_offering, Facts};
    let shared: Vec<u16> = load().iter().map(|b| b.port).collect();
    let (listening, containers) =
        tokio::join!(crate::platform::listeners::listening(), crate::platform::listeners::containers());
    let candidates: Vec<Facts> = listening
        .into_iter()
        .filter(|(p, _)| !shared.contains(p))
        .map(|(port, process)| Facts { port, process, container: containers.get(&port).cloned(), title: None })
        .filter(worth_offering)
        .collect();
    // A title only from a listener that may speak HTTP: nothing else is
    // sent `GET /`.
    let titles = futures_util::future::join_all(candidates.iter().map(|f| async move {
        if filament_peerloop::share_name::looks_http(f) {
            crate::platform::listeners::page_title_at(f.port).await
        } else {
            None
        }
    }))
    .await;
    candidates.into_iter().zip(titles).map(|(f, title)| (f.port, suggest(&Facts { title, ..f }))).collect()
}

/// `tunlion expose` with no port (or `--list`): the named services, this
/// device's shared ports with where they are served, and what could be
/// shared. At a terminal, pick one of those to share it (its name is asked,
/// the suggestion accepted with Enter).
async fn print_list(ui_caps: &crate::UiCapability, list_only: bool) -> Result<()> {
    let services = services_here();
    if ui_caps.json {
        // What a window renders: the same rows, and what could be shared
        // with the name each would be offered under.
        let found: Vec<serde_json::Value> =
            discover().await.into_iter().map(|(port, name)| serde_json::json!({"port": port, "name": name})).collect();
        crate::render::json_line_value(&serde_json::json!({"services": services, "found": found}));
        return Ok(());
    }
    if !services.is_empty() {
        let width = services.iter().map(|r| r.name.chars().count()).max().unwrap_or(0);
        ui::say("  services");
        for r in &services {
            ui::say(&service_line(r, width));
        }
    }
    let found = discover().await;
    let cfg = load();
    if !cfg.is_empty() {
        print_bound(&cfg).await;
    }
    if found.is_empty() {
        if cfg.is_empty() && services.is_empty() {
            ui::say(&ui::paint(ui::Tone::Dim, "  nothing shared, and nothing found listening here to share"));
        }
        return Ok(());
    }
    let rows: Vec<String> = found.iter().map(|(p, n)| format!("{n}  port {p}")).collect();
    let noun = if found.len() == 1 { "thing" } else { "things" };
    if list_only || !can_ask(ui_caps.interactive) {
        ui::say(&format!("  found {} {noun} you could share", found.len()));
        for (p, n) in &found {
            ui::say(&format!("    {n}  port {p}  {}", ui::paint(ui::Tone::Dim, &format!("tunlion expose {p} {n}"))));
        }
        return Ok(());
    }
    use crate::codeentry::{pick_opts, PickOpts, Picked};
    match pick_opts(&format!("Found {} {noun} you could share", found.len()), &rows, PickOpts::default())? {
        Picked::Item(i) => Box::pin(expose_cmd(Some(found[i].0), None, None, Vec::new(), false, ui_caps)).await,
        Picked::Interrupted => crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED),
        Picked::Key(_) | Picked::Cancelled => Ok(()),
    }
}

/// Each shared port with where the daemon serves it (or why not).
async fn print_bound(cfg: &[Binding]) {
    let cfg = cfg.to_vec();
    let daemon = crate::daemon_alive();
    let state = bound_state(daemon);
    let l3 = crate::l3_state::current().await;
    let l3_ready = crate::l3_state::is_ready(&l3);
    ui::say("  exposed on this device's overlay addresses:");
    for b in cfg {
        // Distinguish REQUESTED from SERVED. Printing "exposed" for a port that
        // never bound is what let addr+expose look trustworthy with no endpoint.
        let bound = crate::expose::bound_now(&state, &b, l3_ready);
        let mark = if bound {
            ui::paint(ui::Tone::Ok, "[bound]").to_string()
        } else if let Some(why) = state.errors.get(&b.port) {
            ui::paint(ui::Tone::Err, &format!("[NOT bound: {why}]")).to_string()
        } else if daemon.is_none() {
            ui::paint(ui::Tone::Warn, "[NOT bound: no running daemon]").to_string()
        } else if !l3_ready {
            ui::paint(ui::Tone::Warn, "[NOT bound: no live L3 endpoint]").to_string()
        } else if state.bindings.contains_key(&b.port) {
            ui::paint(ui::Tone::Warn, "[NOT bound: old target still serving]").to_string()
        } else {
            ui::paint(ui::Tone::Warn, "[NOT bound: no live listener]").to_string()
        };
        ui::say(&format!(
            "    :{} {} {}  (reachable by {}) {mark}",
            b.port,
            ui::glyph_arrow(),
            b.target,
            reach_text(&b.peers)
        ));
        if bound {
            let at = where_text(&state, b.port);
            if !at.is_empty() {
                ui::say(&ui::paint(ui::Tone::Dim, &format!("      on {at}")));
            }
        }
    }
}

/// Push the change to the running daemon; fall back to a clear "next up" note.
async fn notify_daemon() {
    let line = match crate::ctl::try_reload_expose().await {
        crate::ctl::DaemonReply::Answered(v) if v["live"].as_bool() == Some(true) => {
            let n = v["count"].as_u64().unwrap_or(0);
            format!("  applied to the running daemon ({n} port(s) bound on the overlay)")
        }
        crate::ctl::DaemonReply::Answered(_) => {
            "  saved; the daemon has no L3 overlay up (run: tunlion set tun-addr auto, then tunlion up)".to_string()
        }
        crate::ctl::DaemonReply::Refused(why) => format!("  saved; the running daemon did not apply it ({why}); it takes effect on next `tunlion up`"),
        crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => "  saved; takes effect on next `tunlion up`".to_string(),
        crate::ctl::DaemonReply::NoAnswer(why) => {
            format!("  saved, NOT applied: {}; restart the daemon to apply it", why.sentence())
        }
    };
    ui::say(&ui::paint(ui::Tone::Dim, &line));
}

// -------------------------------------------------------------- daemon side --
// The actual listeners live in the daemon and bind the overlay address, so they
// need the L3 manager, which is Linux-only (the TUN overlay is Linux-only).

#[cfg(l3)]
pub use imp::Exposer;

#[cfg(l3)]
mod imp {
    use super::{load, Binding};
    use anyhow::Result;
    use filament_peerloop::mesh::MeshTunnel;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Arc;
    use tokio::net::TcpStream;
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;

    /// A listen on one overlay address is local work; past this it is stuck,
    /// and reconcile (which holds the served-port lock) moves on without it.
    const BIND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    /// How long a connection waits for the local target to accept.
    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Per port, the overlay addresses it listens on and, per address that
    /// did not bind, why. Both sorted, so the same state is the same record.
    pub(super) type AddrMap = std::collections::BTreeMap<u16, Vec<String>>;
    pub(super) type AddrErrors = std::collections::BTreeMap<u16, std::collections::BTreeMap<String, String>>;

    /// Record the ports THIS daemon has bound right now, plus why any requested
    /// port failed (see `bound_state`). An error is evidence, not a log line: the
    /// `expose` command reads it to fail loudly instead of claiming success.
    /// This is the record's text, with the maps in port order so the same state
    /// always reads the same (`record_bound` compares it). Pure.
    pub(super) fn bound_record(
        ports: &[u16],
        bindings: &HashMap<u16, Binding>,
        errors: &HashMap<u16, String>,
        addrs: &AddrMap,
        addr_errors: &AddrErrors,
    ) -> String {
        let bindings: std::collections::BTreeMap<_, _> = bindings.iter().collect();
        let errors: std::collections::BTreeMap<_, _> = errors.iter().collect();
        serde_json::json!({
            "pid": std::process::id(),
            "ports": ports,
            "bindings": bindings,
            "errors": errors,
            "addrs": addrs,
            "addrErrors": addr_errors,
        })
        .to_string()
    }

    /// Write the record unless it is what this process last wrote. The daemon
    /// reconciles every second, and rewriting the same record each time (a
    /// tmp write, an fsync and a rename, inline in the event loop) held the
    /// loop for as long as the disk took: 190 ms typical with only the disk
    /// loaded, 740 ms at worst (chaos finding ccf732bf9d, O11).
    fn record_bound(last: &mut Option<String>, text: String) {
        if last.as_deref() == Some(text.as_str()) {
            return;
        }
        match crate::platform::SecretFile::write_str(&super::bound_path(), &text) {
            Ok(()) => *last = Some(text),
            Err(e) => crate::ui::debug(&format!("tunlion: could not record the bound expose ports: {e}")),
        }
    }

    /// One exposed port: the binding that spawned it, and one listener task
    /// per overlay address it is bound on.
    struct Served {
        binding: Binding,
        on: HashMap<IpAddr, JoinHandle<()>>,
    }

    /// Owns the live overlay listeners (one per exposed port and overlay
    /// address) and reconciles them against `expose.json` and the device's
    /// current overlay addresses on demand.
    pub struct Exposer {
        l3: Arc<dyn MeshTunnel>,
        active: Mutex<HashMap<u16, Served>>,
        /// The bound record this process last wrote (see `record_bound`).
        recorded: std::sync::Mutex<Option<String>>,
        /// The bind failures last said, so a failure retried every second is
        /// said once, and again only when it changes.
        said: std::sync::Mutex<std::collections::BTreeMap<(u16, IpAddr), String>>,
    }

    impl Exposer {
        pub fn new(l3: Arc<dyn MeshTunnel>) -> Arc<Exposer> {
            Arc::new(Exposer {
                l3,
                active: Mutex::new(HashMap::new()),
                recorded: std::sync::Mutex::new(None),
                said: std::sync::Mutex::new(Default::default()),
            })
        }

        /// Differential reconcile against `expose.json` and the device's
        /// overlay addresses (`MeshTunnel::listen_addrs`, read now, so a port
        /// follows an address that appears or goes away): leave unchanged
        /// listeners serving untouched, drop removed/changed ports and
        /// addresses the device no longer has (awaiting each task's exit so its
        /// socket is released before any rebind), then bind every wanted
        /// address not yet bound, retrying a failed one on the next tick.
        /// In-flight proxied connections are separate tasks and survive.
        /// Returns the port count now bound on at least one address.
        pub async fn reconcile(self: &Arc<Self>) -> usize {
            let want: HashMap<u16, Binding> = load().into_iter().map(|b| (b.port, b)).collect();
            let addrs = self.l3.listen_addrs();
            let mut active = self.active.lock().await;
            // Every exposed port relays to a target off the overlay, so the
            // gate asks it as a localhost port (a share or shell), never by the
            // LAN rule. Record a port before its listener binds; clear it only
            // after its listener is gone.
            let relayed = |active: &HashMap<u16, Served>| {
                want.keys().chain(active.keys()).copied().collect::<Vec<u16>>()
            };
            filament_peerloop::access_gate::set_relayed_ports(relayed(&active));
            // Drop ports that are gone or whose binding changed. AWAIT the task
            // after abort so the listening socket is fully closed before we might
            // rebind the same overlay addr:port below (abort alone is async, so an
            // immediate rebind would race and fail with "address in use").
            let stale: Vec<u16> = active
                .iter()
                .filter(|(p, s)| want.get(p) != Some(&s.binding))
                .map(|(p, _)| *p)
                .collect();
            for p in stale {
                if let Some(s) = active.remove(&p) {
                    for (_, jh) in s.on {
                        jh.abort();
                        let _ = jh.await;
                    }
                }
            }
            let mut errors: HashMap<u16, String> = HashMap::new();
            let mut addr_errors: AddrErrors = Default::default();
            let mut failures: std::collections::BTreeMap<(u16, IpAddr), String> = Default::default();
            for (port, b) in want.iter() {
                let have: Vec<IpAddr> = active.get(port).map(|s| s.on.keys().copied().collect()).unwrap_or_default();
                let (bind, gone) = super::addr_plan(&addrs, &have);
                if let Some(s) = active.get_mut(port) {
                    for a in gone {
                        if let Some(jh) = s.on.remove(&a) {
                            jh.abort();
                            let _ = jh.await;
                        }
                    }
                }
                for a in bind {
                    match self.clone().spawn(b.clone(), a).await {
                        Ok(jh) => {
                            active
                                .entry(*port)
                                .or_insert_with(|| Served { binding: b.clone(), on: HashMap::new() })
                                .on
                                .insert(a, jh);
                        }
                        Err(e) => {
                            let why = e.to_string();
                            addr_errors.entry(*port).or_default().insert(a.to_string(), why.clone());
                            failures.insert((*port, a), why);
                        }
                    }
                }
                if active.get(port).is_none_or(|s| s.on.is_empty()) {
                    active.remove(port);
                    let why = match addr_errors.get(port) {
                        Some(m) if !m.is_empty() => m.iter().map(|(a, w)| format!("{a}: {w}")).collect::<Vec<_>>().join("; "),
                        _ => "this device has no overlay address".to_string(),
                    };
                    errors.insert(*port, why);
                }
            }
            {
                let mut said = self.said.lock().unwrap_or_else(|p| p.into_inner());
                for ((port, a), why) in &failures {
                    if said.get(&(*port, *a)) != Some(why) {
                        crate::ui::say(&crate::ui::paint(
                            crate::ui::Tone::Warn,
                            &format!("  expose :{port} could not listen on {a}: {why}"),
                        ));
                    }
                }
                *said = failures;
            }
            filament_peerloop::access_gate::set_relayed_ports(relayed(&active));
            let mut ports: Vec<u16> = active.keys().copied().collect();
            ports.sort_unstable();
            let bindings: HashMap<u16, Binding> =
                active.iter().map(|(p, s)| (*p, s.binding.clone())).collect();
            let bound_addrs: AddrMap = active
                .iter()
                .map(|(p, s)| {
                    let mut v: Vec<IpAddr> = s.on.keys().copied().collect();
                    v.sort_by_key(|a| (a.is_ipv4(), *a));
                    (*p, v.iter().map(|a| a.to_string()).collect())
                })
                .collect();
            let text = bound_record(&ports, &bindings, &errors, &bound_addrs, &addr_errors);
            record_bound(&mut self.recorded.lock().unwrap_or_else(|p| p.into_inner()), text);
            active.len()
        }

        async fn spawn(self: Arc<Self>, b: Binding, addr: IpAddr) -> Result<JoinHandle<()>> {
            // Mode-agnostic listen on ONE overlay address: a kernel TcpListener
            // bound to it, or the userspace smoltcp listener (TUN-free). The
            // accept + splice below is identical either way.
            let listener = tokio::time::timeout(BIND_TIMEOUT, self.l3.bind_on(addr, b.port))
                .await
                .map_err(|_| anyhow::anyhow!("listening on {addr} took longer than {BIND_TIMEOUT:?}"))?
                .map_err(|e| anyhow::anyhow!(e))?;
            let jh = tokio::spawn(async move {
                loop {
                    // Who may connect was decided at the packet layer.
                    let (mut inbound, _src) = match listener.accept().await {
                        Ok(x) => x,
                        // Transient accept error (fd pressure): back off, keep serving.
                        Err(_) => {
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    let target = b.target.clone();
                    tokio::spawn(async move {
                        if let Ok(Ok(mut up)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target)).await {
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut up).await;
                        }
                        // target down => connection drops (clean refused to the peer)
                    });
                }
            });
            Ok(jh)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_same_bound_state_always_makes_the_same_record() {
            // record_bound skips a write equal to the last one, so a record
            // must not depend on HashMap iteration order.
            let b = |port: u16| Binding { port, target: format!("127.0.0.1:{port}"), peers: None };
            let ports: Vec<u16> = (8000..8016).collect();
            let fwd: HashMap<u16, Binding> = ports.iter().map(|p| (*p, b(*p))).collect();
            let rev: HashMap<u16, Binding> = ports.iter().rev().map(|p| (*p, b(*p))).collect();
            let errs: HashMap<u16, String> = HashMap::from([(9001, "in use".into()), (9002, "denied".into())]);
            let errs2: HashMap<u16, String> = HashMap::from([(9002, "denied".into()), (9001, "in use".into())]);
            let none = AddrMap::new();
            let no_errs = AddrErrors::new();
            assert_eq!(
                bound_record(&ports, &fwd, &errs, &none, &no_errs),
                bound_record(&ports, &rev, &errs2, &none, &no_errs)
            );
            let mut changed = rev.clone();
            changed.insert(8000, Binding { port: 8000, target: "127.0.0.1:1".into(), peers: None });
            assert_ne!(
                bound_record(&ports, &fwd, &errs, &none, &no_errs),
                bound_record(&ports, &changed, &errs, &none, &no_errs)
            );
            // An address appearing or going away is a different record.
            let both: AddrMap = [(8000, vec!["fdf1::1".to_string(), "198.18.0.1".to_string()])].into();
            let v6: AddrMap = [(8000, vec!["fdf1::1".to_string()])].into();
            assert_ne!(
                bound_record(&ports, &fwd, &errs, &both, &no_errs),
                bound_record(&ports, &fwd, &errs, &v6, &no_errs)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_resolution() {
        assert_eq!(resolve_target(8080, &None), "127.0.0.1:8080");
        assert_eq!(resolve_target(8080, &Some("9090".into())), "127.0.0.1:9090");
        assert_eq!(resolve_target(8080, &Some("100.95.104.36:8080".into())), "100.95.104.36:8080");
        assert_eq!(resolve_target(8080, &Some("myhost".into())), "myhost:8080");
        assert_eq!(resolve_target(22, &Some("[fdf1::1]:22".into())), "[fdf1::1]:22");
    }

    #[test]
    fn scope_rendering() {
        assert_eq!(reach_text(&None), "mine", "a port saved before --peer was required is mine");
        assert_eq!(reach_text(&Some(vec![])), "mine");
        assert_eq!(reach_text(&Some(vec!["a".into(), "b".into()])), "a, b");
        assert_eq!(reach_text(&Some(vec!["MINE".into()])), "mine");
        assert_eq!(reach_text(&Some(vec!["mine".into(), "ana-phone".into()])), "mine, ana-phone");
    }

    fn r(name: &str, seed: u8, kind: Kind) -> Reacher {
        Reacher { name: name.into(), key: [seed; 32], kind }
    }

    #[test]
    fn devices_are_classified_own_person_runner() {
        // The share picker's kind is the section `devices` lists it under,
        // read off the record as every list reads it (`device_view::row_tier`).
        let key = [1u8; 32];
        let cert = crate::identity::DeviceCert { device_pub: key, user_pub: [7u8; 32], expires: u64::MAX, issued: 0, sig: [0u8; 64] };
        let tier = |owner: bool, invited_as: Option<&str>, ephemeral: bool, standing| {
            let record = serde_json::json!({"deviceCert": cert.to_json(), "invitedAs": invited_as, "ephemeral": ephemeral});
            crate::device_view::row_tier(&record, None, true, |_| Some(standing), |_| owner)
        };
        let classify = |owner: bool, invited_as: Option<&str>, ephemeral: bool| {
            kind_of(tier(owner, invited_as, ephemeral, filament_peerloop::access_store::Standing::Outside).expect("listed"))
        };
        assert_eq!(tier(true, None, false, filament_peerloop::access_store::Standing::Removed), None, "a removed device is not offered");
        // A runner is never `mine`: neither an ephemeral record nor one invited
        // as a runner, even with this owner's certificate (as the devices list).
        assert_eq!(classify(true, Some("runner"), false), Kind::Runner);
        assert_eq!(classify(false, Some("runner"), false), Kind::Runner);
        assert_eq!(own_keys(&[r("ci", 9, classify(true, Some("runner"), false))]), Vec::<[u8; 32]>::new());
        assert_eq!(classify(true, Some("device"), false), Kind::Own);
        assert_eq!(classify(true, None, false), Kind::Own, "an own device from before the record");
        assert_eq!(classify(true, Some("person"), false), Kind::Person);
        assert_eq!(classify(false, Some("device"), false), Kind::Person, "another owner's device");
        assert_eq!(classify(true, Some("device"), true), Kind::Runner);
        assert_eq!(classify(false, None, true), Kind::Runner);
        let mut v = vec![r("zeta", 1, Kind::Runner), r("bob", 2, Kind::Person), r("mac", 3, Kind::Own), r("air", 4, Kind::Own)];
        sort_reachers(&mut v);
        let names: Vec<&str> = v.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["air", "mac", "bob", "zeta"], "own devices first, then people, then runners");
        assert_eq!(own_keys(&v), vec![[4; 32], [3; 32]]);
    }

    /// The picker starts with the owner's own devices ticked; its answer is
    /// saved as `mine` or names. There is no everyone row: `mine` is the
    /// only wide answer.
    #[test]
    fn the_picker_preselects_own_devices_and_saves_keywords() {
        let v = vec![r("air", 4, Kind::Own), r("mac", 3, Kind::Own), r("ana-phone", 2, Kind::Person), r("ci-7", 1, Kind::Runner)];
        let ticks = initial_ticks(&v);
        assert_eq!(ticks, [true, true, false, false]);
        assert_eq!(peers_from_ticks(&v, &ticks), Some(vec!["mine".to_string()]));
        assert_eq!(
            peers_from_ticks(&v, &[true, true, true, false]),
            Some(vec!["mine".to_string(), "ana-phone".to_string()])
        );
        assert_eq!(peers_from_ticks(&v, &[true, false, true, false]), Some(vec!["air".to_string(), "ana-phone".to_string()]));
        assert_eq!(peers_from_ticks(&v, &[false; 4]), None, "nothing ticked publishes nothing");
        assert_eq!(peers_from_ticks(&[], &[]), None);
        // Rows: names first, what each device is, the finish row.
        assert_eq!(picker_row(&v[0], true, 9), "[x] air        your device");
        assert_eq!(picker_row(&v[2], false, 9), "[ ] ana-phone  someone else's device");
        assert_eq!(finish_row(2), "Publish to 2 devices");
        assert_eq!(finish_row(1), "Publish to 1 device");
        assert_eq!(finish_row(0), "Publish (tick at least one device first)");
    }

    /// A pipe or script with no `--peer` is refused with a command that works
    /// as printed: a real own-device name, the same `--to`.
    #[test]
    fn the_refusal_prints_a_working_command() {
        let v = vec![r("bob", 2, Kind::Person), r("air", 4, Kind::Own)];
        assert_eq!(
            refusal_text(4096, "127.0.0.1:4096", &v),
            "Nothing was published. Say who can reach it:  tunlion expose 4096 --peer air"
        );
        assert_eq!(
            refusal_text(4096, "10.0.0.5:80", &v),
            "Nothing was published. Say who can reach it:  tunlion expose 4096 --to 10.0.0.5:80 --peer air"
        );
        assert_eq!(
            refusal_text(8080, "127.0.0.1:8080", &[r("bob", 2, Kind::Person)]),
            "Nothing was published. Say who can reach it:  tunlion expose 8080 --peer <device>",
            "a placeholder only where no own device is known"
        );
        for t in [refusal_text(4096, "127.0.0.1:4096", &v)] {
            assert!(!t.contains('\u{2014}'), "no em dash: {t}");
            assert!(!t.chars().any(|c| "\u{25cf}\u{2713}\u{2717}\u{26a0}\u{2192}".contains(c)), "no decorative glyph: {t}");
        }
    }

    /// Every hint that says to run `expose` again carries `--peer` (and `--to`
    /// when it is not the default): plain `expose <port>` refuses in a script.
    #[test]
    fn the_rerun_command_carries_peer_and_to() {
        let b = |target: &str, peers: Option<Vec<String>>| Binding { port: 4096, target: target.into(), peers };
        assert_eq!(rerun_command(&b("127.0.0.1:4096", Some(vec!["mine".into()]))), "tunlion expose 4096 --peer mine");
        assert_eq!(
            rerun_command(&b("10.0.0.5:80", Some(vec!["air".into(), "ana-phone".into()]))),
            "tunlion expose 4096 --to 10.0.0.5:80 --peer air,ana-phone"
        );
        assert_eq!(rerun_command(&b("127.0.0.1:4096", None)), "tunlion expose 4096 --peer mine", "the old default is mine");
    }

    /// A device named like a keyword is reached with `name:`; the keywords
    /// themselves match only bare.
    #[test]
    fn a_device_named_like_a_keyword_is_named_with_a_prefix() {
        assert_eq!(peer_name("name:mine"), "mine");
        assert_eq!(peer_name(" name:mine "), "mine");
        assert_eq!(peer_name("laptop"), "laptop");
        assert!(!is_keyword("name:mine", PEER_MINE));
        assert!(is_keyword(" Mine ", PEER_MINE));
        assert_eq!(reach_text(&Some(vec!["name:mine".into()])), "name:mine", "a device, not the keyword");
        assert_eq!(peer_arg("mine"), "name:mine");
        assert_eq!(peer_arg("laptop"), "laptop");
        let v = vec![r("mine", 1, Kind::Person), r("air", 2, Kind::Own)];
        assert_eq!(
            peers_from_ticks(&v, &[true, false]),
            Some(vec!["name:mine".to_string()]),
            "a picked device named `mine` is saved by name, never as the keyword"
        );
    }

    /// A port listens on every overlay address the device has, and follows
    /// them: a new address is bound, a gone one dropped, the rest untouched.
    #[test]
    fn the_bind_plan_follows_the_overlay_addresses() {
        let v6: std::net::IpAddr = "fd00::1".parse().unwrap();
        let v4: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(addr_plan(&[v6, v4], &[]), (vec![v6, v4], vec![]), "both families, from nothing");
        assert_eq!(addr_plan(&[v6, v4], &[v6]), (vec![v4], vec![]), "the v4 address appeared");
        assert_eq!(addr_plan(&[v6], &[v6, v4]), (vec![], vec![v4]), "the v4 address went away");
        assert_eq!(addr_plan(&[v6, v4], &[v4, v6]), (vec![], vec![]), "in sync: nothing to do");
    }

    #[test]
    fn where_text_names_each_family_and_each_failure() {
        let mut st = BoundState::default();
        st.addrs.insert(4096, vec!["fd00::1".into(), "198.51.100.1".into()]);
        assert_eq!(where_text(&st, 4096), "[fd00::1]:4096, 198.51.100.1:4096");
        st.addrs.insert(4096, vec!["fd00::1".into()]);
        st.addr_errors.insert(4096, [("198.51.100.1".to_string(), "address not available".to_string())].into());
        assert_eq!(where_text(&st, 4096), "[fd00::1]:4096, not on 198.51.100.1:4096 (address not available)");
        assert_eq!(where_text(&st, 1), "");
    }

    /// The bug this closes: a saved request with no endpoint used to print
    /// success. No bound port and no live L3 is an explicit no-endpoint, never
    /// "bound" and never a silent success.
    #[test]
    fn a_request_that_did_not_bind_is_never_reported_as_bound() {
        let want = Binding { port: 9110, target: "127.0.0.1:9110".into(), peers: None };
        let empty = BoundState::default();
        assert_eq!(classify_bind(&empty, &want, false), BindOutcome::NoEndpoint);
        assert_eq!(classify_bind(&empty, &want, true), BindOutcome::TimedOut);
        let bound = BoundState {
            ports: vec![9110],
            bindings: [(9110, want.clone())].into_iter().collect(),
            errors: Default::default(),
            ..Default::default()
        };
        assert_eq!(classify_bind(&bound, &want, true), BindOutcome::Bound);
        // A bound RECORD is not enough when the endpoint is gone: this is the
        // Windows saved-but-NOT-bound case, and it must be a failure.
        assert_eq!(
            classify_bind(&bound, &want, false),
            BindOutcome::NoEndpoint,
            "a stale bind record must never mask a down L3 endpoint"
        );
        let refused = BoundState {
            ports: vec![],
            bindings: Default::default(),
            errors: [(
                9110,
                "address already in use (os error 98)".to_string(),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        assert_eq!(
            classify_bind(&refused, &want, true),
            BindOutcome::Failed("address already in use (os error 98)".to_string())
        );
        // A different port's failure must not fail this one.
        let other = Binding { port: 9111, ..want.clone() };
        assert_eq!(classify_bind(&refused, &other, true), BindOutcome::TimedOut);
    }

    fn write_bound(pid: u32, bindings: &[Binding], errors: &[(u16, &str)]) {
        let bmap: std::collections::HashMap<String, Binding> =
            bindings.iter().map(|b| (b.port.to_string(), b.clone())).collect();
        let emap: std::collections::HashMap<String, String> = errors
            .iter()
            .map(|(p, e)| (p.to_string(), (*e).to_string()))
            .collect();
        let ports: Vec<u16> = bindings.iter().map(|b| b.port).collect();
        let v = serde_json::json!({
            "pid": pid,
            "ports": ports,
            "bindings": bmap,
            "errors": emap,
        });
        crate::platform::SecretFile::write_str(&super::bound_path(), &v.to_string()).unwrap();
    }

    struct Restore(Option<std::ffi::OsString>, std::path::PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                match self.0.take() {
                    Some(v) => std::env::set_var("TUNLION_CONFIG_DIR", v),
                    None => std::env::remove_var("TUNLION_CONFIG_DIR"),
                }
            }
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    /// Replacing an already-bound port must not be satisfied by the OLD binding.
    /// Both apply paths end in `wait_for_bind`: the control socket asks the
    /// daemon immediately, and Windows waits for the 1s tick. The record is the
    /// same, so the old (port,target) pair is never proof for the new one.
    #[tokio::test]
    async fn replacing_a_bound_port_ignores_the_old_binding_on_both_apply_paths() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("tunlion-expose-rev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let previous = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let _restore = Restore(previous, dir);

        let pid = std::process::id();
        crate::l3_state::write(&filament_peerloop::mesh::L3Status::ready("userspace"));
        let old = Binding { port: 8080, target: "127.0.0.1:8080".into(), peers: None };
        let new = Binding { port: 8080, target: "127.0.0.1:9090".into(), peers: None };
        write_bound(pid, &[old.clone()], &[]);

        // Control-socket path: an immediate reply carrying only the old binding
        // is still not proof. This is the record a fast `reload-expose` sees
        // before the Exposer has swapped the listener.
        assert_eq!(
            classify_bind(&bound_state(Some(pid)), &new, true),
            BindOutcome::TimedOut,
            "the old target on :8080 must not report the new target as bound"
        );

        // Windows-tick path: the daemon swaps the listener and rewrites the
        // record on its next reconcile. Only then may the command say BOUND.
        let new_for_tick = new.clone();
        let updater = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            write_bound(pid, &[new_for_tick], &[]);
        });
        let started = tokio::time::Instant::now();
        let outcome = wait_for_bind(pid, &new, std::time::Duration::from_secs(2)).await;
        updater.await.unwrap();
        assert_eq!(outcome, BindOutcome::Bound);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(150),
            "must wait for the new binding, not accept the old one"
        );
        assert_eq!(classify_bind(&bound_state(Some(pid)), &new, true), BindOutcome::Bound);
    }

    /// The stale-record bug the review found: a matching PID + exact binding is
    /// not "bound" when the L3 endpoint is down. This is what `--list` and
    /// `status` must use too.
    #[test]
    fn a_stale_binding_is_not_bound_when_l3_is_down() {
        let b = Binding { port: 8080, target: "127.0.0.1:8080".into(), peers: None };
        let state = BoundState {
            ports: vec![8080],
            bindings: [(8080, b.clone())].into_iter().collect(),
            errors: Default::default(),
            ..Default::default()
        };
        assert!(bound_now(&state, &b, true));
        assert!(!bound_now(&state, &b, false), "L3 down means NOT bound");
        let other = Binding { target: "127.0.0.1:9090".into(), ..b.clone() };
        assert!(!bound_now(&state, &other, true), "old target is not this binding");
    }

    /// Exactly the reviewer's scenario: matching-PID bound record + L3 down.
    /// `expose --list` and `status` call `bound_now`, so both stop claiming it.
    #[test]
    fn a_matching_pid_record_is_not_bound_when_l3_is_down() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("tunlion-bound-pid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let previous = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let _restore = Restore(previous, dir);

        let pid = std::process::id();
        let b = Binding { port: 8080, target: "127.0.0.1:8080".into(), peers: None };
        write_bound(pid, &[b.clone()], &[]);
        let state = bound_state(Some(pid));
        assert!(bound_now(&state, &b, true), "live endpoint + record is bound");
        assert!(
            !bound_now(&state, &b, false),
            "matching PID is not enough when L3 is down"
        );
    }

    /// F30a: `mine` is every live member of the owner's mesh as the engine
    /// decides them when a packet arrives (`Grantee::All`: owner-enrolled or
    /// key-joined, live, not cut), never the list of devices known when
    /// `expose` ran. A device that joined later reaches the port with no
    /// second `expose`.
    #[test]
    fn mine_is_a_live_grantee_not_a_snapshot() {
        for word in ["mine", "MINE", " mine "] {
            let got = crate::owner_proof::expose_grantees(Some(&[word.to_string()]));
            assert_eq!(got.as_deref().ok(), Some(&[tunlion_objects::Grantee::All][..]), "{word:?}: {got:?}");
        }
    }

    #[test]
    fn binding_roundtrips_json() {
        let b = Binding { port: 8080, target: "127.0.0.1:8080".into(), peers: Some(vec!["dvps".into()]) };
        let s = serde_json::to_string(&b).unwrap();
        let back: Binding = serde_json::from_str(&s).unwrap();
        assert_eq!(back.port, 8080);
        assert_eq!(back.target, "127.0.0.1:8080");
        assert_eq!(back.peers.as_deref(), Some(&["dvps".to_string()][..]));
    }
}
