//! `tunlion expose <port>`: publish a local service on this device's L3 overlay
//! address so paired peers reach it at `<this-device>:<port>`, like a
//! Tailscale-served port. The daemon binds the overlay address (a ULA reachable
//! only over tunlion0) and splices each connection to a local target; nothing is
//! exposed on any public or LAN interface. Config lives in `expose.json` next to
//! the other settings and is applied to the running daemon over the control
//! socket (no restart), mirroring `tunlion set`.
//!
//! Access control is the overlay's inbound gate (`filament_peerloop::l3::gate`,
//! deciding with `tunlion-access`): an exposed port is a published service,
//! granted to the peers `--peer` names (every member when it names none),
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
    pub families: std::collections::HashMap<u16, Families>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Families {
    pub ipv4: bool,
    pub ipv6: bool,
    pub errors: Vec<String>,
}

pub fn family_text(f: Option<&Families>) -> String {
    match f {
        Some(f) => {
            let names = match (f.ipv4, f.ipv6) {
                (true, true) => "IPv4 and IPv6",
                (true, false) => "IPv4 only",
                (false, true) => "IPv6 only",
                (false, false) => "no address family",
            };
            if f.errors.is_empty() { format!("bound on {names}") }
            else { format!("bound on {names}: {}", f.errors.join("; ")) }
        }
        None => "bound; address families unknown".into(),
    }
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
    let families = v["families"].as_object().map(|m| m.iter().filter_map(|(k, value)| {
        Some((k.parse::<u16>().ok()?, serde_json::from_value(value.clone()).ok()?))
    }).collect()).unwrap_or_default();
    BoundState { ports, bindings, errors, families }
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

fn scope_str(peers: &Option<Vec<String>>) -> String {
    match peers {
        Some(p) if !p.is_empty() => p.join(","),
        _ => "any paired device".into(),
    }
}

/// `tunlion expose [<port>] [--to <host:port>] [--peer a,b] [--list]`.
pub async fn expose_cmd(
    port: Option<u16>,
    to: Option<String>,
    peers: Vec<String>,
    list: bool,
) -> Result<()> {
    if list || port.is_none() {
        return print_list().await;
    }
    let port = port.unwrap();
    let target = resolve_target(port, &to);
    let peers = (!peers.is_empty()).then_some(peers);

    let binding = Binding { port, target: target.clone(), peers: peers.clone() };
    // With an access store the port is a share: this device publishes it and
    // grants connect to exactly the peers named (every member when none),
    // before any listener exists. A name with no known key refuses the whole
    // command rather than widening or silently narrowing the share.
    if let Some((mut ps, id)) = crate::owner_proof::open_store_for_share()? {
        let grantees = crate::owner_proof::expose_grantees(peers.as_deref())?;
        crate::owner_proof::share_port_in_store(
            &mut ps,
            id.public_key_bytes(),
            |m| id.sign(m).to_vec(),
            port,
            &grantees,
        )?;
        drop(ps);
        let _ = crate::ctl::try_access_sync().await;
    }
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
             when this host has no usable TUN) and run `tunlion expose {port}` again."
        ));
    };

    // The unix control socket is a fast wake; the bound record is the truth on
    // every platform (Windows has no control socket).
    notify_daemon().await;
    let state = wait_for_bind(daemon, &binding, std::time::Duration::from_secs(6)).await;
    match state {
        BindOutcome::Bound => {
            ui::say(&format!(
                "  {} expose :{port} {} {}  ({}) {}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::glyph_arrow(),
                target,
                scope_str(&peers),
                ui::paint(ui::Tone::Dim, &format!("[{}, daemon pid {daemon}]", family_text(bound_state(Some(daemon)).families.get(&port)))),
            ));
            // Without a TUN, peers reach this port as <this-device> through
            // their SOCKS proxy, and this side reaches theirs the same way; say how.
            if let Some(p) = crate::proxy_state::current() {
                ui::say(&crate::proxy_state::mesh_hint(&p));
            }
            Ok(())
        }
        BindOutcome::Failed(why) => Err(anyhow::anyhow!(
            "expose :{port} failed to bind on the overlay: {why}. It was saved in expose.json and \
             will be retried when the daemon next reconciles; fix the cause and rerun `tunlion expose {port}`."
        )),
        BindOutcome::NoEndpoint => {
            let l3 = crate::l3_state::current().await;
            let reason = l3["reason"].as_str().unwrap_or("no live L3 endpoint");
            let mode = l3["mode"].as_str().unwrap_or("none");
            Err(anyhow::anyhow!(
                "expose :{port} was saved but NOT bound: the daemon has no live L3 endpoint \
                 (state={}, mode={mode}). {reason}. Start L3 with `tunlion set tun-addr auto` and \
                 `tunlion up` (or `tunlion up --userspace` when no TUN is available), then rerun \
                 `tunlion expose {port}`.",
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
    save(&cfg)?;
    if let Some((mut ps, id)) = crate::owner_proof::open_store_for_share()? {
        crate::owner_proof::unshare_port_in_store(&mut ps, id.public_key_bytes(), |m| id.sign(m).to_vec(), port)?;
        drop(ps);
        let _ = crate::ctl::try_access_sync().await;
    }
    ui::say(&format!("  {} stopped exposing :{port}", ui::paint(ui::Tone::Ok, ui::glyph_ok())));
    notify_daemon().await;
    Ok(())
}

async fn print_list() -> Result<()> {
    let cfg = load();
    if cfg.is_empty() {
        ui::say(&ui::paint(ui::Tone::Dim, "  no ports exposed. try: tunlion expose 8080"));
        return Ok(());
    }
    let daemon = crate::daemon_alive();
    let state = bound_state(daemon);
    let l3 = crate::l3_state::current().await;
    let l3_ready = crate::l3_state::is_ready(&l3);
    ui::say("  exposed on this device's overlay address:");
    // Where a service bound to the overlay address cannot be seen, say so in
    // prose: expose is the way in, without naming a command to copy.
    #[cfg(l3)]
    if let Some(reason) = filament_peerloop::l3::sockets::available() {
        ui::say(&ui::paint(
            ui::Tone::Dim,
            &format!("  services bound to this device's overlay address cannot be seen on this system; expose is the way in ({reason})"),
        ));
    }
    for b in cfg {
        // Distinguish REQUESTED from SERVED. Printing "exposed" for a port that
        // never bound is what let addr+expose look trustworthy with no endpoint.
        let mark = if crate::expose::bound_now(&state, &b, l3_ready) {
            ui::paint(ui::Tone::Ok, &format!("[{}]", family_text(state.families.get(&b.port)))).to_string()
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
            "    :{} {} {}  ({}) {mark}",
            b.port,
            ui::glyph_arrow(),
            b.target,
            scope_str(&b.peers)
        ));
    }
    Ok(())
}

/// Push the change to the running daemon; fall back to a clear "next up" note.
async fn notify_daemon() {
    #[cfg(unix)]
    {
        match crate::ctl::try_reload_expose().await {
            Some(v) if v["live"].as_bool() == Some(true) => {
                let n = v["count"].as_u64().unwrap_or(0);
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    &format!("  applied to the running daemon ({n} port(s) bound on the overlay)"),
                ));
                return;
            }
            Some(_) => {
                ui::say(&ui::paint(
                    ui::Tone::Dim,
                    "  saved; the daemon has no L3 overlay up (run: tunlion set tun-addr auto, then tunlion up)",
                ));
                return;
            }
            None => {}
        }
    }
    ui::say(&ui::paint(ui::Tone::Dim, "  saved; takes effect on next `tunlion up`"));
}

// -------------------------------------------------------------- daemon side --
// The actual listeners live in the daemon and bind the overlay address, so they
// need the L3 manager, which is Linux-only (the TUN overlay is Linux-only).

#[cfg(l3)]
pub use imp::Exposer;

#[cfg(l3)]
mod imp {
    use super::{load, Binding, Families};
    use anyhow::Result;
    use filament_peerloop::mesh::MeshTunnel;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::TcpStream;
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;

    /// Record the ports THIS daemon has bound right now, plus why any requested
    /// port failed (see `bound_state`). An error is evidence, not a log line: the
    /// `expose` command reads it to fail loudly instead of claiming success.
    /// This is the record's text, with the maps in port order so the same state
    /// always reads the same (`record_bound` compares it). Pure.
    fn bound_record(ports: &[u16], bindings: &HashMap<u16, Binding>, errors: &HashMap<u16, String>, families: &HashMap<u16, Families>) -> String {
        let bindings: std::collections::BTreeMap<_, _> = bindings.iter().collect();
        let errors: std::collections::BTreeMap<_, _> = errors.iter().collect();
        serde_json::json!({
            "pid": std::process::id(),
            "ports": ports,
            "bindings": bindings,
            "errors": errors,
            "families": families.iter().collect::<std::collections::BTreeMap<_, _>>(),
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

    /// Owns the live overlay listeners (one per exposed port) and reconciles them
    /// against `expose.json` on demand. Keyed by port; each value pairs the binding
    /// that spawned the listener (to detect changes) with its task handle.
    pub struct Exposer {
        l3: Arc<dyn MeshTunnel>,
        active: Mutex<HashMap<u16, (Binding, JoinHandle<()>, Families)>>,
        /// The bound record this process last wrote (see `record_bound`).
        recorded: std::sync::Mutex<Option<String>>,
    }

    impl Exposer {
        pub fn new(l3: Arc<dyn MeshTunnel>) -> Arc<Exposer> {
            Arc::new(Exposer { l3, active: Mutex::new(HashMap::new()), recorded: std::sync::Mutex::new(None) })
        }

        /// Differential reconcile against `expose.json`: leave unchanged ports
        /// serving untouched, drop removed/changed ones (awaiting each task's exit
        /// so its socket is released before any rebind on the same port), then bind
        /// the new/changed ones. In-flight proxied connections are separate tasks
        /// and survive. Returns the port count now bound.
        pub async fn reconcile(self: &Arc<Self>) -> usize {
            let want: HashMap<u16, Binding> = load().into_iter().map(|b| (b.port, b)).collect();
            let mut active = self.active.lock().await;
            // Every exposed port relays to a target off the overlay, so the
            // gate asks it as a localhost port (a share or shell), never by the
            // LAN rule. Record a port before its listener binds; clear it only
            // after its listener is gone.
            let relayed = |active: &HashMap<u16, (Binding, JoinHandle<()>, Families)>| {
                want.keys().chain(active.keys()).copied().collect::<Vec<u16>>()
            };
            filament_peerloop::access_gate::set_relayed_ports(relayed(&active));
            // Drop listeners that are gone or whose binding changed. AWAIT the task
            // after abort so the listening socket is fully closed before we might
            // rebind the same overlay addr:port below (abort alone is async, so an
            // immediate rebind would race and fail with "address in use").
            let stale: Vec<u16> = active
                .iter()
                .filter(|(p, (b, _, _))| want.get(p) != Some(b))
                .map(|(p, _)| *p)
                .collect();
            for p in stale {
                if let Some((_, jh, _)) = active.remove(&p) {
                    jh.abort();
                    let _ = jh.await;
                }
            }
            // Bind the ports that are new or changed (unchanged ones are still in
            // `active` and were skipped above).
            let mut errors: HashMap<u16, String> = HashMap::new();
            for (port, b) in want.clone() {
                if active.contains_key(&port) {
                    continue;
                }
                match self.clone().spawn(b.clone()).await {
                    Ok((jh, families)) => {
                        active.insert(port, (b, jh, families));
                    }
                    Err(e) => {
                        let why = e.to_string();
                        crate::ui::say(&crate::ui::paint(
                            crate::ui::Tone::Warn,
                            &format!("  expose :{port} failed: {why}"),
                        ));
                        errors.insert(port, why);
                    }
                }
            }
            filament_peerloop::access_gate::set_relayed_ports(relayed(&active));
            let mut ports: Vec<u16> = active.keys().copied().collect();
            ports.sort_unstable();
            let bindings: HashMap<u16, Binding> =
                active.iter().map(|(p, (b, _, _))| (*p, b.clone())).collect();
            let families = active.iter().map(|(p, (_, _, f))| (*p, f.clone())).collect();
            let text = bound_record(&ports, &bindings, &errors, &families);
            record_bound(&mut self.recorded.lock().unwrap_or_else(|p| p.into_inner()), text);
            active.len()
        }

        async fn spawn(self: Arc<Self>, b: Binding) -> Result<(JoinHandle<()>, Families)> {
            // Mode-agnostic listen on the overlay: a kernel TcpListener bound on the
            // overlay IP, or the userspace smoltcp listener (TUN-free). The accept +
            // splice below is identical either way.
            let listener = self
                .l3
                .bind(b.port)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            let (ipv4, ipv6, errors) = listener.families();
            let families = Families { ipv4, ipv6, errors };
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
                        if let Ok(mut up) = TcpStream::connect(&target).await {
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut up).await;
                        }
                        // target down => connection drops (clean refused to the peer)
                    });
                }
            });
            Ok((jh, families))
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
            assert_eq!(bound_record(&ports, &fwd, &errs, &HashMap::new()), bound_record(&ports, &rev, &errs2, &HashMap::new()));
            let mut changed = rev.clone();
            changed.insert(8000, Binding { port: 8000, target: "127.0.0.1:1".into(), peers: None });
            assert_ne!(bound_record(&ports, &fwd, &errs, &HashMap::new()), bound_record(&ports, &changed, &errs, &HashMap::new()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_bound_families_and_partial_errors() {
        let both = Families { ipv4: true, ipv6: true, errors: vec![] };
        assert_eq!(family_text(Some(&both)), "bound on IPv4 and IPv6");
        let partial = Families { ipv4: false, ipv6: true, errors: vec!["IPv4: address in use".into()] };
        assert_eq!(family_text(Some(&partial)), "bound on IPv6 only: IPv4: address in use");
        assert_eq!(family_text(None), "bound; address families unknown");
    }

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
        assert_eq!(scope_str(&None), "any paired device");
        assert_eq!(scope_str(&Some(vec![])), "any paired device");
        assert_eq!(scope_str(&Some(vec!["a".into(), "b".into()])), "a,b");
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
            families: Default::default(),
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
            families: Default::default(),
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
            families: Default::default(),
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
