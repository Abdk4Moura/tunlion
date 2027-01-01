//! L3 (serve_tun) manager: one TUN for this node, a route table mapping a peer's
//! overlay IP to its link transport, and the datagram pumps. Lives in the `up`
//! daemon, which owns the QUIC connections the datagrams ride.
//!
//! Data path (symmetric on both ends):
//!   TUN read  -> dest IP -> route lookup -> peer.send_datagram(packet)
//!   peer datagram -> TUN write
//!
//! The daemon's link layer is already a full mesh of authenticated links; L3 just
//! attaches an IP plane to it. Each node's overlay address is derived from its
//! Ed25519 overlay key (see `overlay`); peers learn and TRUST each other's address
//! via a SIGNED `l3-announce` verified against the live link's channel binding
//! (main.rs).
//!
//! Both link kinds carry datagrams. A direct-QUIC link uses real QUIC datagrams.
//! A relay/DataChannel link carries IP packets on a reserved sid
//! (`net::L3_DATAGRAM_SID`), which is reliable and ordered where IP wants
//! neither, so it head-of-line blocks and shares the channel with file transfer.
//! It is still far better than the alternative it replaces, which was no route at
//! all for a pair that cannot go direct. The transport ladder always prefers
//! direct. The SENDER only installs a relayed route when the peer advertised
//! `dg_relay` in its announce: an older peer discards the reserved sid silently,
//! and a route that black-holes is worse than no route.

use crate::link_manager::liveness::carries;
use std::collections::HashMap;
use filament_proto::link_liveness::Liveness;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use crate::host::{LogSink, NoLog, Tone};
use crate::mesh::{MeshListener, MeshStream, MeshTunnel};
use filament_overlay::{Announce, Identity};
use filament_transport::net::Transport;

pub use crate::dns;

/// Packets read from the TUN that were larger than their link could carry,
/// by what happened to them (`too_big::decide`).
#[derive(Default)]
pub struct TooBigCounts {
    replied: std::sync::atomic::AtomicU64,
    fragmented: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
}

/// Packets the datagram-to-TUN pump takes from its link per wake.
const PUMP_BATCH: usize = 64;

/// One live link in the pump registry: the peer's name, the transport the
/// pump reads and the count of its failed TUN writes.
struct PumpLink {
    name: String,
    transport: Arc<dyn Transport>,
    tun_err: Arc<std::sync::atomic::AtomicU64>,
}

/// The pump registry, keyed by pid, with the entry lifetime in one owner: an
/// entry is inserted when its pump starts and removed when that pump ends or
/// the link is explicitly forgotten. A pump carries the token its insert
/// returned and can remove only that entry, so a replacement for the same pid
/// is never removed by the pump it superseded.
#[derive(Clone)]
struct PumpLinks {
    inner: Arc<std::sync::Mutex<HashMap<String, (u64, PumpLink)>>>,
    next: Arc<std::sync::atomic::AtomicU64>,
}

impl Default for PumpLinks {
    fn default() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }
}

impl PumpLinks {
    fn insert(
        &self,
        pid: &str,
        name: &str,
        transport: Arc<dyn Transport>,
        tun_err: Arc<std::sync::atomic::AtomicU64>,
    ) -> u64 {
        let token = self.next.fetch_add(1, Ordering::Relaxed);
        let mut map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        map.insert(
            pid.to_string(),
            (
                token,
                PumpLink { name: name.to_string(), transport, tun_err },
            ),
        );
        token
    }

    fn remove(&self, pid: &str, token: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.get(pid).is_some_and(|(t, _)| *t == token) {
            map.remove(pid);
        }
    }

    fn forget(&self, pid: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(pid);
    }

    /// Whether the pump that `insert` gave `token` is link `pid`'s current one.
    fn current(&self, pid: &str, token: u64) -> bool {
        let map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(pid).is_some_and(|(t, _)| *t == token)
    }

    /// Whether a live pump reads link `pid`'s datagrams from transport `t`.
    fn pumping(&self, pid: &str, t: &Arc<dyn Transport>) -> bool {
        let map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(pid).is_some_and(|(_, l)| Arc::ptr_eq(&l.transport, t))
    }

    fn report(&self) -> serde_json::Map<String, serde_json::Value> {
        let map = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut links = serde_json::Map::new();
        for (pid, (_, link)) in map.iter() {
            let mut r = link.transport.datagram_report().unwrap_or(serde_json::Value::Null);
            if let Some(o) = r.as_object_mut() {
                o.insert("pid".into(), pid.clone().into());
                o.insert(
                    "tun_write_err".into(),
                    link.tun_err.load(Ordering::Relaxed).into(),
                );
            }
            links.insert(link.name.clone(), r);
        }
        links
    }
}
pub mod exit_route;
mod health;
mod names_svc;
pub mod service_door;
pub mod resolve1;
pub(crate) mod v4_owner;
pub use crate::access_store::mesh_label_of;
pub use names_svc::{host_domains_now, nrpt_comment, nrpt_comment_is_ours, nrpt_script, public_domain_check, withdraw_os_names, NRPT_COMMENT, PUBLIC_RESOLVERS};
pub mod gate;
pub mod tun;
pub mod too_big;

pub use gate::HostAccess;
use gate::Gate;
use tun::{KernelTun, NetstackListener, NetstackStream, NetstackTun, TunDevice};

/// How the overlay's packet endpoint is provided.
pub use crate::mesh::L3Mode;
/// The pure mesh naming rules, re-exported for callers of this module.
pub use crate::mesh::sanitize_host;

pub use crate::mesh::route::{Exits, Served};

/// Host facts the L3 data plane needs but does not own.
///
/// The library supplies honest defaults so `L3::start(cidr, mtu, identity,
/// mode)` works for an embedder with no config directory. A full daemon passes
/// its own values through [`L3::start_with`]: the
/// addresses to keep off an exit route, one terminal sink, and
/// the PERSISTED announce-sequence counter (an in-process counter restarts at
/// zero and locks a restarted peer out; the CLI supplies its file-backed one).
pub struct L3Options {
    /// The addresses this device reaches outside the overlay by name (the
    /// signaling server, STUN and TURN), resolved when called, which an exit
    /// route must not capture. Called on the blocking pool, at start and at
    /// most once a minute while an exit node is chosen. Defaults to none.
    pub underlay_addrs: Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>,
    /// Where operator-facing and debug lines go. Silent by default.
    pub log: Arc<dyn LogSink>,
    /// Next announce sequence. Defaults to an in-process counter.
    pub next_seq: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The host's access inputs for the inbound gate (its access store and
    /// device key), read every few seconds. Defaults to none: no store, so a
    /// peer reaches nothing.
    pub access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    /// Where the device-name checks' settled verdicts persist, so a daemon
    /// restarted offline still serves the bare names it had cleared.
    pub names_cache: Option<std::path::PathBuf>,
    /// Upstream DNS resolvers to forward non-mesh VPN queries to and to use for
    /// bare-name shadow checks. Supplied by the host on Android, where there is
    /// no resolv.conf to read.
    pub upstream_dns: Vec<IpAddr>,
}

impl Default for L3Options {
    fn default() -> Self {
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        Self {
            underlay_addrs: Arc::new(Vec::new),
            log: Arc::new(NoLog),
            next_seq: Arc::new(move || seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)),
            access: Arc::new(HostAccess::default),
            names_cache: None,
            upstream_dns: Vec::new(),
        }
    }
}

impl std::fmt::Debug for L3Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L3Options").finish_non_exhaustive()
    }
}

/// A high-level handle for reaching a VERIFIED peer's overlay service.
///
/// This is the embedding API that does not need the CLI, an IP literal, or an
/// `expose` allowlist: give it a peer's petname and a port, and it resolves the
/// address from the verified route table, checks the peer is actually verified,
/// and dials through the same [`MeshTunnel`] endpoint `expose` binds on. A name
/// that is not a live verified peer is a refusal, never a guessed address.
pub struct PeerLink {
    tunnel: Arc<dyn MeshTunnel>,
}

impl PeerLink {
    pub fn new(tunnel: Arc<dyn MeshTunnel>) -> Self {
        Self { tunnel }
    }

    /// Resolve `name` to a verified peer's overlay address and dial `port`.
    pub async fn open_overlay(
        &self,
        name: &str,
        port: u16,
    ) -> Result<Box<dyn MeshStream>, String> {
        let addr = self.tunnel.addr_of(name).await.ok_or_else(|| {
            format!(
                "no verified overlay peer named '{name}': pair it first, or wait for its \
                 l3-announce (addr is learned from a verified link, never asserted)"
            )
        })?;
        if !self.tunnel.is_verified_peer(IpAddr::V6(addr)).await {
            return Err(format!(
                "peer '{name}' resolved to {addr}, but the link to it is not answering (it is \
                 not at the Up verdict), so there is no live path; not dialling"
            ));
        }
        self.tunnel.dial(addr, port).await
    }

    /// The endpoint this handle dials through.
    pub fn tunnel(&self) -> &Arc<dyn MeshTunnel> {
        &self.tunnel
    }
}

/// A mode-agnostic accepted overlay connection: a kernel `TcpStream` (bound on the
/// overlay IP) or a userspace smoltcp stream. Implements the same async byte-stream
/// traits either way, so `expose`'s splice code is identical in both modes.
pub enum OverlayStream {
    Kernel(tokio::net::TcpStream),
    Netstack(NetstackStream),
}

impl tokio::io::AsyncRead for OverlayStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OverlayStream::Kernel(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            OverlayStream::Netstack(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for OverlayStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            OverlayStream::Kernel(s) => std::pin::Pin::new(s).poll_write(cx, b),
            OverlayStream::Netstack(s) => std::pin::Pin::new(s).poll_write(cx, b),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OverlayStream::Kernel(s) => std::pin::Pin::new(s).poll_flush(cx),
            OverlayStream::Netstack(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OverlayStream::Kernel(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            OverlayStream::Netstack(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// A mode-agnostic overlay listener. `accept` yields the next connection and the
/// peer's overlay SOURCE address (the expose allowlist matches on it).
pub enum OverlayListener {
    Kernel(tokio::net::TcpListener),
    Netstack(NetstackListener),
}

impl OverlayListener {
    pub async fn accept(&self) -> Result<(OverlayStream, IpAddr)> {
        match self {
            OverlayListener::Kernel(l) => {
                let (s, src) = l.accept().await?;
                Ok((OverlayStream::Kernel(s), src.ip()))
            }
            OverlayListener::Netstack(nl) => {
                let (s, src) = nl.accept().await?;
                Ok((OverlayStream::Netstack(s), src.as_ipv6().into()))
            }
        }
    }
}

/// The TUN interface name the daemon creates for the overlay.
const IFNAME: &str = "tunlion0";

/// The overlay interface name, for callers that must name it to the kernel
/// (the subnet-router forwarding rules).
/// The prefixes this machine offers to carry, as configured.
///
/// One reader for every announce path, so a route cannot be forwarded by the
/// kernel but omitted from the wire (or the reverse) because two call sites
/// parsed the same setting differently.
/// Is IPv6 switched off for new interfaces on this host?
///
/// Read from the two knobs that actually govern a freshly created device. A TUN
/// tunlion just made inherits `default`, and `all` overrides everything, so
/// either being set is enough to make the overlay address unassignable.
pub fn ipv6_disabled() -> bool {
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|v| v.trim() == "1").unwrap_or(false);
    read("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        || read("/proc/sys/net/ipv6/conf/default/disable_ipv6")
}

/// What stops the kernel overlay on this machine before any privilege
/// question arises, most fundamental first, or None. Pure: `dev_present` is
/// whether /dev/net/tun exists, `ipv6_off` whether IPv6 is disabled. Only the
/// first cause is named, so only an advice that can work is given.
pub fn kernel_overlay_blocker(dev_present: bool, ipv6_off: bool) -> Option<String> {
    if !dev_present {
        return Some(
            "/dev/net/tun does not exist here (a container started without --device /dev/net/tun, \
             or a kernel without the tun module), so the userspace overlay is used and needs no \
             setup; a capability grant would not change that"
                .to_string(),
        );
    }
    if ipv6_off {
        return Some(
            "IPv6 is disabled on this host (net.ipv6.conf.all.disable_ipv6=1), so the kernel \
             overlay cannot hold its address and the userspace overlay is used. To use the kernel \
             overlay, re-enable it: sysctl -w net.ipv6.conf.all.disable_ipv6=0 \
             net.ipv6.conf.default.disable_ipv6=0"
                .to_string(),
        );
    }
    None
}

/// Turn a kernel-TUN failure into the thing the operator has to change.
///
/// WHY THIS EXISTS. The fallback message used to quote the failed command and
/// stop: "no kernel TUN (ip addr add fdf1:.../128 dev tunlion0)". That names
/// the symptom and hides every cause behind it, and one of those causes is
/// silent and consequential: a host with IPv6 disabled cannot hold the overlay
/// address at all, so it runs on the userspace plane forever while looking
/// merely unlucky. It cost a full debugging session to notice, on a machine
/// where the setting was a hardening default nobody had thought about since.
///
/// Pure so every branch is testable without breaking the host's networking.
pub fn diagnose_tun_failure(err: &str, ipv6_off: bool) -> String {
    // Windows first: "wintun" contains "tun", so the generic checks below could
    // otherwise claim a Wintun failure. The three cases have different fixes,
    // and an unrecognised adapter error must keep its own OS text.
    if let Some(w) = tun::classify_wintun_failure(err) {
        use tun::WintunFailure;
        return match w {
            WintunFailure::Other => err.to_string(),
            w => format!("{}. {}. Original error: {err}", w.cause(), w.advice()),
        };
    }
    let e = err.to_ascii_lowercase();
    // IN THIS ORDER, and only the first cause that applies is advised. A box
    // with no /dev/net/tun and IPv6 disabled (a hardened container) used to
    // be told to re-enable IPv6 with sysctl, which would have changed nothing:
    // the error was "open /dev/net/tun: No such file or directory". The device
    // is the first thing the kernel plane needs, so its absence is the cause
    // whatever else is also true; then IPv6; then privilege.
    if e.contains("tun") && (e.contains("no such file or directory") || e.contains("no such device")) {
        return format!(
            "/dev/net/tun does not exist here (a container started without --device /dev/net/tun, \
             or a kernel without the tun module), so the kernel overlay cannot start. The \
             userspace overlay is in use instead and needs no setup. For the kernel overlay, \
             start the container with --device /dev/net/tun, or load the module (`modprobe tun`). \
             Original error: {err}"
        );
    }
    if ipv6_off || e.contains("ipv6 is disabled") {
        return format!(
            "IPv6 is disabled on this host (net.ipv6.conf.all.disable_ipv6=1), and tunlion's \
             overlay address is an IPv6 ULA, so the kernel plane cannot hold it. Re-enable it \
             with `sysctl -w net.ipv6.conf.all.disable_ipv6=0 \
             net.ipv6.conf.default.disable_ipv6=0` (persist it in /etc/sysctl.d). Original error: {err}"
        );
    }
    if e.contains("operation not permitted") || e.contains("permission denied") {
        return format!(
            "no permission to create a network device: tunlion needs CAP_NET_ADMIN (run as root, \
             or grant the capability on the binary). Original error: {err}"
        );
    }
    if e.contains("busy") {
        return format!(
            "another process already holds {IFNAME}: only one tunlion per host can own the kernel \
             device. Original error: {err}"
        );
    }
    err.to_string()
}

/// How often the gate re-reads the host's access inputs and interfaces.
const GATE_REFRESH: std::time::Duration = std::time::Duration::from_secs(3);

pub fn ifname() -> &'static str {
    crate::mesh::IFNAME
}

/// The packet endpoint shared by the TUN reader and the peer pumps. It can be
/// cleared and replaced in place when the OS device is lost, without replacing
/// the endpoint, routes, pumps or names that ride it.
struct Endpoint {
    tun: tokio::sync::RwLock<Option<Arc<dyn TunDevice>>>,
    /// The device last opened: its name and kernel index. Kept after the
    /// device is cleared, so health can tell that an interface of this name
    /// is no longer the one this process opened.
    device: std::sync::RwLock<(String, Option<u32>)>,
}

impl Endpoint {
    /// `None`: no device yet (a kernel open the device's owner refused);
    /// overlay health opens it.
    fn new(tun: Option<Arc<dyn TunDevice>>) -> Endpoint {
        let device = tun.as_ref().map(|t| (t.name().to_string(), t.index())).unwrap_or_default();
        Endpoint {
            tun: tokio::sync::RwLock::new(tun),
            device: std::sync::RwLock::new(device),
        }
    }

    fn name(&self) -> String {
        self.device.read().unwrap_or_else(|e| e.into_inner()).0.clone()
    }

    /// The kernel index of the device this process opened, if known.
    fn index(&self) -> Option<u32> {
        self.device.read().unwrap_or_else(|e| e.into_inner()).1
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        // Clone the device out of the slot: no lock is held across device I/O,
        // so a stale reader or send can never hold up an in-place reopen.
        let tun = self.tun.read().await.clone();
        let Some(tun) = tun else { return Err(anyhow!("overlay endpoint closed")) };
        tun.recv(buf).await
    }

    /// Every TUN send failure wakes overlay health, so no write path is silent.
    async fn send_tun(&self, packet: &[u8], health: &health::Health) -> bool {
        let tun = self.tun.read().await.clone();
        let sent = match tun {
            Some(tun) => tun.send(packet).await.is_ok(),
            None => false,
        };
        if !sent {
            health.request();
        }
        sent
    }

    async fn clear(&self) {
        self.tun.write().await.take();
    }

    async fn replace(&self, tun: Arc<dyn TunDevice>) {
        *self.device.write().unwrap_or_else(|e| e.into_inner()) = (tun.name().to_string(), tun.index());
        *self.tun.write().await = Some(tun);
    }
}

pub struct L3 {
    endpoint: Arc<Endpoint>,
    /// The single TUN -> datagram reader; aborted and replaced when the device
    /// is reopened.
    reader: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Parameters needed to reopen the kernel device in place.
    cidr: String,
    mtu: u32,
    crypto: bool,
    address_v4: Option<Ipv4Addr>,
    v4_required: bool,
    /// The endpoint's single serialized health owner.
    health: health::Health,
    /// overlay dest IP -> the transport that peer's packets ride. Read on the TUN hot
    /// path, written as links come and go. A dual-stack peer has TWO entries here (its
    /// v6 ULA and its v4 address) both pointing at the same transport. The hot path
    /// takes the lock only to clone one Arc.
    routes: Arc<Mutex<RouteTable>>,
    /// pid -> that link's datagram->TUN pump. ONE reader per link (a peer's datagrams
    /// carry both families; the pump just forwards each to the TUN, which demuxes by
    /// dest), aborted when the link is replaced/removed so it is never leaked (fix #2).
    readers: Mutex<HashMap<String, AbortHandle>>,
    /// Pumps still reading a transport their link moved off, by pid
    /// ([`pump_keeps_reading`]); each ends by itself, and with its link.
    drains: Mutex<HashMap<String, Vec<AbortHandle>>>,
    /// pid -> every overlay IP that link installed (v6 always; v4 in dual-stack), so a
    /// link drop or re-key (keyed by pid in main.rs) can retract exactly those routes.
    by_pid: Mutex<HashMap<String, Vec<IpAddr>>>,
    /// Every link's registry verdict, as the receive loop last said
    /// (`note_link_verdicts`): the one liveness this plane reads. A route
    /// outlives its link on purpose (continuity), so a route alone is not a
    /// reachable peer: that is Up; a route is kept until the verdict is Down
    /// ([`Liveness::usable_for_continuity`]).
    verdicts: Arc<std::sync::Mutex<HashMap<String, Liveness>>>,
    /// Oversize packets and what was done with each (`access_report`).
    too_big: Arc<TooBigCounts>,
    /// The link each pump reads, by pid, with the peer's name and the pump's
    /// failed TUN writes: what `datagram_report` reads.
    pump_links: PumpLinks,
    /// This node's overlay identity (crypto mode) for signing announces; `None` in
    /// manual/PSK addressing mode (no announce, routes added out of band).
    identity: Option<Identity>,
    /// Subnet prefixes THIS node has installed into the kernel routing table, so
    /// reconciliation can withdraw one that is no longer advertised. Tracked
    /// rather than re-read from the kernel so tunlion only ever deletes routes
    /// it created, and never a route the operator put there.
    kernel_subnets: Arc<Mutex<std::collections::HashSet<String>>>,
    /// The active exit-route install plan, or a plan awaiting successful teardown.
    exit_route_state: Mutex<Option<ExitRouteState>>,
    /// The exit node whose routes `exit_route_state` installed (Linux,
    /// Android): what `status` says is in use there.
    installed_exit: std::sync::Mutex<Option<String>>,
    /// macOS: what the last split reconcile decided (the decision, never
    /// what is installed: the helper answers that, `exit status`).
    split_decided: Mutex<Option<exit_route::SplitInstalled>>,
    /// The addresses this device's links use now (direct endpoints, ICE
    /// pairs, TURN allocations), from the live transports
    /// (`set_link_underlay`): kept off an exit route.
    link_underlay: std::sync::Mutex<Vec<IpAddr>>,
    /// The last correction of the exit routes, as said (said once).
    exit_corrected: std::sync::Mutex<Option<String>>,
    /// Highest announce sequence ACCEPTED from each peer identity, so a stale
    /// announce cannot roll an address back. Keyed by the announcing PUBKEY,
    /// not by pid: pid is a session artefact, and the signature binds the key.
    ///
    /// Populated only AFTER `Announce::verify` succeeds, so an unauthenticated
    /// message can never poison the map.
    seen_seq: Mutex<HashMap<[u8; 32], u64>>,
    /// pid -> (name, v6 overlay addr, optional v4 overlay addr) for VERIFIED
    /// peers. Names come from proofs and petnames only; the zone built from
    /// this table is what native tools, dial and the proxy resolve.
    names: Mutex<HashMap<String, (String, Ipv6Addr, Option<Ipv4Addr>)>>,
    /// `Some` when the endpoint is the userspace netstack (no kernel TUN). Held as
    /// the concrete type so `bind`/`dial` can open smoltcp sockets; its presence also
    /// means there is no kernel route to the overlay, so names are not registered
    /// with the OS (they would resolve but not route) and `add_route` is a no-op.
    netstack: Option<Arc<NetstackTun>>,
    /// Where this endpoint's lines go (silent for a library embedder).
    log: Arc<dyn LogSink>,
    /// What this node's signed announce carries about routing: the prefixes
    /// it serves and its facts (`set_served`, from the daemon's serve
    /// decision, `mesh::route::served_prefixes`).
    served: std::sync::RwLock<Served>,
    /// Every peer's prefixes as the route decision accepted them, before the
    /// exit choice: what the route table is built from (`apply_granted`).
    granted: Mutex<HashMap<String, (Arc<dyn Transport>, Vec<(IpAddr, u8)>)>>,
    /// The `exit-node` setting, and the exits it leaves (`exits`).
    exit_pref: std::sync::Mutex<crate::mesh::route::ExitPref>,
    exits: std::sync::Mutex<Exits>,
    /// The host's named underlay (`L3Options::underlay_addrs`), and its last
    /// answer with when it was read.
    underlay_addrs: Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>,
    underlay_cache: Arc<std::sync::Mutex<Option<(std::time::Instant, Vec<IpAddr>)>>>,
    /// Why the chosen exit node is not in use, as last said (said once).
    exit_refusal: std::sync::Mutex<Option<String>>,
    /// Persisted next-sequence provider (host-configured).
    next_seq: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The names served (see `dns`), rebuilt by `refresh_names`.
    names_svc: Arc<names_svc::NameService>,
    /// False once the packet pump has observed the endpoint go away.
    endpoint_alive: Arc<AtomicBool>,
    /// The per-peer inbound filter every peer packet passes before the TUN,
    /// and the record of flows we opened through each peer.
    gate: Arc<Gate>,
    /// Kept for ownership: re-reads the host's access inputs and interface
    /// addresses every few seconds.
    _gate_refresher: Option<tokio::task::JoinHandle<()>>,
    /// The host's access inputs, for a refresh on demand.
    access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    /// Upstream resolvers for forwarded VPN DNS queries.
    upstream_dns: Vec<IpAddr>,
    /// When this device first verified each key: what decides who holds a
    /// shared v4 overlay address ([`v4_owner`]).
    v4_ledger: Arc<std::sync::Mutex<v4_owner::Ledger>>,
    /// The daemon's own server stack (the built-in ssh server): a userspace
    /// TCP stack holding only this device's overlay addresses, fed the peer
    /// packets the gate says the daemon serves itself
    /// ([`Gate::served_packet`]) instead of the host's. Set once, by
    /// [`L3::capture_listen`]; every pump reads it.
    capture: Arc<std::sync::OnceLock<Arc<NetstackTun>>>,
    /// The ports [`L3::capture_listen`] serves, one listener each.
    capture_ports: Mutex<Vec<u16>>,
    /// Bumped whenever the access inputs are re-read: the services front
    /// door re-decides its live connections on it.
    access_changed: tokio::sync::watch::Sender<u64>,
}

type ExitRoutePlan = exit_route::ExitRoutes;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExitRouteState<P = ExitRoutePlan> {
    /// This plan was applied successfully and is believed active.
    Active(P),
    /// Teardown failed (or rollback after a partial install failed). Retrying
    /// teardown is required before another desired plan may be installed.
    PendingTeardown(P),
}

#[derive(Debug, PartialEq, Eq)]
enum ExitRouteChange {
    Unchanged,
    Installed,
    Withdrawn,
}

/// The exit node in use where routes are not read back (Linux, Android):
/// the one whose plan was installed, exactly while it is installed
/// (`Active`) or still to be torn down (`PendingTeardown`: its routes may
/// stand), never the choice. macOS reads it from the routing table
/// ([`exit_route::split_pass`]). What `status` reports as `inUse`. Pure.
fn exit_in_use<P>(state: Option<&ExitRouteState<P>>, installed: Option<&str>) -> Option<String> {
    match state {
        Some(ExitRouteState::Active(_)) | Some(ExitRouteState::PendingTeardown(_)) => installed.map(str::to_string),
        None => None,
    }
}

/// How the decided exit routes ([`exit_route::exit_plan`]) reach this
/// platform's routing table where they are not read back: Linux runs the
/// `ip` plan, Android's VPN interface carries them itself. macOS reconciles
/// against its routing table instead ([`exit_route::split_pass`]).
/// Blocking: run on the blocking pool.
struct ExitRunner {
    capture: exit_route::Capture,
    dev: String,
}

impl ExitRunner {
    fn install(&self, r: &ExitRoutePlan) -> Result<(), String> {
        use exit_route::Capture;
        match self.capture {
            Capture::PolicyTable => policy_route::run_plan(&exit_route::install_plan(&self.dev, r)),
            Capture::VpnInterface => Ok(()),
            Capture::SplitDefault | Capture::Unsupported => Err("using an exit node is not implemented on this platform yet".into()),
        }
    }

    fn teardown(&self) -> Result<(), String> {
        use exit_route::Capture;
        match self.capture {
            // Until no exit rule is left: a killed daemon's rule, or one
            // added twice, is as live as ours.
            Capture::PolicyTable => {
                let mut r = policy_route::run_plan(&exit_route::teardown_plan());
                for _ in 0..16 {
                    if !policy_route::installed() {
                        break;
                    }
                    r = policy_route::run_plan(&exit_route::teardown_plan());
                }
                r
            }
            Capture::SplitDefault | Capture::VpnInterface | Capture::Unsupported => Ok(()),
        }
    }

    /// The system is asked, not remembered: an exit rule that stands with
    /// no plan of ours (a restarted daemon after a killed one) is a plan
    /// to tear down.
    fn reconcile(&self, state: &mut Option<ExitRouteState>, desired: Option<ExitRoutePlan>) -> Result<ExitRouteChange, String> {
        if state.is_none() && self.capture == exit_route::Capture::PolicyTable && policy_route::installed() {
            *state = Some(ExitRouteState::PendingTeardown(ExitRoutePlan::default()));
        }
        reconcile_exit_route_state(state, desired, || self.teardown(), |p| self.install(p))
    }
}

/// The macOS network helper session, for [`exit_route::split_pass`]: the
/// one owner of which exit routes are installed. Blocking: run on the
/// blocking pool.
struct HelperSplit;

/// A helper refusal, typed: an older helper's refusal of the form is
/// [`exit_route::HelperFault::Predates`] (`Refused::unknown_request`), never
/// matched from its words.
#[cfg(target_os = "macos")]
fn helper_fault(e: anyhow::Error) -> exit_route::HelperFault {
    if e.downcast_ref::<tun::helper::Refused>().is_some_and(|r| r.unknown_request()) {
        exit_route::HelperFault::Predates
    } else {
        exit_route::HelperFault::Refused(format!("{e:#}"))
    }
}

impl exit_route::SplitHost for HelperSplit {
    fn request(&mut self, line: &str) -> Result<(), exit_route::HelperFault> {
        #[cfg(target_os = "macos")]
        {
            tun::exit_request(line).map_err(helper_fault)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = line;
            Err(exit_route::HelperFault::Refused("the network helper is macOS only".into()))
        }
    }

    fn status(&mut self) -> Result<tun::helper::ExitStatus, exit_route::HelperFault> {
        #[cfg(target_os = "macos")]
        {
            tun::exit_status().map_err(helper_fault)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(exit_route::HelperFault::Refused("the network helper is macOS only".into()))
        }
    }
}

/// Policy routing for exit nodes (`exit_route::Capture::PolicyTable`).
/// Expressed in iproute2 terms, which are Linux's; elsewhere `run_plan`
/// refuses rather than silently leaving traffic untunnelled.
pub mod policy_route {
    use super::command;

    /// Is an exit rule in place now? Read from `ip rule`; false elsewhere.
    pub fn installed() -> bool {
        #[cfg(target_os = "linux")]
        {
            let prio = super::exit_route::EXIT_RULE_PRIORITY;
            return command("ip")
                .args(["rule", "show", "priority", prio])
                .output()
                .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(&format!("lookup {}", super::exit_route::EXIT_TABLE)));
        }
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// Run one `ip` plan. Every step is attempted even after one fails: a
    /// partly-applied plan whose CARVE-OUTS succeeded is safer than one
    /// abandoned after the default route went in.
    pub fn run_plan(plan: &[Vec<String>]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let mut failures = Vec::new();
            for step in plan {
                match command("ip").args(step).output() {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        if !err.contains("No such process") && !err.contains("not found") {
                            failures.push(format!("ip {}: {err}", step.join(" ")));
                        }
                    }
                    Err(e) => failures.push(format!("ip {}: {e}", step.join(" "))),
                }
            }
            return if failures.is_empty() { Ok(()) } else { Err(failures.join("; ")) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            Err("policy routing is implemented for Linux only".to_string())
        }
    }
}

/// Spawn a routing/system command through the crate's one spawn helper
/// ([`crate::process::command`]): no console window flashes on Windows, and
/// the child gets the original open-file limit, not the daemon's raised one
/// (fd_limit).
pub(crate) fn command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    crate::process::command(program)
}

/// Send one packet this device wants on the overlay to the peer whose route
/// covers `dst`: recorded with the gate first (so its reply is recognised),
/// and never a silent drop for size (too_big.rs). The one outbound path, for
/// the host's packets and the daemon's own server's.
async fn route_out(
    pkt: &[u8],
    dst: IpAddr,
    routes: &Mutex<RouteTable>,
    gate: &Gate,
    endpoint: &Endpoint,
    health: &health::Health,
    size_counts: &TooBigCounts,
) {
    let peer = routes.lock().await.lookup_with_pid(dst);
    let Some((t, pid)) = peer else {
        gate.unrouted();
        return;
    };
    gate.outbound(&pid, pkt);
    match too_big::decide(pkt, t.max_datagram_size()) {
        too_big::Fit::Send => {
            let _ = t.send_datagram(pkt);
        }
        too_big::Fit::Reply(r) => {
            size_counts.replied.fetch_add(1, Ordering::Relaxed);
            let _ = endpoint.send_tun(&r, health).await;
        }
        too_big::Fit::Fragments(fs) => {
            size_counts.fragmented.fetch_add(1, Ordering::Relaxed);
            for f in fs {
                let _ = t.send_datagram(&f);
            }
        }
        too_big::Fit::Drop => {
            size_counts.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl L3 {
    /// Start the overlay. In CRYPTO mode (`identity` set) the endpoint takes this
    /// node's derived `<addr>/128` and the whole overlay prefix routes to it; in
    /// manual mode `cidr` is used verbatim (PSK/lab). `mode` picks the packet
    /// endpoint: Kernel needs CAP_NET_ADMIN; Userspace needs none; Auto tries the
    /// kernel TUN and silently falls back to the userspace netstack if it can't be
    /// created (no cap, no /dev/net/tun, container without `ip`, locked netns).
    /// `TUNLION_L3_USERSPACE=1` forces Userspace regardless of `mode`.
    pub async fn start(cidr: &str, mtu: u32, identity: Option<Identity>, mode: L3Mode) -> Result<Arc<L3>> {
        Self::start_with(cidr, mtu, identity, mode, L3Options::default()).await
    }

    /// [`start`](L3::start) with the host's prefixes, signaling carve-outs,
    /// terminal sink and PERSISTED announce sequence. The CLI daemon uses this;
    /// an embedder that has none of those can call `start` directly.
    pub async fn start_with(
        cidr: &str,
        mtu: u32,
        identity: Option<Identity>,
        mode: L3Mode,
        opts: L3Options,
    ) -> Result<Arc<L3>> {
        let L3Options { underlay_addrs, log, next_seq, access, names_cache, upstream_dns } = opts;
        cidr.split('/')
            .next()
            .and_then(|a| a.parse::<IpAddr>().ok())
            .ok_or_else(|| anyhow!("bad overlay address '{cidr}', want IP/PREFIX"))?;
        let mode = if std::env::var("TUNLION_L3_USERSPACE").as_deref() == Ok("1") {
            L3Mode::Userspace
        } else {
            mode
        };
        let crypto = identity.is_some();
        let v4_required = mode == L3Mode::Kernel;
        // This node's v4 overlay address (crypto mode), derived from its identity key.
        // Passed to the kernel path so the TUN also carries our v4 address + route.
        let my_v4 = identity.as_ref().map(|id| id.addr_v4());
        // Keep the concrete NetstackTun (for bind/dial) AND the dyn handle (for the
        // datagram pumps) when userspace; `None` netstack == kernel TUN.
        let v4_cidr = my_v4.map(|v4| format!("{v4}/32"));
        let open_netstack = || -> Result<(Arc<dyn TunDevice>, Option<Arc<NetstackTun>>)> {
            let ns = Arc::new(NetstackTun::open_dual(
                IFNAME,
                cidr,
                v4_cidr.as_deref(),
                mtu,
            )?);
            Ok((ns.clone() as Arc<dyn TunDevice>, Some(ns)))
        };
        let (tun, netstack): (Option<Arc<dyn TunDevice>>, Option<Arc<NetstackTun>>) = match mode {
            L3Mode::Userspace => {
                // Windows: an elevated daemon in a folder the user can change
                // is userspace by decision (`kernel_rights`); say why once.
                #[cfg(windows)]
                if let Some(why) = tun::l3_blocker() {
                    log.say(&format!(
                        "  {} no kernel TUN: {}",
                        log.paint(Tone::Brand, "●"),
                        diagnose_tun_failure(&why, false)
                    ));
                }
                open_netstack().map(|(t, ns)| (Some(t), ns))?
            }
            L3Mode::Kernel => match open_kernel(cidr, mtu, crypto, my_v4, true, log.as_ref()).await {
                Ok(t) => (Some(t), None),
                Err(e) if kernel_open_failure_is_final(tun::device_from_helper()) => return Err(e),
                Err(e) => {
                    log.critical(&format!(
                        "  ! no kernel overlay yet: {e:#}. It opens when the network helper serves it."
                    ));
                    (None, None)
                }
            },
            L3Mode::Auto => match open_kernel(cidr, mtu, crypto, my_v4, false, log.as_ref()).await {
                Ok(t) => (Some(t), None),
                Err(e) => {
                    log.say(&format!(
                        "  {} no kernel TUN: {}",
                        log.paint(Tone::Brand, "●"),
                        diagnose_tun_failure(&e.to_string(), ipv6_disabled())
                    ));
                    log.say(&format!(
                        "    {} using the userspace overlay (zero privilege): no kernel routes, \
                         no host firewall, and WireGuard cannot be used",
                        log.paint(Tone::Dim, "·")
                    ));
                    open_netstack().map(|(t, ns)| (Some(t), ns))?
                }
            },
        };
        let userspace = netstack.is_some();
        let endpoint_alive = Arc::new(AtomicBool::new(tun.is_some()));
        let endpoint = Arc::new(Endpoint::new(tun));
        let routes: Arc<Mutex<RouteTable>> = Arc::new(Mutex::new(RouteTable::default()));
        let v4_path = names_cache.as_deref().map(|c| c.with_file_name("v4-held.json"));
        let names_svc = Arc::new(names_svc::NameService::new(
            if userspace { None } else { Some(endpoint.name()) },
            access.clone(),
            log.clone(),
            names_cache,
        ).with_upstream(upstream_dns.clone()));
        let (health, health_owner) = health::channel(log.clone());
        // The inbound gate. Our overlay addresses are ours even where no
        // interface carries them (the userspace netstack).
        let overlay: Vec<IpAddr> = identity
            .as_ref()
            .map(|id| vec![IpAddr::V6(id.addr()), IpAddr::V4(id.addr_v4())])
            .unwrap_or_default();
        let gate = Arc::new(Gate::new(overlay.clone()));
        let me = identity.as_ref().map(|id| id.pubkey());
        let v4_ledger = Arc::new(std::sync::Mutex::new(
            tokio::task::spawn_blocking(move || v4_owner::Ledger::load_blocking(v4_path)).await.unwrap_or_default(),
        ));
        {
            let host = access();
            let held = held_now(&v4_ledger, me, &host);
            gate.refresh(host, gate::interface_addrs(), &overlay);
            apply_v4(held, &routes, &gate, &names_svc, log.as_ref()).await;
        }
        let gate_refresher = {
            let gate = gate.clone();
            let access = access.clone();
            let overlay = overlay.clone();
            let (ledger, routes, names_svc, log) = (v4_ledger.clone(), routes.clone(), names_svc.clone(), log.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(GATE_REFRESH).await;
                    let access = access.clone();
                    let ledger = ledger.clone();
                    let Ok((host, ifaces, held)) = tokio::task::spawn_blocking(move || {
                        let host = access();
                        let held = held_now(&ledger, me, &host);
                        (host, gate::interface_addrs(), held)
                    })
                    .await
                    else {
                        continue;
                    };
                    gate.refresh(host, ifaces, &overlay);
                    apply_v4(held, &routes, &gate, &names_svc, log.as_ref()).await;
                }
            })
        };
        let l3 = Arc::new(L3 {
            endpoint: endpoint.clone(),
            reader: Mutex::new(None),
            cidr: cidr.to_string(),
            mtu,
            crypto,
            address_v4: my_v4,
            v4_required,
            health: health.clone(),
            routes: routes.clone(),
            readers: Mutex::new(HashMap::new()),
            drains: Mutex::new(HashMap::new()),
            by_pid: Mutex::new(HashMap::new()),
            verdicts: Default::default(),
            too_big: Default::default(),
            pump_links: Default::default(),
            identity,
            kernel_subnets: Arc::new(Mutex::new(std::collections::HashSet::new())),
            exit_route_state: Mutex::new(None),
            installed_exit: std::sync::Mutex::new(None),
            split_decided: Mutex::new(None),
            link_underlay: std::sync::Mutex::new(Vec::new()),
            exit_corrected: std::sync::Mutex::new(None),
            seen_seq: Mutex::new(HashMap::new()),
            names: Mutex::new(HashMap::new()),
            netstack,
            log,
            served: Default::default(),
            granted: Mutex::new(HashMap::new()),
            exit_pref: std::sync::Mutex::new(crate::mesh::route::ExitPref::Granted),
            exits: Default::default(),
            underlay_addrs,
            underlay_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
            exit_refusal: std::sync::Mutex::new(None),
            next_seq,
            names_svc: names_svc.clone(),
            endpoint_alive,
            gate: gate.clone(),
            _gate_refresher: Some(gate_refresher),
            access,
            upstream_dns,
            v4_ledger,
            capture: Arc::new(std::sync::OnceLock::new()),
            capture_ports: Mutex::new(Vec::new()),
            access_changed: tokio::sync::watch::channel(0).0,
        });
        let _ = names_svc.spawn_rebuilder();
        l3.start_reader().await;
        // The single health owner lives only as long as the endpoint (weak
        // backend); the startup check runs after the endpoint is built.
        let _ = health_owner.spawn(Arc::downgrade(&l3));
        #[cfg(target_os = "macos")]
        if !userspace && tun::device_from_helper() {
            let weak = Arc::downgrade(&l3);
            let watched = tun::utun_helper::watch_serving(move || weak.upgrade().map(|l3| l3.helper_serving()).is_some());
            if let Err(e) = watched {
                l3.log.critical(&format!("  ! the overlay cannot watch for the network helper: {e:#}"));
            }
        }
        l3.health.request();
        // Read the named underlay now, so it is at hand when an exit is chosen.
        l3.refresh_underlay();
        Ok(l3)
    }

    /// Spawn the one TUN -> datagram reader for the current endpoint. Each
    /// packet's dest IP selects the peer link (cryptokey-routing style); a miss
    /// is counted by the gate, an oversize packet gets the router answer
    /// (too_big.rs), and a send error on the TUN wakes overlay health.
    fn spawn_reader(&self) -> tokio::task::JoinHandle<()> {
        let endpoint = self.endpoint.clone();
        let routes = self.routes.clone();
        let gate = self.gate.clone();
        let names_svc = self.names_svc.clone();
        let size_counts = self.too_big.clone();
        let endpoint_alive = self.endpoint_alive.clone();
        let health = self.health.clone();
        let upstream_dns = self.upstream_dns.clone();
        let log = self.log.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = match endpoint.recv(&mut buf).await {
                    Ok(0) => {
                        endpoint_alive.store(false, Ordering::Relaxed);
                        health.request();
                        break; // endpoint closed
                    }
                    Ok(n) => n,
                    Err(_) => {
                        endpoint_alive.store(false, Ordering::Relaxed);
                        health.request();
                        break; // TUN/netstack dead -> endpoint is gone
                    }
                };
                let Some(dst) = dest_ip(&buf[..n]) else { continue };
                // A name query to the responder is answered right here, back
                // into the TUN; it never reaches a peer. On a VPN with no split
                // DNS, names outside the mesh go to the phone's own upstream.
                if dst == IpAddr::V6(dns::RESPONDER_V6) {
                    match dns::vpn_query(&buf[..n], &names_svc.zone()) {
                        Some(dns::VpnQuery::Reply(reply)) => {
                            log.debug(&format!("  dns: local reply {} bytes to the VPN resolver client", reply.len()));
                            let _ = endpoint.send_tun(&reply, &health).await;
                        }
                        Some(dns::VpnQuery::Forward { client, sport, query }) => {
                            log.debug(&format!("  dns: forward {} byte query from {client}#{sport} to {} upstream(s)", query.len(), upstream_dns.len()));
                            let endpoint = endpoint.clone();
                            let health = health.clone();
                            let upstreams = upstream_dns.clone();
                            tokio::spawn(async move {
                                match forward_dns(&query, &upstreams).await {
                                    Some(response) => {
                                        let pkt = dns::wrap_udp6_response(client, sport, &response);
                                        let _ = endpoint.send_tun(&pkt, &health).await;
                                    }
                                    None => {}
                                }
                            });
                        }
                        None => log.debug("  dns: ignored a packet to the responder that was not a query"),
                    }
                    continue;
                }
                route_out(&buf[..n], dst, &routes, &gate, &endpoint, &health, &size_counts).await;
            }
        })
    }

    /// Carry the daemon's own server stack's replies ([`L3::capture_listen`])
    /// to the peers, by the same routing every outbound packet takes.
    fn spawn_capture_reader(&self, stack: Arc<NetstackTun>) {
        let endpoint = self.endpoint.clone();
        let routes = self.routes.clone();
        let gate = self.gate.clone();
        let size_counts = self.too_big.clone();
        let health = self.health.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = stack.recv(&mut buf).await {
                if n == 0 {
                    break;
                }
                let Some(dst) = dest_ip(&buf[..n]) else { continue };
                route_out(&buf[..n], dst, &routes, &gate, &endpoint, &health, &size_counts).await;
            }
        });
    }

    async fn start_reader(&self) {
        let handle = self.spawn_reader();
        if let Some(old) = self.reader.lock().await.replace(handle) {
            old.abort();
        }
    }

    /// Replace the live kernel endpoint with a fresh descriptor-backed TUN
    /// (Android VpnService re-establishing the interface for a new route set).
    /// Routes, peers, pumps and names stay; only the packet endpoint and its
    /// reader are swapped.
    #[cfg(target_os = "android")]
    pub async fn replace_fd_tun(&self) -> Result<()> {
        let tun: Arc<dyn TunDevice> = Arc::new(tun::open_kernel_tun_async(IFNAME, &self.cidr, self.mtu).await?);
        self.endpoint.replace(tun).await;
        self.endpoint_alive.store(true, Ordering::Relaxed);
        self.start_reader().await;
        Ok(())
    }

    /// Where every datagram went, per peer link (`Transport::datagram_report`
    /// plus the pump's failed TUN writes), and the kernel TUN's own counters:
    /// `tx_dropped` there is packets the host sent into the overlay that the
    /// daemon did not read in time.
    pub fn datagram_report(&self) -> serde_json::Value {
        let links = self.pump_links.report();
        let mut tun = serde_json::Map::new();
        if self.netstack.is_none() {
            for k in ["tx_packets", "tx_dropped", "rx_packets", "rx_dropped"] {
                let p = format!("/sys/class/net/{}/statistics/{k}", self.endpoint.name());
                if let Some(v) = std::fs::read_to_string(&p).ok().and_then(|v| v.trim().parse::<u64>().ok()) {
                    tun.insert(k.into(), v.into());
                }
            }
        }
        serde_json::json!({ "links": links, "tun": tun })
    }

    /// Re-read the host's access inputs and interface addresses now.
    pub async fn refresh_access(&self) {
        let access = self.access.clone();
        let overlay: Vec<IpAddr> = self
            .identity
            .as_ref()
            .map(|id| vec![IpAddr::V6(id.addr()), IpAddr::V4(id.addr_v4())])
            .unwrap_or_default();
        let (ledger, me) = (self.v4_ledger.clone(), self.identity.as_ref().map(|id| id.pubkey()));
        if let Ok((host, ifaces, held)) = tokio::task::spawn_blocking(move || {
            let host = access();
            let held = held_now(&ledger, me, &host);
            (host, gate::interface_addrs(), held)
        })
        .await
        {
            self.gate.refresh(host, ifaces, &overlay);
            apply_v4(held, &self.routes, &self.gate, &self.names_svc, self.log.as_ref()).await;
        }
        self.access_inputs_changed().await;
    }

    /// The access inputs were read again (a store change, here or by
    /// gossip): live door connections re-decide, and a publish, rename or
    /// stop rebuilds the names served now rather than at their next tick.
    /// Every store-change path reaches it through [`L3::refresh_access`].
    async fn access_inputs_changed(&self) {
        self.access_changed.send_modify(|n| *n = n.wrapping_add(1));
        let names = self.names_svc.clone();
        if let Ok(true) = tokio::task::spawn_blocking({
            let names = names.clone();
            move || names.services_changed()
        })
        .await
        {
            names.rebuild_soon();
        }
    }

    /// `verified` (when given) claims its v4 address from now on; who holds
    /// each v4 overlay address now is handed to every consumer.
    async fn settle_v4(&self, verified: Option<[u8; 32]>) {
        let access = self.access.clone();
        let (ledger, me) = (self.v4_ledger.clone(), self.identity.as_ref().map(|id| id.pubkey()));
        if let Ok(held) = tokio::task::spawn_blocking(move || {
            if let Some(k) = verified {
                ledger.lock().unwrap_or_else(|e| e.into_inner()).saw_blocking(&k);
            }
            held_now(&ledger, me, &access())
        })
        .await
        {
            apply_v4(held, &self.routes, &self.gate, &self.names_svc, self.log.as_ref()).await;
        }
    }

    /// This node's overlay address (crypto mode only).
    pub fn my_addr(&self) -> Option<Ipv6Addr> {
        self.identity.as_ref().map(|i| i.addr())
    }

    /// This node's dual-stack IPv4 overlay address (crypto mode only), key-derived
    /// in the reserved 198.18.0.0/15 range.
    pub fn my_addr_v4(&self) -> Option<std::net::Ipv4Addr> {
        self.identity.as_ref().map(|i| i.addr_v4())
    }

    /// True when running on the userspace netstack (no kernel TUN / no privilege).
    /// Callers use this to warn that host firewalling is bypassed and that native
    /// tools need the proxy/dial to reach a device by name.
    pub fn is_userspace(&self) -> bool {
        self.netstack.is_some()
    }

    /// Is the packet endpoint still alive? A dead TUN pump or netstack task
    /// means a published `ready` must be downgraded, not kept forever.
    pub fn l3_live(&self) -> bool {
        self.endpoint_alive.load(Ordering::Relaxed)
            && self.netstack.as_ref().map_or(true, |ns| ns.poll_task_running())
    }

    /// The network helper is serving (its socket appeared): an overlay
    /// without a live endpoint asks health to open it.
    pub fn helper_serving(&self) {
        if !self.l3_live() {
            self.health.request();
        }
    }

    /// Queue the single overlay health owner to re-check owned OS state.
    /// Non-blocking: the event worker and signal paths only wake the owner.
    pub fn check_overlay(&self) {
        self.health.request();
    }

    /// Access the overlay identity (crypto mode only).
    pub fn identity_ref(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    /// Insert a name entry into the name table (for self-registration).
    pub async fn names_insert(&self, pid: &str, name: &str, v6: Ipv6Addr, v4: Option<Ipv4Addr>) {
        self.names.lock().await.insert(pid.to_string(), (name.to_string(), v6, v4));
    }

    /// Re-label an existing peer without touching its routes.
    ///
    /// A fleet peer can announce its overlay address BEFORE `fleet-hello` has
    /// established what it is called, and the route must be installed at announce
    /// time (that is what makes the mesh instant). The name is therefore whatever
    /// the link was showing then, which for an unverified fleet link is a
    /// placeholder. Once the certificate names the device, the MagicDNS entry has
    /// to catch up, or the peer is reachable as a nonsense hostname.
    /// Returns true when an entry was actually re-labelled.
    pub async fn rename_peer(&self, pid: &str, name: &str) -> bool {
        let mut names = self.names.lock().await;
        match names.get(pid) {
            Some((current, v6, v4)) if current != name => {
                let (v6, v4) = (*v6, *v4);
                names.insert(pid.to_string(), (name.to_string(), v6, v4));
                self.gate.rename(pid, name);
                true
            }
            _ => false,
        }
    }

    /// Dial `dst:port` over the overlay, in BOTH modes: a kernel `TcpStream`
    /// (routed via tunlion0) or an in-process smoltcp connection. This is what lets
    /// a node reach a peer's OVERLAY-exposed service (an `expose` bound on the
    /// overlay IP, which an L2 loopback open cannot reach) - and the ONLY way a
    /// userspace node (no kernel route) reaches `<device>:port` at all.
    pub async fn dial(&self, dst: Ipv6Addr, port: u16) -> Result<OverlayStream> {
        match &self.netstack {
            Some(ns) => Ok(OverlayStream::Netstack(ns.dial(dst, port).await?)),
            None => {
                let s = tokio::net::TcpStream::connect(std::net::SocketAddr::new(IpAddr::V6(dst), port)).await?;
                Ok(OverlayStream::Kernel(s))
            }
        }
    }

    /// Listen on `port` on this node's overlay address, returning an endpoint that
    /// works in BOTH modes: a kernel `TcpListener` bound to the overlay IP, or a
    /// userspace smoltcp listener. `expose` rides this so it is TUN-free.
    pub async fn bind(&self, port: u16) -> Result<OverlayListener> {
        match &self.netstack {
            Some(ns) => Ok(OverlayListener::Netstack(ns.listen(port).await?)),
            None => {
                let addr = self.my_addr().ok_or_else(|| anyhow!("L3 overlay address not set"))?;
                let l = tokio::net::TcpListener::bind(std::net::SocketAddr::new(IpAddr::V6(addr), port)).await?;
                Ok(OverlayListener::Kernel(l))
            }
        }
    }

    /// Every overlay address this device has, v6 then v4 (see
    /// [`crate::mesh::overlay_bind_set`]).
    pub fn listen_addrs(&self) -> Vec<IpAddr> {
        crate::mesh::overlay_bind_set(self.my_addr(), self.my_addr_v4())
    }

    /// Listen on TCP `port` on this device's overlay addresses IN FRONT of
    /// the host: the peers' packets to it go to the daemon's own stack, never
    /// the host's, so it works with an sshd listening on 0.0.0.0:22 and
    /// leaves that sshd reachable on every other address. Both modes. The
    /// gate then lets a peer's own packets reach it
    /// (`tunlion_access::filter::Own::daemon_served`); the server decides.
    pub async fn capture_listen(&self, port: u16) -> Result<OverlayListener> {
        let id = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow!("this overlay has no identity, so no address of its own to serve"))?;
        // Held to the end: callers registering ports at once open one stack.
        let mut ports = self.capture_ports.lock().await;
        // One server per port: a second listener would split its SYNs.
        if ports.contains(&port) {
            return Err(anyhow!("overlay port {port} is already served by this daemon"));
        }
        let stack = match self.capture.get() {
            Some(s) => s.clone(),
            None => {
                let v6 = format!("{}/128", id.addr());
                let v4 = format!("{}/32", id.addr_v4());
                let stack = Arc::new(NetstackTun::open_dual("tunlion-served", &v6, Some(&v4), self.mtu)?);
                if self.capture.set(stack.clone()).is_err() {
                    return Err(anyhow!("the served stack was opened twice"));
                }
                self.spawn_capture_reader(stack.clone());
                stack
            }
        };
        let listener = stack.listen(port).await?;
        ports.push(port);
        // Only once the listener is armed: until then the port is the host's.
        self.gate.capture(port);
        Ok(OverlayListener::Netstack(listener))
    }

    /// The device key behind overlay address `addr`, and this device's name
    /// for it ([`Gate::device_at`]).
    pub fn device_at(&self, addr: IpAddr) -> Option<([u8; 32], String)> {
        self.gate.device_at(addr)
    }

    /// Open the named-services front door: serve overlay ports 80 and 443
    /// ([`service_door`]), forwarding each named service to `target(port)`,
    /// the port's `expose` binding (none: not shared here). Peers arrive
    /// through the overlay capture. No socket is held on the host's own
    /// overlay addresses: a web server of the host's binding the wildcard
    /// 80/443 must always be able to start.
    /// Returns why a port could not be served, per port.
    pub async fn start_service_door(&self, target: Arc<dyn Fn(u16) -> Option<String> + Send + Sync>) -> Vec<(u16, String)> {
        let Some(id) = self.identity.as_ref() else {
            return vec![(service_door::HTTP_PORT, "this overlay has no identity".into())];
        };
        let names = self.names_svc.clone();
        let gate = self.gate.clone();
        let door = service_door::Door {
            access: self.access.clone(),
            zone: Arc::new(move || names.zone_for_peers(None)),
            me: id.addr(),
            device_at: Arc::new(move |a| gate.device_at(a).map(|(k, _)| k)),
            target,
            changed: self.access_changed.subscribe(),
            held: service_door::Held::default(),
        };
        let mut failed = Vec::new();
        for port in [service_door::HTTP_PORT, service_door::TLS_PORT] {
            match self.capture_listen(port).await {
                Ok(l) => {
                    tokio::spawn(door.clone().serve(port, Box::new(l)));
                }
                Err(e) => failed.push((port, format!("{e:#}"))),
            }
        }
        failed
    }

    /// Listen on `port` on ONE overlay address of this device, in both modes:
    /// a kernel `TcpListener` bound to exactly that address, or a userspace
    /// listener that takes only SYNs to it. `expose` binds each address of
    /// [`L3::listen_addrs`] this way. An address that is not one of them is
    /// refused, so nothing is ever published off the overlay.
    pub async fn bind_on(&self, addr: IpAddr, port: u16) -> Result<OverlayListener> {
        if !self.listen_addrs().contains(&addr) {
            return Err(anyhow!("{addr} is not an overlay address of this device"));
        }
        match &self.netstack {
            Some(ns) => Ok(OverlayListener::Netstack(ns.listen_on(addr, port).await?)),
            None => Ok(OverlayListener::Kernel(tokio::net::TcpListener::bind(std::net::SocketAddr::new(addr, port)).await?)),
        }
    }

    /// True if a route to `addr` is installed. Says nothing about the link:
    /// a route outlives it on purpose.
    pub async fn has_route(&self, addr: IpAddr) -> bool {
        self.routes.lock().await.contains_host(&addr)
    }

    /// Every link's verdict now. The receive loop says it every pass
    /// (`Conn::link_verdicts`); this plane keeps no liveness of its own.
    pub fn note_link_verdicts(&self, verdicts: Vec<(String, Liveness)>) {
        *self.verdicts.lock().unwrap_or_else(|e| e.into_inner()) = verdicts.into_iter().collect();
    }

    fn link_is_up(&self, pid: &str) -> bool {
        self.verdicts.lock().unwrap_or_else(|e| e.into_inner()).get(pid).is_some_and(|v| v.answering())
    }

    /// True if `addr` is a verified overlay peer: a route is installed for it
    /// AND the link that carries it is at the registry's Up verdict.
    pub async fn is_verified_peer(&self, addr: IpAddr) -> bool {
        let Some(pid) = self.routes.lock().await.pid_of_host(&addr) else { return false };
        self.link_is_up(&pid)
    }

    /// Resolve a device name (`dvps` or `dvps.<mesh>`) to its overlay address,
    /// so a `dial` targets an address DERIVED from a paired identity, never one
    /// the client asserts. The zone's rules, read from the table now: a name two
    /// devices share resolves to nothing. Shadowing is not applied: a name typed
    /// to tunlion means a device; it only decides what native tools see.
    pub async fn addr_of(&self, name: &str) -> Option<Ipv6Addr> {
        self.device_entry(name).await.map(|e| e.v6)
    }

    /// The v4 overlay address for a device name (if dual-stack).
    pub async fn addr_v4_of(&self, name: &str) -> Option<Ipv4Addr> {
        self.device_entry(name).await.and_then(|e| e.v4)
    }

    async fn device_entry(&self, name: &str) -> Option<dns::Entry> {
        let entries: Vec<dns::Entry> = self
            .names
            .lock()
            .await
            .values()
            .map(|(n, v6, v4)| dns::Entry { name: n.clone(), v6: *v6, v4: *v4 })
            .collect();
        let entries = self.names_svc.with_known(entries);
        // A service name means the device that serves it.
        let names = self.names_svc.clone();
        let name = name.to_string();
        tokio::task::spawn_blocking(move || names.zone_for_peers(Some(entries)).resolve(&name).cloned())
            .await
            .ok()
            .flatten()
    }

    /// The names served right now (for status and the proxy).
    pub fn zone(&self) -> dns::Zone {
        self.names_svc.zone()
    }

    /// Build a signed announce of our address bound to link channel-binding `cb`.
    /// `None` in manual mode (no identity to sign with).
    pub fn make_announce(&self, cb: &[u8]) -> Option<Announce> {
        let id = self.identity.as_ref()?;
        // The host supplies PERSISTED sequencing (the CLI's file-backed counter).
        // A counter that restarts at zero gets a restarted peer rejected forever
        // by the very check below; the default is honest about being in-process.
        let seq = (self.next_seq)();
        // CARRY THE SERVED PREFIXES. This used to call `announce`, which
        // hardcodes `routes: Vec::new()`, so a router set up its own
        // forwarding, printed "carrying 10.66.0.0/24 for peers", and then
        // told no one. The receiving half was
        // complete and correct the whole time: it called verify_routes, found an
        // empty set, and installed nothing. Nothing logged an error at either
        // end, because neither end was wrong on its own.
        let served = self.served.read().unwrap_or_else(|e| e.into_inner()).clone();
        let a = if served.routes.is_empty() { id.announce(seq, cb) } else { id.announce_with_routes(seq, cb, served.routes) };
        Some(id.with_facts(a, cb, served.facts))
    }

    /// What this node serves and says about itself, for its next announces.
    /// True when it changed (the caller announces it again on every link).
    pub fn set_served(&self, served: Served) -> bool {
        let mut cur = self.served.write().unwrap_or_else(|e| e.into_inner());
        if *cur == served {
            return false;
        }
        *cur = served;
        true
    }

    /// The `exit-node` setting; applied to the route table now.
    pub async fn set_exit_pref(&self, pref: crate::mesh::route::ExitPref) {
        let changed = {
            let mut cur = self.exit_pref.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *cur != pref;
            *cur = pref;
            changed
        };
        if changed {
            self.apply_granted().await;
        }
    }

    /// The routers whose exit route is installed for this device, and the
    /// one in use ([`crate::mesh::route::exit_choice`]).
    pub fn exits(&self) -> Exits {
        self.exits.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Accept an announce's sequence number, or reject it as stale.
    ///
    /// MUST be called only AFTER `Announce::verify` has passed. Verify proves
    /// address-is-key, channel binding and possession; none of those stop a
    /// GENUINE announce being captured and replayed onto the SAME channel
    /// later, because the binding still matches. This is what stops that.
    ///
    /// The attack it closes: peer P announces address X (seq 3), then moves and
    /// announces Y (seq 5), and `add_peer` retires X and installs Y. An
    /// adversary on the channel replays the captured seq-3 announce; signature
    /// verifies, binding matches, and `add_peer` retires Y and reinstalls X.
    /// That is an address ROLLBACK, and it lands precisely because add_peer is
    /// idempotent for identical content and DESTRUCTIVE for stale content. The
    /// sequence is the only field that distinguishes the two.
    ///
    /// Strictly increasing, not contiguous: the persisted counter may skip
    /// numbers after a crash and that is fine.
    ///
    /// This RECORDS the sequence: call it where the announce takes effect. A
    /// check that may still refuse (not a member yet, superseded, mismatch)
    /// uses [`L3::seq_is_fresh`] first and records here only once it installs,
    /// or the next genuine announce reads as a replay and the route never comes.
    pub async fn accept_seq(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        let mut seen = self.seen_seq.lock().await;
        if !filament_overlay::seq_is_fresh(seen.get(pubkey).copied(), seq) {
            return false;
        }
        seen.insert(*pubkey, seq);
        true
    }

    /// Whether `seq` would be accepted, without recording it.
    pub async fn seq_is_fresh(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        filament_overlay::seq_is_fresh(self.seen_seq.lock().await.get(pubkey).copied(), seq)
    }

    /// [`L3::attach_peer`] then [`L3::route_host`] on the same link: a test
    /// fixture. The daemon attaches each bound link and routes only the one
    /// `link_manager::route_link` names.
    #[cfg(test)]
    pub async fn add_peer(
        &self,
        pid: &str,
        petname: &str,
        peer_ip: IpAddr,
        peer_ip_v4: Option<IpAddr>,
        device_key: Option<[u8; 32]>,
        t: Arc<dyn Transport>,
    ) {
        self.attach_peer(pid, petname, peer_ip, peer_ip_v4, device_key, t.clone()).await;
        self.route_host(pid, peer_ip, t).await;
    }

    /// Attach a VERIFIED link of a peer to the overlay, without routing to it:
    /// its datagrams reach the TUN through the inbound gate (ONE pump per link),
    /// its overlay addresses are recorded under `pid` so a link drop can retract
    /// them, and `petname` is registered for MagicDNS. `peer_ip` is the v6 ULA
    /// (always); `peer_ip_v4` is the peer's v4 address in dual-stack mode (both
    /// derive from the same verified key). A prior pump for this pid on the
    /// same transport is aborted; one on a transport the link moved off keeps
    /// reading it while it lives ([`pump_keeps_reading`]), and neither leaks
    /// the old reader or its connection (fix #2). Skips links that can't carry datagrams. Which link the host route
    /// rides is [`L3::route_host`]'s, decided by `link_manager::route_link`.
    pub async fn attach_peer(
        &self,
        pid: &str,
        petname: &str,
        peer_ip: IpAddr,
        peer_ip_v4: Option<IpAddr>,
        device_key: Option<[u8; 32]>,
        t: Arc<dyn Transport>,
    ) {
        if !t.supports_datagrams() {
            return;
        }
        // Every overlay address this peer answers to (v6 always; v4 in dual-stack).
        let mut ips = vec![peer_ip];
        if let Some(v4) = peer_ip_v4 {
            if !ips.contains(&v4) {
                ips.push(v4);
            }
        }
        // Retire any address a prior incarnation of this pid installed that is no
        // longer ours to serve (its overlay IP may have changed across a re-key).
        if let Some(old) = self.by_pid.lock().await.insert(pid.to_string(), ips.clone()) {
            for ip in old {
                if !ips.contains(&ip) {
                    self.routes.lock().await.remove_host_owned_by(&ip, pid);
                }
            }
        }
        // The responder address is never a peer's.
        if peer_ip == IpAddr::V6(dns::RESPONDER_V6) {
            return;
        }
        // Record <name> -> v6 addr (+ v4 if dual-stack) and rebuild the zone.
        if let IpAddr::V6(v6) = peer_ip {
            let v4 = peer_ip_v4.and_then(|ip| match ip {
                IpAddr::V4(a) => Some(a),
                _ => None,
            });
            self.names.lock().await.insert(pid.to_string(), (sanitize_host(petname), v6, v4));
            // Remembered for offline restarts; served from memory only while
            // the local store lists the device as a member.
            if let Some(k) = device_key {
                self.names_svc.remember(k, dns::Entry { name: sanitize_host(petname), v6, v4 });
            }
            self.refresh_names().await;
        }
        // The key is verified: it claims its v4 address from now on, and who
        // holds that address is settled before the gate learns the peer.
        if let Some(k) = device_key {
            self.settle_v4(Some(k)).await;
        }
        // The gate learns the peer before its first packet can arrive.
        self.gate.peer_up(pid, petname, ips.clone(), device_key);
        // ONE datagram->TUN pump per link (a peer's datagrams carry both families;
        // each packet passes the inbound gate, then the TUN demuxes by dest).
        let endpoint = self.endpoint.clone();
        let health = self.health.clone();
        let t_reader = t.clone();
        let gate = self.gate.clone();
        let pump_pid = pid.to_string();
        let pump_verdicts = self.verdicts.clone();
        let tun_err = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // One pump reads a transport: the same transport attached again
        // replaces its pump, a different one leaves the old pump draining.
        let same_transport = self.pump_links.pumping(pid, &t);
        let pump_token = self.pump_links.insert(pid, petname, t.clone(), tun_err.clone());
        let pumps = self.pump_links.clone();
        let capture = self.capture.clone();
        let handle = tokio::spawn(async move {
            // One timer for the pump's life. A `sleep` inside the select was a
            // new timer registered and cancelled for every packet, on the
            // runtime's shared timer wheel.
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            let mut batch: Vec<bytes::Bytes> = Vec::with_capacity(PUMP_BATCH);
            loop {
                tokio::select! {
                    r = t_reader.recv_datagrams(&mut batch, PUMP_BATCH) => match r {
                        Ok(()) => {
                            for pkt in batch.drain(..) {
                                gate.received(&pump_pid);
                                match gate.inbound_answer(&pump_pid, &pkt) {
                                    // A port the daemon serves itself (ssh on
                                    // the overlay): its stack, never the host's.
                                    gate::Inbound::Deliver => {
                                        if let Some(stack) = capture.get().filter(|_| gate.served_packet(&pkt)) {
                                            // Budgeted per device (both its addresses).
                                            let put = match device_key {
                                                Some(k) => stack.send_as(&pkt, k).await,
                                                None => stack.send(&pkt).await,
                                            };
                                            if put.is_ok() {
                                                gate.delivered(&pump_pid);
                                            }
                                        } else if endpoint.send_tun(&pkt, &health).await {
                                            gate.delivered(&pump_pid);
                                        } else {
                                            tun_err.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    // Back to the sender on the link it came by.
                                    gate::Inbound::Reset(rst) => {
                                        let _ = t_reader.send_datagram(&rst);
                                    }
                                    gate::Inbound::Drop => {}
                                }
                            }
                        }
                        Err(_) => break, // link closed
                    },
                    // Wake periodically so a zombie link (alive at QUIC but dead
                    // for datagrams) is noticed even if read_datagram never errors,
                    // and a replaced transport nobody holds is let go.
                    _ = tick.tick() => {
                        let current = pumps.current(&pump_pid, pump_token);
                        // Held by something besides this pump (the drain of a
                        // replaced path, a route, the transport's own tasks).
                        // The registry's clone counts only while current.
                        let held_elsewhere = Arc::strong_count(&t_reader) > 1;
                        if !pump_keeps_reading(current, link_lost(&pump_verdicts, &pump_pid), !carries(&t_reader), held_elsewhere) {
                            break;
                        }
                    }
                }
            }
            // The pump and its link end together: the registry entry goes
            // with the pump, and only if a replacement did not already take
            // this pid. The route stays (continuity, below); the map tracks
            // only the live pump and its transport.
            pumps.remove(&pump_pid, pump_token);
            // CONTINUITY: on transport death we do NOT retract the routes. The
            // overlay IPs stay in the table pointing at the (now dead) transport,
            // so datagrams merely drop (the inner TCP pauses, like WireGuard) until
            // the peer's repair calls add_peer, which atomically SWAPS in the fresh
            // transport (aborting this finished pump). Retracting here would open a
            // routability gap that can reset a live session across a link repair.
        });
        let old = self.readers.lock().await.insert(pid.to_string(), handle.abort_handle());
        let mut drains = self.drains.lock().await;
        let draining = drains.entry(pid.to_string()).or_default();
        draining.retain(|h| !h.is_finished());
        match old {
            // The same transport: the new pump reads it.
            Some(old) if same_transport => old.abort(),
            // A transport the link moved off: read until it closes.
            Some(old) => draining.push(old),
            None => {}
        }
        if draining.is_empty() {
            drains.remove(pid);
        }
    }

    /// Point the peer's host route (`peer_ip`, its v6 address) at link
    /// `pid`'s transport. THE one place a host route is installed or moved;
    /// the receive loop calls it only with `link_manager::route_link`'s
    /// answer (guarded in `recv::l3_route`). Its v4 address follows the v6
    /// route when, and only while, its key holds it ([`v4_owner`]).
    pub async fn route_host(&self, pid: &str, peer_ip: IpAddr, t: Arc<dyn Transport>) {
        if !t.supports_datagrams() || peer_ip == IpAddr::V6(dns::RESPONDER_V6) {
            return;
        }
        self.routes.lock().await.insert_host(peer_ip, t, pid);
    }

    /// Install the subnet routes a peer is authorized to carry, replacing any it
    /// previously had.
    ///
    /// A RESTATEMENT, matching how the advertisement itself works: whatever the
    /// peer no longer advertises (or is no longer granted) stops being routed.
    /// The alternative, adding without removing, is how a revoked route outlives
    /// its revocation.
    /// Every subnet prefix currently carried, across all peers.
    ///
    /// The kernel table is reconciled against this UNION rather than against one
    /// peer's list, because two peers may advertise overlapping prefixes and a
    /// withdrawal by one must not delete a route the other still provides.
    pub async fn subnet_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.routes.lock().await.subnets.iter().map(|(n, l, _, _)| (*n, *l)).collect()
    }

    /// The underlay address of every transport currently carrying a DEFAULT
    /// route, and whether any of them could not report one.
    ///
    /// `Transport::remote_addr` is `None` on a relay link, whose path is an ICE
    /// candidate pair rather than a single UDP 5-tuple. Without an address there
    /// is no carve-out, and without a carve-out the tunnel routes through
    /// itself, so the caller must refuse rather than guess. The bool is that
    /// signal, kept separate from an empty list because "no default routes" and
    /// "a default route we cannot make safe" are opposite situations.
    async fn default_route_underlay(&self) -> (Vec<IpAddr>, bool) {
        let mut addrs = Vec::new();
        let mut unknown = false;
        for (net, len, t, _) in self.routes.lock().await.subnets.iter() {
            if !exit_route::is_default_route(*net, *len) {
                continue;
            }
            match t.remote_addr() {
                Some(sa) => addrs.push(sa.ip().to_canonical()),
                None => unknown = true,
            }
        }
        (addrs, unknown)
    }

    /// Every attached peer's overlay address (v6) with the prefixes installed
    /// through it, as the route table holds them now: what
    /// [`exit_route::exit_defaults`] reads to say whether a peer may be the
    /// exit node. Snapshots, so no lock is held across the two tables.
    pub async fn installed_routes(&self) -> Vec<(IpAddr, Vec<(IpAddr, u8)>)> {
        let by_pid = self.by_pid.lock().await.clone();
        let table = self.routes.lock().await;
        let mut out: Vec<(IpAddr, Vec<(IpAddr, u8)>)> = Vec::new();
        for (pid, ips) in by_pid {
            let Some(v6) = ips.iter().find(|i| i.is_ipv6()).copied() else { continue };
            let prefixes: Vec<(IpAddr, u8)> = table
                .subnets
                .iter()
                .filter(|(_, _, _, owner)| *owner == pid)
                .map(|(n, l, _, _)| (*n, *l))
                .collect();
            match out.iter_mut().find(|(o, _)| *o == v6) {
                Some((_, have)) => {
                    for p in prefixes {
                        if !have.contains(&p) {
                            have.push(p);
                        }
                    }
                }
                None => out.push((v6, prefixes)),
            }
        }
        out
    }

    pub async fn set_peer_subnets(
        &self,
        pid: &str,
        t: &Arc<dyn Transport>,
        cidrs: &[String],
    ) {
        let mut prefixes: Vec<(IpAddr, u8)> = Vec::new();
        for c in cidrs {
            // Parsed here rather than trusted: these strings crossed the wire.
            // A malformed one is dropped, not defaulted, because there is no
            // safe default for "which network is this".
            let Some((net, len)) = c.split_once('/') else { continue };
            let (Ok(net), Ok(len)) = (net.trim().parse::<IpAddr>(), len.trim().parse::<u8>())
            else {
                continue;
            };
            let max = if net.is_ipv4() { 32 } else { 128 };
            if len > max {
                continue;
            }
            prefixes.push((net, len));
        }
        {
            let mut granted = self.granted.lock().await;
            if prefixes.is_empty() {
                granted.remove(pid);
                self.routes.lock().await.set_subnets(pid, t, &[]);
            } else {
                granted.insert(pid.to_string(), (t.clone(), prefixes));
            }
        }
        self.apply_granted().await;
    }

    /// Build the route table's prefixes from every peer's accepted set: all
    /// of each, except that default routes stay only for the one exit node in
    /// use ([`crate::mesh::route::exit_choice`] over the routers whose exit
    /// route was accepted). Without this the table's lookup would take
    /// whichever equal-length default came last.
    async fn apply_granted(&self) {
        let granted = self.granted.lock().await.clone();
        let names = self.names.lock().await.clone();
        let name_of = |pid: &str| names.get(pid).map(|n| n.0.clone()).unwrap_or_else(|| pid.to_string());
        let mut allowed: Vec<String> = granted
            .iter()
            .filter(|(_, (_, ps))| ps.iter().any(|(n, l)| exit_route::is_default_route(*n, *l)))
            .map(|(pid, _)| name_of(pid))
            .collect();
        allowed.sort();
        allowed.dedup();
        let pref = self.exit_pref.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let chosen = crate::mesh::route::exit_choice(&pref, &allowed);
        {
            let mut map = self.routes.lock().await;
            for (pid, (t, ps)) in &granted {
                let keep: Vec<(IpAddr, u8)> = ps
                    .iter()
                    .filter(|(n, l)| !exit_route::is_default_route(*n, *l) || chosen.as_deref() == Some(name_of(pid).as_str()))
                    .copied()
                    .collect();
                map.set_subnets(pid, t, &keep);
            }
        }
        {
            // In use is not the choice: only the reconcile below, from what
            // is installed, changes it.
            let mut exits = self.exits.lock().unwrap_or_else(|e| e.into_inner());
            exits.allowed = allowed;
            exits.chosen = chosen;
        }
        self.sync_kernel_subnets().await;
    }

    /// Of the advertised default routes, those whose link is at the Up verdict.
    ///
    /// A default route pointing into a dead tunnel is indistinguishable from
    /// having lost the internet, so a peer that has gone away must stop being an
    /// exit node immediately rather than at the next announce, which by
    /// definition never arrives from a peer that is gone.
    async fn live_default_routes(&self, defaults: &[(IpAddr, u8)]) -> Vec<(IpAddr, u8)> {
        if defaults.is_empty() {
            return Vec::new();
        }
        let table = self.routes.lock().await;
        defaults
            .iter()
            .filter(|(n, l)| {
                table
                    .subnets
                    .iter()
                    .any(|(sn, sl, _, pid)| sn == n && sl == l && self.link_is_up(pid))
            })
            .copied()
            .collect()
    }

    /// Every peer on the overlay, with the transport its packets currently ride.
    ///
    /// Returned as a snapshot so a caller can decide about each peer without
    /// holding the route-table lock across an await.
    pub async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)> {
        let names = self.names.lock().await.clone();
        let by_pid = self.by_pid.lock().await.clone();
        let table = self.routes.lock().await;
        let mut out = Vec::new();
        for (pid, ips) in by_pid {
            // The v6 ULA is the peer's canonical overlay address; the v4 alias
            // points at the same transport, so one entry per peer is right.
            let Some(v6) = ips.iter().find(|i| i.is_ipv6()).copied() else { continue };
            if let Some((t, _)) = table.hosts.get(&v6) {
                let name = names.get(&pid).map(|(n, _, _)| n.clone()).unwrap_or_else(|| pid.clone());
                out.push((name, v6, t.clone()));
            }
        }
        out
    }

    /// The overlay address a given link's peer holds, if it is on the plane.
    ///
    /// AWAITS the lock. This used `try_lock`, which turns ordinary contention
    /// into `None`, and `None` here is indistinguishable from "that peer is not
    /// on the overlay". The observable result was a WireGuard key announcement
    /// rejected with "no direct endpoint or overlay address yet" for a peer that
    /// was plainly on the mesh, intermittently, depending on who held the lock.
    pub async fn peer_overlay_of(&self, pid: &str) -> Option<IpAddr> {
        let by_pid = self.by_pid.lock().await;
        by_pid.get(pid)?.iter().find(|i| i.is_ipv6()).copied()
    }

    /// Re-evaluate the routes this node has installed.
    ///
    /// Called on a timer as well as on an inbound announce, because the event
    /// that most needs handling is a peer going SILENT, and a silent peer sends
    /// no announce to trigger anything.
    pub async fn reconcile_routes(&self) {
        self.sync_kernel_subnets().await;
    }

    /// Re-read the host's named underlay (signaling, STUN, TURN) on the
    /// blocking pool when the last read is a minute old, one read at a time.
    /// Never awaited: DNS must not hold the event loop, so a reconcile uses the
    /// last answer and the next one uses this.
    fn refresh_underlay(&self) {
        const FRESH: std::time::Duration = std::time::Duration::from_secs(60);
        {
            let mut cache = self.underlay_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.as_ref().is_some_and(|(at, _)| at.elapsed() < FRESH) {
                return;
            }
            // Stamped before the read, so no second read starts meanwhile.
            let kept = cache.take().map(|(_, v)| v).unwrap_or_default();
            *cache = Some((std::time::Instant::now(), kept));
        }
        let (cache, read) = (self.underlay_cache.clone(), self.underlay_addrs.clone());
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn_blocking(move || {
            let got = read();
            if !got.is_empty() {
                *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), got));
            }
        });
    }

    /// Everything this device reaches outside the overlay, besides the exit
    /// node itself: every peer's direct endpoint and the host's named underlay
    /// (signaling, STUN, TURN) as last read ([`Self::refresh_underlay`]).
    async fn underlay_now(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = self
            .routes
            .lock()
            .await
            .hosts
            .values()
            .filter_map(|(t, _)| t.remote_addr().map(|sa| sa.ip().to_canonical()))
            .collect();
        out.extend(self.link_underlay.lock().unwrap_or_else(|e| e.into_inner()).iter().copied());
        self.refresh_underlay();
        if let Some((_, named)) = self.underlay_cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            out.extend(named.iter().copied());
        }
        out.sort();
        out.dedup();
        out
    }

    /// Say once why the chosen exit node is not in use (and nothing again
    /// until the reason changes); `None` clears it.
    fn note_exit_refusal(&self, why: Option<String>) {
        let mut last = self.exit_refusal.lock().unwrap_or_else(|e| e.into_inner());
        if *last == why {
            return;
        }
        if let Some(w) = &why {
            self.log.say(&format!("  {} {w}", self.log.paint(Tone::Warn, self.log.glyph_warn())));
        }
        *last = why;
    }

    /// The addresses this device's links use now, read from the live
    /// transports by the receive loop (ICE pairs, direct endpoints, TURN
    /// allocations). When they change while an exit node is chosen, the
    /// exit routes are reconciled at once, so a new path is pinned before
    /// its traffic is captured for long.
    pub async fn set_link_underlay(&self, mut addrs: Vec<IpAddr>) {
        addrs.sort();
        addrs.dedup();
        let changed = {
            let mut cur = self.link_underlay.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *cur != addrs;
            *cur = addrs;
            changed
        };
        if changed && self.exits().chosen.is_some() {
            self.sync_kernel_subnets().await;
        }
    }

    /// Say once what the exit reconcile corrected (nothing again until it
    /// is something else).
    fn note_exit_corrected(&self, what: Option<String>) {
        let mut last = self.exit_corrected.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = &what {
            if last.as_ref() != Some(w) {
                self.log.say(&format!("  {} {w}; corrected", self.log.paint(Tone::Warn, self.log.glyph_warn())));
            }
        }
        *last = what;
    }

    /// Install, move or withdraw the exit node's routes as
    /// [`exit_route::exit_plan`] decides, and record which exit is in use
    /// (`Exits::in_use`) from what is installed. On macOS every pass reads
    /// the routing table back and corrects it to the decision
    /// ([`exit_route::split_pass`]). See `exit_route`.
    async fn sync_exit_route(&self, defaults: &[(IpAddr, u8)]) {
        let capture = exit_route::Capture::here();
        let chosen = self.exits().chosen;
        let (exit_addrs, relay, underlay) = if defaults.is_empty() {
            (Vec::new(), false, Vec::new())
        } else {
            let (addrs, unknown) = self.default_route_underlay().await;
            (addrs, unknown, self.underlay_now().await)
        };
        let plan = exit_route::exit_plan(
            capture,
            &exit_route::ExitInputs { defaults, exit_underlay: (!relay).then_some(&exit_addrs[..]), underlay: &underlay },
        );
        let (desired, mut refusal) = match plan {
            exit_route::ExitPlan::Idle => (None, None),
            exit_route::ExitPlan::Refused(why) => (None, Some(why)),
            exit_route::ExitPlan::Install(r) => (Some(r), None),
        };
        if let (Some(name), None, true) = (&chosen, &refusal, defaults.is_empty()) {
            refusal = Some(format!("not using the exit node {name}: its link is not up; traffic keeps the ordinary path"));
        }
        let kept = underlay.len() + exit_addrs.len();
        if capture == exit_route::Capture::SplitDefault {
            let want = desired.map(|routes| exit_route::SplitInstalled { exit: chosen.clone().unwrap_or_default(), routes });
            let mut last = self.split_decided.lock().await;
            let taken = last.take();
            let (after, pass) = match tokio::task::spawn_blocking(move || {
                let mut l = taken;
                let p = exit_route::split_pass(&mut HelperSplit, &mut l, want);
                // While split routes stand, tunlion's new underlay sockets
                // leave by the physical interface (`bind_underlay`).
                #[cfg(target_os = "macos")]
                filament_transport::underlay::set_physical_interface(p.in_use.as_ref().and_then(|_| tun::physical_interface_index()));
                (l, p)
            })
            .await
            {
                Ok(done) => done,
                Err(e) => (None, exit_route::SplitPass { error: Some(format!("exit route task: {e}")), ..Default::default() }),
            };
            *last = after;
            drop(last);
            let was = std::mem::replace(&mut self.exits.lock().unwrap_or_else(|e| e.into_inner()).in_use, pass.in_use.clone());
            self.note_exit_corrected(pass.corrected.clone());
            if pass.in_use.is_some() && was.is_none() {
                self.log.say(&format!(
                    "  {} exit route active: internet traffic via {}, except {kept} address(es) kept on the ordinary path",
                    self.log.paint(Tone::Ok, self.log.glyph_ok()),
                    pass.in_use.as_deref().unwrap_or("the exit node"),
                ));
            } else if pass.in_use.is_none() && was.is_some() {
                self.log.say("  exit route withdrawn; traffic uses the ordinary path again");
            }
            self.note_exit_refusal(pass.error.map(|e| format!("not using the exit node: {e}")).or(refusal));
            return;
        }
        let runner = ExitRunner { capture, dev: ifname().to_string() };
        let mut state = self.exit_route_state.lock().await;
        let taken = state.take();
        let (after, result) = match tokio::task::spawn_blocking(move || {
            let mut st = taken;
            let r = runner.reconcile(&mut st, desired);
            (st, r)
        })
        .await
        {
            Ok(done) => done,
            // The routes are in an unknown state: tear down on the next pass.
            Err(e) => (Some(ExitRouteState::PendingTeardown(ExitRoutePlan::default())), Err(format!("exit route task: {e}"))),
        };
        *state = after;
        let in_use = {
            let mut installed = self.installed_exit.lock().unwrap_or_else(|e| e.into_inner());
            match (&result, state.as_ref()) {
                (Ok(ExitRouteChange::Installed), _) => *installed = chosen.clone(),
                (_, None) => *installed = None,
                _ => {}
            }
            let in_use = exit_in_use(state.as_ref(), installed.as_deref());
            self.exits.lock().unwrap_or_else(|e| e.into_inner()).in_use = in_use.clone();
            in_use
        };
        drop(state);
        match result {
            Ok(ExitRouteChange::Unchanged) => self.note_exit_refusal(refusal),
            Ok(ExitRouteChange::Withdrawn) => {
                self.note_exit_refusal(refusal);
                self.log.say("  exit route withdrawn; traffic uses the ordinary path again");
            }
            Ok(ExitRouteChange::Installed) => {
                self.note_exit_refusal(None);
                self.log.say(&format!(
                    "  {} exit route active: internet traffic via {}, except {kept} address(es) kept on the ordinary path",
                    self.log.paint(Tone::Ok, self.log.glyph_ok()),
                    in_use.as_deref().unwrap_or("the exit node"),
                ));
            }
            // Nothing installed (or a failed teardown to retry): traffic keeps
            // the ordinary path. Said once.
            Err(e) => self.note_exit_refusal(Some(format!("not using the exit node: {e}"))),
        }
    }

    /// Make the KERNEL routing table match the prefixes we accepted.
    ///
    /// Without this the whole path is invisible to the operating system: the
    /// advertisement verifies, authorization passes, the prefix lands in the
    /// in-process table, `tunlion` prints "routes via <peer>", and `ip route`
    /// still shows nothing, so the kernel never hands those packets to the TUN
    /// and every ping fails. The in-process table decides which TRANSPORT a
    /// packet rides once it reaches us; it cannot make the kernel deliver the
    /// packet in the first place. A peer's overlay address needs no such route
    /// because it falls inside the TUN's own prefix. A foreign LAN prefix does
    /// not, which is exactly what a subnet route is.
    ///
    /// Reconciles rather than appends, so a withdrawn prefix is removed.
    async fn sync_kernel_subnets(&self) {
        // Kernel-TUN mode only: in userspace mode there is no OS device to route
        // at, and the route command would fail on every announcement.
        //
        // Asked of the endpoint, not of the filesystem. This was a
        // /sys/class/net/<if> existence check, which is Linux-only: on macOS the
        // path never exists, so the guard would have returned early forever and
        // silently disabled subnet-route RECEPTION on that platform, with no
        // error anywhere. `netstack` is Some exactly when we fell back to
        // userspace, which is the question actually being asked.
        if self.netstack.is_some() {
            return;
        }
        // A DEFAULT ROUTE IS NOT A SUBNET ROUTE. `10.66.0.0/24 dev tunlion0` is
        // additive; `0.0.0.0/0 dev tunlion0` captures every packet this machine
        // sends, including the ones carrying the overlay. Installed into the main
        // table it routes the tunnel through the tunnel: the link dies, the route
        // is withdrawn, the link returns, and the machine oscillates, having
        // usually lost the path to the signaling server first, so it cannot even
        // be told to stop.
        //
        // So default routes never reach the subnet reconcile below: they go to
        // `sync_exit_route`, which installs what `exit_route::exit_plan`
        // decides (a policy table on Linux, split routes on macOS, each with
        // the underlay kept on the ordinary path) or refuses.
        let (defaults, subnets): (Vec<_>, Vec<_>) = self
            .subnet_prefixes()
            .await
            .into_iter()
            .partition(|(n, l)| exit_route::is_default_route(*n, *l));
        // LIVENESS APPLIES TO DEFAULT ROUTES ONLY, and the asymmetry is
        // deliberate. A stale subnet route is a nuisance: packets for one prefix
        // go nowhere until the link returns, and links drop and re-establish
        // constantly, so evicting on every transient drop would churn the
        // routing table for no gain. A stale DEFAULT route is a disconnected
        // machine, because it captures everything, so it must not outlive the
        // link that carries it even briefly.
        let live_defaults = self.live_default_routes(&defaults).await;
        self.sync_exit_route(&live_defaults).await;
        let desired: std::collections::HashSet<String> =
            subnets.into_iter().map(|(n, l)| format!("{n}/{l}")).collect();
        let dev = self.endpoint.name();
        self.sync_kernel_subnets_with(
            desired,
            move |cidr| {
                let dev = dev.clone();
                async move { tun::add_route_async(&cidr, &dev).await.map_err(|e| e.to_string()) }
            },
            {
                let dev = self.endpoint.name();
                move |cidr| {
                    let dev = dev.clone();
                    async move { tun::del_route_async(&cidr, &dev).await.map_err(|e| e.to_string()) }
                }
            },
        );
    }

    /// Reconcile `kernel_subnets` off the event loop so blocking helper I/O
    /// never stalls `RecvLoop` or `status` queries.
    fn sync_kernel_subnets_with<A, AF, D, DF>(
        &self,
        desired: std::collections::HashSet<String>,
        mut add: A,
        mut del: D,
    ) where
        A: FnMut(String) -> AF + Send + 'static,
        AF: std::future::Future<Output = std::result::Result<(), String>> + Send,
        D: FnMut(String) -> DF + Send + 'static,
        DF: std::future::Future<Output = std::result::Result<(), String>> + Send,
    {
        let installed = Arc::clone(&self.kernel_subnets);
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            let mut installed = installed.lock().await;
            for (operation, cidr, error) in
                reconcile_installed_routes_async(&mut installed, &desired, &mut add, &mut del).await
            {
                let verb = if operation == "add" { "install" } else { "withdraw" };
                log.debug(&format!("  could not {verb} route {cidr}: {error}"));
            }
        });
    }

    /// Stop a link's datagram pump and drop its registry entry, keeping its
    /// routes and admitted-key binding for continuity until a replacement
    /// announces. The pump's transport handle is released; a retired link's
    /// socket goes with it once the route table stops naming it.
    /// Whether a live datagram pump reads link `pid` on transport `t` now.
    /// A pump ends when its link's verdict goes Down; the link can come back
    /// on the same transport (a partition that heals), and then it has none.
    pub fn pumping(&self, pid: &str, t: &Arc<dyn Transport>) -> bool {
        // A transport that carries no datagrams gets no pump (`attach_peer`):
        // there is nothing missing to attach.
        !t.supports_datagrams() || self.pump_links.pumping(pid, t)
    }

    pub async fn end_link_pump(&self, pid: &str) {
        self.pump_links.forget(pid);
        if let Some(r) = self.readers.lock().await.remove(pid) {
            r.abort();
        }
        for r in self.drains.lock().await.remove(pid).unwrap_or_default() {
            r.abort();
        }
    }

    /// Retract every route a link (by pid) installed and abort its pump. NOT called
    /// on a transient link drop (that would break continuity across a repair);
    /// reserved for an explicit device-forget path. Kept for that use.
    #[allow(dead_code)]
    pub async fn remove_by_pid(&self, pid: &str) {
        self.routes.lock().await.remove_subnets_by_pid(pid);
        if self.granted.lock().await.remove(pid).is_some() {
            self.apply_granted().await;
        }
        if let Some(ips) = self.by_pid.lock().await.remove(pid) {
            let mut map = self.routes.lock().await;
            for ip in ips {
                map.remove_host_owned_by(&ip, pid);
            }
        }
        self.pump_links.forget(pid);
        if let Some(r) = self.readers.lock().await.remove(pid) {
            r.abort();
        }
        for r in self.drains.lock().await.remove(pid).unwrap_or_default() {
            r.abort();
        }
        self.gate.peer_gone(pid);
        if self.names.lock().await.remove(pid).is_some() {
            self.refresh_names().await;
        }
        // Reconcile both OS subnet routes and exit-node policy after withdrawing
        // this owner's entries. Shared prefixes remain desired while any peer owns them.
        self.sync_kernel_subnets().await;
    }

    /// Rebuild the served names from the current verified table. The checks
    /// that need I/O (the hosts file, upstream DNS, OS registration) run off
    /// the caller's task; until a name is checked it is not served.
    pub async fn refresh_names(&self) {
        let entries: Vec<dns::Entry> = self
            .names
            .lock()
            .await
            .values()
            .map(|(n, v6, v4)| dns::Entry { name: n.clone(), v6: *v6, v4: *v4 })
            .collect();
        self.names_svc.refresh(entries);
    }
}

/// The mesh packet endpoint, as the receive loop sees it. Every method forwards
/// to the inherent one; the loop decides WHEN, the host only carries it out.
#[async_trait::async_trait]
impl MeshTunnel for L3 {
    fn my_addr(&self) -> Option<Ipv6Addr> {
        L3::my_addr(self)
    }
    fn my_addr_v4(&self) -> Option<Ipv4Addr> {
        L3::my_addr_v4(self)
    }
    fn is_userspace(&self) -> bool {
        L3::is_userspace(self)
    }
    fn l3_live(&self) -> bool {
        L3::l3_live(self)
    }
    fn check_overlay(&self) {
        L3::check_overlay(self)
    }
    fn native_v4_problem(&self) -> Option<String> {
        if L3::is_userspace(self) {
            None
        } else {
            native_v4_problem()
        }
    }
    fn identity_addrs(&self) -> Option<(Ipv6Addr, Ipv4Addr)> {
        self.identity_ref().map(|id| (id.addr(), id.addr_v4()))
    }
    async fn names_insert(&self, pid: &str, name: &str, v6: Ipv6Addr, v4: Option<Ipv4Addr>) {
        L3::names_insert(self, pid, name, v6, v4).await
    }
    async fn refresh_names(&self) {
        L3::refresh_names(self).await
    }
    fn set_served(&self, served: Served) -> bool {
        L3::set_served(self, served)
    }
    async fn set_exit_pref(&self, pref: crate::mesh::route::ExitPref) {
        L3::set_exit_pref(self, pref).await
    }
    fn exits(&self) -> Exits {
        L3::exits(self)
    }
    async fn set_link_underlay(&self, addrs: Vec<IpAddr>) {
        L3::set_link_underlay(self, addrs).await
    }
    fn make_announce(&self, cb: &[u8]) -> Option<Announce> {
        L3::make_announce(self, cb)
    }
    async fn rename_peer(&self, pid: &str, name: &str) -> bool {
        L3::rename_peer(self, pid, name).await
    }
    async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)> {
        L3::peers_with_transport(self).await
    }
    async fn reconcile_routes(&self) {
        L3::reconcile_routes(self).await
    }
    async fn remove_by_pid(&self, pid: &str) {
        L3::remove_by_pid(self, pid).await
    }
    async fn end_link_pump(&self, pid: &str) {
        L3::end_link_pump(self, pid).await
    }
    fn pumping(&self, pid: &str, t: &Arc<dyn Transport>) -> bool {
        L3::pumping(self, pid, t)
    }
    async fn accept_seq(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        L3::accept_seq(self, pubkey, seq).await
    }
    async fn seq_is_fresh(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        L3::seq_is_fresh(self, pubkey, seq).await
    }
    async fn attach_peer(
        &self,
        pid: &str,
        who: &str,
        v6: IpAddr,
        v4: Option<Ipv4Addr>,
        device_key: Option<[u8; 32]>,
        t: Arc<dyn Transport>,
    ) {
        L3::attach_peer(self, pid, who, v6, v4.map(IpAddr::V4), device_key, t).await
    }
    async fn route_host(&self, pid: &str, v6: IpAddr, t: Arc<dyn Transport>) {
        L3::route_host(self, pid, v6, t).await
    }
    fn access_report(&self) -> serde_json::Value {
        let mut r = self.gate.report();
        if let Some(o) = r.as_object_mut() {
            let c = &self.too_big;
            o.insert(
                "too_big".into(),
                serde_json::json!({
                    "replied": c.replied.load(Ordering::Relaxed),
                    "fragmented": c.fragmented.load(Ordering::Relaxed),
                    "dropped": c.dropped.load(Ordering::Relaxed),
                }),
            );
        }
        r
    }
    fn datagram_report(&self) -> serde_json::Value {
        L3::datagram_report(self)
    }
    async fn refresh_access(&self) {
        L3::refresh_access(self).await
    }
    async fn set_peer_subnets(&self, pid: &str, t: &Arc<dyn Transport>, cidrs: &[String]) {
        L3::set_peer_subnets(self, pid, t, cidrs).await
    }
    async fn peer_overlay_of(&self, pid: &str) -> Option<IpAddr> {
        L3::peer_overlay_of(self, pid).await
    }
    async fn addr_of(&self, name: &str) -> Option<Ipv6Addr> {
        L3::addr_of(self, name).await
    }
    async fn dial(&self, dst: Ipv6Addr, port: u16) -> Result<Box<dyn MeshStream>, String> {
        L3::dial(self, dst, port)
            .await
            .map(|s| Box::new(s) as Box<dyn MeshStream>)
            .map_err(|e| e.to_string())
    }
    async fn bind(&self, port: u16) -> Result<Box<dyn MeshListener>, String> {
        L3::bind(self, port)
            .await
            .map(|l| Box::new(l) as Box<dyn MeshListener>)
            .map_err(|e| e.to_string())
    }
    fn listen_addrs(&self) -> Vec<IpAddr> {
        L3::listen_addrs(self)
    }
    async fn capture_listen(&self, port: u16) -> Result<Box<dyn MeshListener>, String> {
        L3::capture_listen(self, port)
            .await
            .map(|l| Box::new(l) as Box<dyn MeshListener>)
            .map_err(|e| e.to_string())
    }
    fn device_at(&self, addr: IpAddr) -> Option<([u8; 32], String)> {
        L3::device_at(self, addr)
    }
    async fn start_service_door(&self, target: Arc<dyn Fn(u16) -> Option<String> + Send + Sync>) -> Vec<(u16, String)> {
        L3::start_service_door(self, target).await
    }
    async fn bind_on(&self, addr: IpAddr, port: u16) -> Result<Box<dyn MeshListener>, String> {
        L3::bind_on(self, addr, port)
            .await
            .map(|l| Box::new(l) as Box<dyn MeshListener>)
            .map_err(|e| e.to_string())
    }
    async fn is_verified_peer(&self, addr: IpAddr) -> bool {
        L3::is_verified_peer(self, addr).await
    }
    fn note_link_verdicts(&self, verdicts: Vec<(String, Liveness)>) {
        L3::note_link_verdicts(self, verdicts)
    }
}

#[async_trait::async_trait]
impl MeshListener for OverlayListener {
    async fn accept(&self) -> Result<(Box<dyn MeshStream>, IpAddr), String> {
        let (stream, src) = OverlayListener::accept(self)
            .await
            .map_err(|e| e.to_string())?;
        Ok((Box::new(stream), src))
    }
}

static NATIVE_V4_PROBLEM: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Why the kernel endpoint's native IPv4 address or route is missing, if it is.
/// Read by the daemon when it publishes `L3Status`, so `addr`/`status` stop
/// implying a derived v4 address is installed.
pub fn native_v4_problem() -> Option<String> {
    NATIVE_V4_PROBLEM.lock().ok().and_then(|p| p.clone())
}

fn set_native_v4_problem(problem: Option<String>) {
    if let Ok(mut slot) = NATIVE_V4_PROBLEM.lock() {
        *slot = problem;
    }
}

/// What a failed native-IPv4 install means for the start. `required` is true
/// only for an explicit `l3-mode kernel`: the person asked for the native data
/// plane, so a kernel adapter without its IPv4 is a failed start, not a quiet
/// partial one. In `auto` the v6 overlay stays on the kernel path and the
/// problem is recorded for `addr`/`status` (a v4 quirk must not force a
/// needless userspace fallback). Ok carries the problem to record, if any.
fn native_v4_outcome(required: bool, problem: Option<String>) -> Result<Option<String>> {
    match problem {
        Some(p) if required => anyhow::bail!("l3-mode kernel: native {p}"),
        other => Ok(other),
    }
}

/// Open the KERNEL TUN end to end: create the device AND install the overlay-prefix
/// route (crypto mode). Both steps can fail in a container (no cap, no /dev/net/tun,
/// no `ip`, locked netns); doing them together lets `L3Mode::Auto` catch ANY failure
/// and fall back to the userspace netstack instead of dropping off the overlay.
/// `v4_required` (explicit kernel mode) makes a missing native IPv4 fatal too.
/// Is a refused kernel open final for this daemon's life? Where the daemon
/// creates the device itself, its own rights decide, and they do not change
/// while it runs. Where the macOS network helper hands it over, what the
/// helper refused (it was not loaded, being replaced, still detaching an old
/// utun) clears when the helper serves again. Pure.
fn kernel_open_failure_is_final(device_from_helper: bool) -> bool {
    !device_from_helper
}

async fn open_kernel(
    cidr: &str,
    mtu: u32,
    crypto: bool,
    addr_v4: Option<std::net::Ipv4Addr>,
    v4_required: bool,
    log: &dyn LogSink,
) -> Result<Arc<dyn TunDevice>> {
    let tun: Arc<dyn TunDevice> = Arc::new(tun::open_kernel_tun_async(IFNAME, cidr, mtu).await?);
    // Route by the device's ACTUAL name: Linux honors `tunlion0`, but macOS assigns
    // `utunN` (utun devices can't be renamed). Crypto mode scatters /128s across the
    // shared ULA prefix, so route the whole prefix to the TUN (userspace demuxes).
    if crypto {
        let name = tun.name().to_string();
        tun::add_route_async(&filament_overlay::prefix_cidr(), &name).await?;
        // Dual-stack v4 is ADDITIVE and BEST-EFFORT. The v6 ULA is the load-bearing,
        // self-certifying stack; a v4 quirk on any platform must never knock a working
        // overlay off the kernel path (that would force a needless userspace fallback).
        // So assign our v4 address + route the v4 prefix, logging on failure rather
        // than bailing. `add_addr` first so the /32 is local before the /15 is routed.
        if let Some(v4) = addr_v4 {
            // Best-effort for the DATA PLANE, never silent: a missing v4 address
            // is exactly what made native IPv4 traffic fail while `addr --v4`
            // still printed the derived address (incident: a Windows device). Say it at a
            // level a person sees, with the captured cause.
            let problem = if let Err(e) = tun::add_addr_async(&format!("{v4}/32"), &name).await {
                log.critical(&format!("  ! native IPv4 {v4} was NOT installed on {name}: {e:#}. IPv6 overlay unaffected; IPv4 overlay traffic will not use this adapter."));
                Some(format!("IPv4 {v4} not installed on {name}: {e:#}"))
            } else if let Err(e) = tun::add_route_async(&filament_overlay::prefix_v4_cidr(), &name).await {
                log.critical(&format!("  ! native IPv4 route {} was NOT installed on {name}: {e:#}. IPv6 overlay unaffected.", filament_overlay::prefix_v4_cidr()));
                Some(format!("IPv4 route {} not installed on {name}: {e:#}", filament_overlay::prefix_v4_cidr()))
            } else {
                None
            };
            set_native_v4_problem(native_v4_outcome(v4_required, problem)?);
        }
    }
    Ok(tun)
}

/// Ask each upstream DNS server in turn for one forwarded query. Bounded per
/// server; the first valid DNS response with the query's id wins.
async fn forward_dns(query: &[u8], upstreams: &[IpAddr]) -> Option<Vec<u8>> {
    if query.len() < 12 || upstreams.is_empty() {
        return None;
    }
    let id = [query[0], query[1]];
    for server in upstreams {
        let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = tokio::net::UdpSocket::bind(bind).await else { continue };
        if sock.connect((*server, dns::DNS_PORT)).await.is_err() {
            continue;
        }
        if sock.send(query).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let Ok(Ok(n)) = tokio::time::timeout(left, sock.recv(&mut buf)).await else { break };
            if n >= 12 && buf[0] == id[0] && buf[1] == id[1] && (buf[2] & 0x80) != 0 {
                buf.truncate(n);
                return Some(buf);
            }
        }
    }
    None
}

/// Turn the OS hostname (when the host has one) into the short mesh label.
/// Pure: the host supplies the name, this crate never reads the machine itself.
pub fn hostname_from(os_hostname: Option<&str>) -> String {
    crate::device_name::host_name(os_hostname.unwrap_or_default())
}

/// Standalone point-to-point serve_tun (no signaling): open `dev` with `tun_addr`
/// and pump IP packets both ways over an already-authenticated QUIC connection's
/// datagrams. Runs until the link or TUN closes. Backs `tunlion serve-tun` and
/// the lab's filament-l3 carrier (WireGuard-style known-endpoint overlay).
pub async fn run_point_to_point(
    conn: quinn::Connection,
    dev: &str,
    tun_addr: &str,
    mtu: u32,
) -> Result<()> {
    let tun: Arc<dyn TunDevice> = Arc::new(tun::open_kernel_tun_async(dev, tun_addr, mtu).await?);
    // datagram -> TUN (background)
    let c = conn.clone();
    let t = tun.clone();
    let down = tokio::spawn(async move {
        while let Ok(pkt) = c.read_datagram().await {
            let _ = t.send(&pkt).await;
        }
    });
    // TUN -> datagram (this task). Select against conn.closed() so a peer that
    // drops while our TUN is idle ends the pump promptly, instead of parking in
    // tun.recv() forever (the process would otherwise hang holding tunlion0).
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = conn.closed() => break,
            r = tun.recv(&mut buf) => {
                let n = match r {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) => {
                        down.abort();
                        return Err(e);
                    }
                };
                // A too-big packet errors (over the datagram MTU) and is dropped;
                // a closed link ends the pump.
                if conn.send_datagram(bytes::Bytes::copy_from_slice(&buf[..n])).is_err()
                    && conn.close_reason().is_some()
                {
                    break;
                }
            }
        }
    }
    down.abort();
    Ok(())
}

/// Does `addr` fall inside the prefix `net/len`?
///
/// Pure, so the matching rule is testable without a Transport or a running L3.
/// Families never mix: a v4 destination cannot match a v6 prefix even when the
/// bits would line up, which is the bug you get from comparing octet slices
/// without checking the family first.
fn prefix_contains(net: IpAddr, len: u8, addr: IpAddr) -> bool {
    match (net, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            if len > 32 {
                return false;
            }
            if len == 0 {
                return true; // /0 is the default route, and shifting by 32 is UB
            }
            let mask = u32::MAX << (32 - len);
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            if len > 128 {
                return false;
            }
            if len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - len);
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

/// THE decision whether a datagram pump keeps reading, at each look (a read
/// error, the transport closing, ends any pump at once). Pure.
///
/// The link's current pump reads until the link goes Down (`link_lost`). A
/// pump whose link moved to another transport keeps reading the one it has
/// while that transport is open and held by something besides the pump: the
/// far end moves its route at its own verdict, not ours, and the replaced
/// path stays open while it drains (`Conn::retire_replaced_path`, closed at
/// the peer's `path-done` or RELEASE_BOUND). Aborted at the new transport's
/// attach, everything the far end still sent on the old path was lost: a
/// dropped ping at every upgrade from WebRTC or relay to direct QUIC. Held by
/// nothing else, the transport is let go, so the pump never keeps a
/// connection alive (fix #2, ab224a86e).
pub(crate) fn pump_keeps_reading(current: bool, link_lost: bool, transport_dead: bool, held_elsewhere: bool) -> bool {
    if current {
        !link_lost
    } else {
        !transport_dead && held_elsewhere
    }
}

/// Has the registry given the link up (Down)? The one question the datagram
/// pump asks to end itself: a connected transport that delivers no datagrams
/// is a zombie the verdict calls Down. A link no verdict was said of is not
/// judged, and Suspect keeps its routes for the peer's repair
/// ([`Liveness::usable_for_continuity`]).
fn link_lost(verdicts: &std::sync::Mutex<HashMap<String, Liveness>>, pid: &str) -> bool {
    verdicts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(pid)
        .is_some_and(|v| !v.usable_for_continuity())
}

/// Overlay routing table: exact host routes, plus advertised subnet prefixes.
///
/// SPLIT DELIBERATELY. Host routes keep their own `HashMap` and their exact-match
/// fast path completely unchanged, because that path works and carries every
/// transfer today. Prefixes are consulted ONLY on a host miss, so adding subnet
/// routing cannot alter how an existing peer-to-peer packet is routed.
///
/// Precedence is host-before-prefix, then longest prefix. A host route is just a
/// /32 or /128, so "most specific wins" is the single rule; keeping hosts separate
/// is a performance and blast-radius choice, not a semantic one.
#[derive(Default)]
struct RouteTable {
    /// overlay address -> (transport, the pid that installed it).
    hosts: HashMap<IpAddr, (Arc<dyn Transport>, String)>,
    /// v4 overlay address -> the v6 address of the key that holds it
    /// ([`v4_owner::Held::route_alias`]): a v4 address rides its holder's v6
    /// route, and no other key's.
    v4: HashMap<Ipv4Addr, Ipv6Addr>,
    /// (network, prefix_len, via). Small and read on every packet that misses the
    /// host map, so a linear longest-match scan is the right shape until a node
    /// carries enough prefixes for that to show up in a profile.
    /// (network, prefix_len, via, announcing pid). The transport is the packet
    /// path; pid is the revocation/withdrawal owner. They are not interchangeable.
    subnets: Vec<(IpAddr, u8, Arc<dyn Transport>, String)>,
}

impl RouteTable {
    #[cfg(test)]
    fn lookup(&self, dst: IpAddr) -> Option<Arc<dyn Transport>> {
        self.lookup_with_pid(dst).map(|(t, _)| t)
    }

    /// The host route for `ip`: a held v4 overlay address is its holder's v6
    /// route; an unheld one has none.
    fn host(&self, ip: &IpAddr) -> Option<&(Arc<dyn Transport>, String)> {
        match ip {
            IpAddr::V4(a) if filament_overlay::prefix_contains_v4(a) => {
                self.v4.get(a).and_then(|v6| self.hosts.get(&IpAddr::V6(*v6)))
            }
            _ => self.hosts.get(ip),
        }
    }

    /// Who holds each v4 overlay address, as [`v4_owner::decide`] said.
    fn set_v4(&mut self, alias: HashMap<Ipv4Addr, Ipv6Addr>) {
        self.v4 = alias;
    }

    /// The transport for `dst` and the pid of the peer it reaches.
    fn lookup_with_pid(&self, dst: IpAddr) -> Option<(Arc<dyn Transport>, String)> {
        if let Some((t, pid)) = self.host(&dst) {
            return Some((t.clone(), pid.clone()));
        }
        self.subnets
            .iter()
            .filter(|(net, len, _, _)| prefix_contains(*net, *len, dst))
            .max_by_key(|(_, len, _, _)| *len)
            .map(|(_, _, t, pid)| (t.clone(), pid.clone()))
    }

    fn insert_host(&mut self, ip: IpAddr, t: Arc<dyn Transport>, pid: &str) {
        self.hosts.insert(ip, (t, pid.to_string()));
    }

    fn remove_host_owned_by(&mut self, ip: &IpAddr, pid: &str) {
        // The same verified address can move to a new signaling session.
        // Cleanup from the old session may only retract its own binding.
        if self.hosts.get(ip).is_some_and(|(_, owner)| owner == pid) {
            self.hosts.remove(ip);
        }
    }

    fn contains_host(&self, ip: &IpAddr) -> bool {
        self.host(ip).is_some()
    }

    fn pid_of_host(&self, ip: &IpAddr) -> Option<String> {
        self.host(ip).map(|(_, pid)| pid.clone())
    }

    /// Test-only, and marked so rather than `allow(dead_code)`: an unused method
    /// and a test-only method look identical to the compiler, and this tree has
    /// already been bitten by treating the first as the second.
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.subnets.is_empty()
    }

    /// Total installed routes, hosts plus prefixes. Total rather than hosts-only
    /// because the caller asking is checking for LEAKS, and a leaked prefix counts.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.hosts.len() + self.subnets.len()
    }

    /// Replace every prefix advertised via one peer. Advertisement is a full
    /// restatement, not a delta: a peer that stops advertising a prefix must have
    /// it withdrawn, and diffing deltas is how stale routes survive a retraction.
    fn set_subnets(&mut self, pid: &str, via: &Arc<dyn Transport>, prefixes: &[(IpAddr, u8)]) {
        // A full restatement replaces this pid's prior claim, even when a reconnect
        // supplies a new Transport object. Never erase another pid sharing a path.
        self.subnets.retain(|(_, _, _, owner)| owner != pid);
        for (net, len) in prefixes {
            self.subnets.push((*net, *len, via.clone(), pid.to_string()));
        }
    }

    fn remove_subnets_by_pid(&mut self, pid: &str) {
        self.subnets.retain(|(_, _, _, owner)| owner != pid);
    }
}

/// Who holds each v4 overlay address, from the ledger and the store
/// ([`v4_owner::decide`]). Blocking: it reads the store.
fn held_now(
    ledger: &std::sync::Mutex<v4_owner::Ledger>,
    me: Option<[u8; 32]>,
    host: &HostAccess,
) -> v4_owner::Held {
    let ledger = ledger.lock().unwrap_or_else(|e| e.into_inner());
    let claims = match &host.store {
        Some(store) => {
            let (me_key, local, now) = (host.self_key.as_ref(), &host.local, host.now_utc);
            let enrolled = crate::access_store::owner_enrolled_devices(store, me_key, local, now);
            let standing = |keys: &[[u8; 32]]| -> Vec<Option<v4_owner::Rank>> {
                let (s, _) = crate::access_store::standings_until(store, me_key, local, keys, now);
                s.into_iter().map(v4_owner::rank_of).collect()
            };
            v4_owner::claims(me, &ledger, &enrolled, &standing)
        }
        None => v4_owner::claims(me, &ledger, &[], &|keys| vec![Some(v4_owner::Rank::Outside); keys.len()]),
    };
    v4_owner::decide(&claims)
}

/// Hand who holds each v4 overlay address to everything that reads one: the
/// route table (a v4 address rides its holder's route), the gate (a v4
/// source is accepted only from its holder) and the names (an `A` record only
/// for an address one key claims). Says once each key that is withheld.
async fn apply_v4(
    held: v4_owner::Held,
    routes: &Mutex<RouteTable>,
    gate: &Gate,
    names: &Arc<names_svc::NameService>,
    log: &dyn LogSink,
) {
    routes.lock().await.set_v4(held.route_alias());
    names.set_v4(held.clone());
    let before = gate.set_v4(held.clone());
    for (addr, key, holder) in held.withheld() {
        if before.withheld().iter().any(|(a, k, _)| *a == addr && *k == key) {
            continue;
        }
        let who = crate::mesh::l3_peer_name(None, &key);
        let by = holder.map(|h| crate::mesh::l3_peer_name(None, &h));
        log.say(&format!("  {}", v4_withheld_words(&who, &addr.to_string(), by.as_deref())));
    }
}

/// The one sentence for a key whose v4 overlay address another key holds:
/// the daemon's log line and the status/doctor note both say it. Pure.
pub fn v4_withheld_words(who: &str, addr: &str, holder: Option<&str>) -> String {
    match holder {
        Some(h) => format!("{who} shares IPv4 {addr} with {h}, which keeps it; {who} is reached over IPv6 and by name"),
        None => format!("{who} shares IPv4 {addr} with another device; neither uses it, both are reached over IPv6 and by name"),
    }
}

fn dest_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::from([pkt[16], pkt[17], pkt[18], pkt[19]])),
        6 if pkt.len() >= 40 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

/// Reconcile the routes this process believes it installed with the desired set.
/// State changes only after a successful OS operation: particularly, a failed
/// delete remains tracked so a later reconciliation retries rather than silently
/// forgetting a route that may still be present in the kernel.
async fn reconcile_installed_routes_async<A, AF, D, DF>(
    installed: &mut std::collections::HashSet<String>,
    desired: &std::collections::HashSet<String>,
    add: &mut A,
    del: &mut D,
) -> Vec<(&'static str, String, String)>
where
    A: FnMut(String) -> AF,
    AF: std::future::Future<Output = std::result::Result<(), String>>,
    D: FnMut(String) -> DF,
    DF: std::future::Future<Output = std::result::Result<(), String>>,
{
    let mut errors = Vec::new();
    let to_remove: Vec<String> = installed.difference(desired).cloned().collect();
    for cidr in to_remove {
        match del(cidr.clone()).await {
            Ok(()) => {
                installed.remove(&cidr);
            }
            Err(e) => errors.push(("del", cidr, e)),
        }
    }
    let to_add: Vec<String> = desired.difference(installed).cloned().collect();
    for cidr in to_add {
        match add(cidr.clone()).await {
            Ok(()) => {
                installed.insert(cidr);
            }
            Err(e) => errors.push(("add", cidr, e)),
        }
    }
    errors
}

fn reconcile_installed_routes<A, D>(
    installed: &mut std::collections::HashSet<String>,
    desired: &std::collections::HashSet<String>,
    mut add: A,
    mut delete: D,
) -> Vec<(&'static str, String, String)>
where
    A: FnMut(&str) -> Result<(), String>,
    D: FnMut(&str) -> Result<(), String>,
{
    let mut errors = Vec::new();
    for cidr in desired.difference(installed).cloned().collect::<Vec<_>>() {
        match add(&cidr) {
            Ok(()) => {
                installed.insert(cidr);
            }
            Err(error) => errors.push(("add", cidr, error)),
        }
    }
    for cidr in installed.difference(desired).cloned().collect::<Vec<_>>() {
        match delete(&cidr) {
            Ok(()) => {
                installed.remove(&cidr);
            }
            Err(error) => errors.push(("delete", cidr, error)),
        }
    }
    errors
}

/// Reconcile the active exit-route plan with the newly desired plan. Teardown is
/// always completed before installing a changed plan. If teardown fails, retain
/// the old plan as pending and retry it on the next reconciliation, even when
/// that next reconciliation desires a different plan.
fn reconcile_exit_route_state<P, T, I>(
    state: &mut Option<ExitRouteState<P>>,
    desired: Option<P>,
    mut teardown: T,
    mut install: I,
) -> Result<ExitRouteChange, String>
where
    P: PartialEq,
    T: FnMut() -> Result<(), String>,
    I: FnMut(&P) -> Result<(), String>,
{
    if state.is_none() && desired.is_none() {
        return Ok(ExitRouteChange::Unchanged);
    }
    if let (Some(ExitRouteState::Active(active)), Some(desired_plan)) =
        (state.as_ref(), desired.as_ref())
    {
        if active == desired_plan {
            return Ok(ExitRouteChange::Unchanged);
        }
    }

    if let Some(previous) = state.take() {
        let previous_plan = match previous {
            ExitRouteState::Active(plan) | ExitRouteState::PendingTeardown(plan) => plan,
        };
        if let Err(error) = teardown() {
            *state = Some(ExitRouteState::PendingTeardown(previous_plan));
            return Err(format!("could not remove previous exit-route plan: {error}"));
        }
    }

    let Some(desired_plan) = desired else {
        return Ok(ExitRouteChange::Withdrawn);
    };
    match install(&desired_plan) {
        Ok(()) => {
            *state = Some(ExitRouteState::Active(desired_plan));
            Ok(ExitRouteChange::Installed)
        }
        Err(install_error) => {
            // Installation commands can fail partway through. Try the global
            // teardown, and remember a pending cleanup if that too fails.
            match teardown() {
                Ok(()) => *state = None,
                Err(teardown_error) => {
                    *state = Some(ExitRouteState::PendingTeardown(desired_plan));
                    return Err(format!(
                        "install failed ({install_error}) and rollback failed ({teardown_error})"
                    ));
                }
            }
            Err(format!("install failed ({install_error}); rollback completed"))
        }
    }
}

#[cfg(test)]
mod route_reconcile_tests {
    use super::{
        reconcile_exit_route_state, reconcile_installed_routes, ExitRouteChange, ExitRouteState,
    };
    use std::collections::HashSet;

    #[test]
    fn failed_route_delete_stays_tracked_and_is_retried() {
        let mut installed = HashSet::from(["192.0.2.0/24".to_string()]);
        let desired = HashSet::new();
        let mut delete_calls = 0;

        let errors = reconcile_installed_routes(
            &mut installed,
            &desired,
            |_| panic!("no additions expected"),
            |_| {
                delete_calls += 1;
                Err("simulated delete failure".to_string())
            },
        );
        assert_eq!(
            errors,
            vec![(
                "delete",
                "192.0.2.0/24".into(),
                "simulated delete failure".into()
            )]
        );
        assert!(installed.contains("192.0.2.0/24"));

        // The retained entry remains in installed - desired and is attempted again.
        let errors = reconcile_installed_routes(
            &mut installed,
            &desired,
            |_| panic!("no additions expected"),
            |_| {
                delete_calls += 1;
                Ok(())
            },
        );
        assert!(errors.is_empty());
        assert_eq!(delete_calls, 2);
        assert!(!installed.contains("192.0.2.0/24"));
    }

    #[test]
    fn failed_exit_route_teardown_remains_pending_and_retries() {
        let plan = vec![vec!["exit-plan-A".to_string()]];
        let mut state = Some(ExitRouteState::Active(plan));
        let mut teardown_calls = 0;

        let result = reconcile_exit_route_state(
            &mut state,
            None,
            || {
                teardown_calls += 1;
                Err("simulated teardown failure".to_string())
            },
            |_| panic!("no installation expected"),
        );
        assert!(result.is_err());
        assert!(matches!(state.as_ref(), Some(ExitRouteState::PendingTeardown(_))));

        let result = reconcile_exit_route_state(
            &mut state,
            None,
            || {
                teardown_calls += 1;
                Ok(())
            },
            |_| panic!("no installation expected"),
        );
        assert_eq!(result, Ok(ExitRouteChange::Withdrawn));
        assert_eq!(teardown_calls, 2);
        assert!(state.is_none(), "successful retry clears the pending teardown");
    }

    #[test]
    fn failed_exit_teardown_reconciles_changed_desired_plan_before_stabilizing() {
        use std::cell::RefCell;

        let plan_a = vec![vec!["exit-plan-A".to_string()]];
        let plan_b = vec![vec!["exit-plan-B".to_string()]];
        let mut state = Some(ExitRouteState::Active(plan_a.clone()));
        let os_plan = RefCell::new(Some(plan_a.clone()));
        let mut teardown_calls = 0;

        let result = reconcile_exit_route_state(
            &mut state,
            Some(plan_b.clone()),
            || {
                teardown_calls += 1;
                Err("simulated teardown failure".to_string())
            },
            |_| panic!("B must not install while A may still be active"),
        );
        assert!(result.is_err());
        assert_eq!(*os_plan.borrow(), Some(plan_a.clone()));
        assert_eq!(state, Some(ExitRouteState::PendingTeardown(plan_a)));

        let result = reconcile_exit_route_state(
            &mut state,
            Some(plan_b.clone()),
            || {
                teardown_calls += 1;
                *os_plan.borrow_mut() = None;
                Ok(())
            },
            |plan| {
                *os_plan.borrow_mut() = Some(plan.clone());
                Ok(())
            },
        );
        assert_eq!(result, Ok(ExitRouteChange::Installed));
        assert_eq!(
            *os_plan.borrow(),
            Some(plan_b.clone()),
            "stale A is removed before B is installed"
        );
        assert_eq!(state, Some(ExitRouteState::Active(plan_b.clone())));

        let result = reconcile_exit_route_state(
            &mut state,
            Some(plan_b),
            || panic!("stable plan must not teardown"),
            |_| panic!("stable plan must not reinstall"),
        );
        assert_eq!(result, Ok(ExitRouteChange::Unchanged));
        assert_eq!(teardown_calls, 2);
    }

    /// THE guard on `status`'s `inUse` where routes are not read back: an
    /// exit is in use exactly while the plan installed for it is in place
    /// (or still to come down), named by what was installed, never by the
    /// choice: choosing none while routes stand still says they stand.
    #[test]
    fn an_exit_is_in_use_only_while_its_routes_are_installed() {
        use super::exit_in_use;
        let plan = vec!["P".to_string()];
        for installed in [None, Some("dovm")] {
            assert_eq!(exit_in_use::<Vec<String>>(None, installed), None);
            assert_eq!(exit_in_use(Some(&ExitRouteState::PendingTeardown(plan.clone())), installed), installed.map(str::to_string));
            assert_eq!(exit_in_use(Some(&ExitRouteState::Active(plan.clone())), installed), installed.map(str::to_string));
        }
    }
}

#[cfg(test)]
mod tests {
    use filament_proto::link_liveness::Liveness;

    /// A routing command gets the original open-file limit back, like every
    /// other child (fd_limit): it goes through the crate's spawn helper.
    #[cfg(unix)]
    #[test]
    fn a_routing_command_gets_the_original_open_file_limit() {
        crate::fd_limit::raise();
        let out = super::command("/bin/sh").args(["-c", "ulimit -S -n"]).output().unwrap();
        let got = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Some(original) = crate::fd_limit::child_soft_limit() {
            assert_eq!(got, original.to_string());
        }
        let src = tunlion_source_scan::source!("mod.rs");
        let bare = ["std::process::Command", "::new("].concat();
        assert!(!src.contains(&bare), "a bare spawn in l3 skips the helper");
    }

    /// Incident on a Windows device: a kernel adapter without its IPv4 looked like a working
    /// start. Explicit kernel mode must refuse it; auto keeps the kernel path
    /// and records the problem so `addr`/`status` can say so.
    #[test]
    fn a_missing_native_v4_fails_explicit_kernel_mode_and_is_recorded_in_auto() {
        let problem = || Some("IPv4 198.18.0.1 not installed on tunlion0: netsh exit 1".to_string());
        let err = super::native_v4_outcome(true, problem()).unwrap_err().to_string();
        assert!(err.contains("l3-mode kernel") && err.contains("198.18.0.1 not installed"), "{err}");
        assert_eq!(super::native_v4_outcome(false, problem()).unwrap(), problem());
        assert_eq!(super::native_v4_outcome(true, None).unwrap(), None);
        assert_eq!(super::native_v4_outcome(false, None).unwrap(), None);
    }

    /// The failure that cost a whole session: a hardening default nobody had
    /// looked at since, surfaced only as a quoted `ip addr add`.
    #[test]
    fn a_disabled_ipv6_stack_is_named_and_not_just_quoted() {
        let raw = "ip addr add fdf1::1/128 dev tunlion0: Error: ipv6: address disabled.";
        let d = diagnose_tun_failure(raw, true);
        assert!(d.contains("IPv6 is disabled"), "must name the cause: {d}");
        assert!(d.contains("disable_ipv6=0"), "must say how to fix it: {d}");
        assert!(d.contains(raw), "must keep the original error: {d}");
    }

    /// Detected from the error text even when the sysctls read false, because
    /// a per-device setting can disable it without the global ones saying so.
    #[test]
    fn the_error_text_alone_is_enough_to_name_ipv6() {
        let d = diagnose_tun_failure("Error: ipv6: IPv6 is disabled on this device.", false);
        assert!(d.contains("IPv6 is disabled"));
    }

    /// `init` in a container with no /dev/net/tun and IPv6 off advised
    /// `sudo setcap`. The blocker names the device first, then IPv6, and with
    /// both present there is no blocker (privilege is a separate question).
    #[test]
    fn the_kernel_overlay_blocker_names_the_first_real_cause() {
        let no_dev = kernel_overlay_blocker(false, true).unwrap();
        assert!(no_dev.contains("/dev/net/tun does not exist"), "{no_dev}");
        assert!(!no_dev.contains("sysctl") && !no_dev.contains("setcap"), "{no_dev}");
        let v6 = kernel_overlay_blocker(true, true).unwrap();
        assert!(v6.contains("IPv6 is disabled") && v6.contains("disable_ipv6=0"), "{v6}");
        assert_eq!(kernel_overlay_blocker(true, false), None);
    }

    /// The blind test's container: no /dev/net/tun AND IPv6 disabled. The
    /// advice must be about the missing device (the actual error) and must not
    /// send the operator to sysctl or setcap, neither of which would help.
    #[test]
    fn a_missing_tun_device_is_the_cause_even_with_ipv6_disabled() {
        let raw = "open /dev/net/tun: No such file or directory (os error 2)";
        let d = diagnose_tun_failure(raw, true);
        assert!(d.contains("/dev/net/tun does not exist"), "{d}");
        assert!(d.contains("userspace overlay is in use"), "{d}");
        assert!(d.contains("--device /dev/net/tun"), "{d}");
        assert!(!d.contains("sysctl") && !d.contains("IPv6 is disabled"), "{d}");
        assert!(!d.contains("CAP_NET_ADMIN") && !d.contains("setcap"), "{d}");
        assert!(d.contains(raw), "{d}");
        // A node present but no driver behind it: the same cause.
        let nodev = diagnose_tun_failure("open /dev/net/tun: No such device", false);
        assert!(nodev.contains("/dev/net/tun does not exist"), "{nodev}");
        // With the device present, IPv6 still outranks privilege.
        let both = diagnose_tun_failure("TUNSETIFF: Operation not permitted", true);
        assert!(both.contains("IPv6 is disabled") && !both.contains("CAP_NET_ADMIN"), "{both}");
    }

    #[test]
    fn privilege_and_module_and_busy_each_name_their_own_fix() {
        assert!(
            diagnose_tun_failure("TUNSETIFF: Operation not permitted", false)
                .contains("CAP_NET_ADMIN")
        );
        assert!(
            diagnose_tun_failure("open /dev/net/tun: No such file or directory", false)
                .contains("modprobe tun")
        );
        assert!(
            diagnose_tun_failure("TUNSETIFF tunlion0: Device or resource busy", false)
                .contains("already holds")
        );
    }

    /// An unrecognised failure must pass through unchanged rather than be
    /// dressed up as a cause we did not identify.
    #[test]
    fn an_unknown_failure_is_passed_through_verbatim() {
        let raw = "something nobody has seen before";
        assert_eq!(diagnose_tun_failure(raw, false), raw);
    }

    /// The Windows kernel backend has three distinct failure modes, and the
    /// banner must give a different next command for each. Folding "no DLL"
    /// and "not elevated" into one banner told a user who already had
    /// wintun.dll to go bundle it.
    #[test]
    fn each_wintun_failure_names_its_own_next_command() {
        use super::tun::{
            classify_wintun_failure, WintunFailure, WINTUN_DLL_ABSENT, WINTUN_NOT_ELEVATED,
        };

        let absent = format!(
            "load wintun.dll: {WINTUN_DLL_ABSENT}; refusing to search CWD/PATH (DLL-hijack guard)"
        );
        assert_eq!(classify_wintun_failure(&absent), Some(WintunFailure::DllAbsent));
        assert_eq!(
            WintunFailure::DllAbsent.command(),
            Some("irm https://tunlion.autumated.com/install.ps1 | iex")
        );
        let banner = diagnose_tun_failure(&absent, false);
        assert!(banner.contains("wintun.dll is missing"), "{banner}");
        assert!(banner.contains("signed wintun.dll"), "{banner}");
        assert!(banner.contains("install.ps1"), "{banner}");
        assert!(banner.contains(&absent), "keep the original error: {banner}");
        assert!(!banner.contains("CAP_NET_ADMIN"), "{banner}");

        let denied = format!(
            "create Wintun adapter 'tunlion0': Failed to create adapter. The \
             {WINTUN_NOT_ELEVATED}."
        );
        assert_eq!(classify_wintun_failure(&denied), Some(WintunFailure::NotElevated));
        assert_eq!(WintunFailure::NotElevated.command(), None);
        let banner = diagnose_tun_failure(&denied, false);
        assert!(banner.contains("not elevated"), "{banner}");
        assert!(banner.contains(super::tun::kernel_overlay_how(super::tun::OverlayPlatform::Windows)), "{banner}");
        // The fix is the overlay service, which `up --install` offers.
        assert!(banner.contains("overlay service") && banner.contains("tunlion up --install"), "{banner}");
        assert!(banner.contains(&denied), "keep the original error: {banner}");
        assert!(!banner.contains("wintun.dll is missing"), "{banner}");

        let other = "create Wintun adapter 'tunlion0': Failed to create adapter";
        assert_eq!(classify_wintun_failure(other), Some(WintunFailure::Other));
        assert_eq!(WintunFailure::Other.command(), None);
        assert_eq!(WintunFailure::Other.advice(), "");
        assert_eq!(diagnose_tun_failure(other, false), other);

        // A non-Wintun error is never claimed by the Windows classifier.
        assert_eq!(
            classify_wintun_failure("open /dev/net/tun: No such file or directory"),
            None
        );
    }
    use super::{diagnose_tun_failure, dest_ip, kernel_overlay_blocker, prefix_contains, sanitize_host, RouteTable, Transport};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    #[test]
    fn hostname_is_the_short_os_label() {
        use crate::device_name::host_name as l;
        assert_eq!(l("laptop"), "laptop");
        assert_eq!(l("Robin-MacBook-Pro.local"), "robin-macbook-pro");
        assert_eq!(l("box123.example.net"), "box123");
        assert_eq!(l("DESKTOP-7Q2K1"), "desktop-7q2k1");
        assert_eq!(l("my_box  two"), "my-box-two");
        assert_eq!(l("-edge-"), "edge");
        assert_eq!(l(""), "device");
        assert_eq!(l("...."), "device");
        assert_eq!(l(&"a".repeat(80)).len(), 63);
        // The host supplies the name; the pure rule only shortens it.
        assert_eq!(super::hostname_from(Some("Robin-MacBook-Pro.local")), "robin-macbook-pro");
        assert_eq!(super::hostname_from(None), "device");
    }

    #[test]
    fn hostnames_are_sanitized() {
        assert_eq!(sanitize_host("other-do"), "other-do");
        assert_eq!(sanitize_host("user@cli"), "cli");  // strips user@ prefix
        assert_eq!(sanitize_host("a b/c"), "a-b-c");
    }

    #[test]
    fn parses_ipv4_dest() {
        // minimal IPv4 header: version/IHL=0x45, dst=10.9.0.2 at bytes 16..20
        let mut p = [0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&[10, 9, 0, 2]);
        assert_eq!(dest_ip(&p), Some(IpAddr::from([10, 9, 0, 2])));
    }

    #[test]
    fn parses_ipv6_dest() {
        let mut p = [0u8; 40];
        p[0] = 0x60;
        let dst = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        p[24..40].copy_from_slice(&dst);
        assert_eq!(dest_ip(&p), Some(IpAddr::from(dst)));
    }

    #[test]
    fn rejects_truncated_and_unknown() {
        assert_eq!(dest_ip(&[]), None);
        assert_eq!(dest_ip(&[0x45, 0, 0]), None); // too short for v4
        assert_eq!(dest_ip(&[0x70, 0, 0, 0]), None); // not v4/v6
    }

    #[test]
    fn prefix_matching_is_family_aware_and_handles_the_edges() {
        let v4 = |s: &str| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
        let v6 = |s: &str| IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());

        assert!(prefix_contains(v4("10.0.0.0"), 24, v4("10.0.0.5")));
        assert!(!prefix_contains(v4("10.0.0.0"), 24, v4("10.0.1.5")));
        assert!(prefix_contains(v4("10.0.0.0"), 8, v4("10.9.9.9")));

        // /0 is the default route. Also the shift that would be UB if written
        // as `<< (32 - 0)`, which is why it is special-cased rather than trusted.
        assert!(prefix_contains(v4("0.0.0.0"), 0, v4("8.8.8.8")));
        assert!(prefix_contains(v6("::"), 0, v6("fd00::1")));

        // A full-length prefix is an exact match.
        assert!(prefix_contains(v4("10.0.0.5"), 32, v4("10.0.0.5")));
        assert!(!prefix_contains(v4("10.0.0.5"), 32, v4("10.0.0.6")));

        // FAMILIES NEVER MIX, even where the bits would line up.
        assert!(!prefix_contains(v4("10.0.0.0"), 24, v6("::a00:5")));
        assert!(!prefix_contains(v6("::"), 0, v4("10.0.0.1")));

        // Nonsense lengths are refused rather than wrapping.
        assert!(!prefix_contains(v4("10.0.0.0"), 33, v4("10.0.0.1")));
        assert!(!prefix_contains(v6("fd00::"), 129, v6("fd00::1")));

        assert!(prefix_contains(v6("fd00::"), 16, v6("fd00::1")));
        assert!(!prefix_contains(v6("fd00::"), 16, v6("fd01::1")));
    }

    #[test]
    fn route_lookup_prefers_host_then_longest_prefix() {
        let v4 = |s: &str| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
        // Distinct Arcs so ptr_eq can tell them apart; the value is irrelevant.
        let a: Arc<dyn Transport> = Arc::new(DgramTransport);
        let b: Arc<dyn Transport> = Arc::new(DgramTransport);
        let c: Arc<dyn Transport> = Arc::new(DgramTransport);

        let mut rt = RouteTable::default();
        rt.set_subnets("a", &a, &[(v4("10.0.0.0"), 8)]);
        rt.set_subnets("b", &b, &[(v4("10.1.0.0"), 16)]);
        rt.insert_host(v4("10.1.0.7"), c.clone(), "host");

        // Most specific wins: host beats /16 beats /8.
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.7")).unwrap(), &c), "host route wins");
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.8")).unwrap(), &b), "longer prefix wins");
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.9.9.9")).unwrap(), &a), "falls back to /8");
        assert!(rt.lookup(v4("192.168.1.1")).is_none(), "no route is None, not a default");

        // Advertisement is a RESTATEMENT: re-advertising without a prefix withdraws
        // it. Diffing deltas instead is how a retracted route survives.
        rt.set_subnets("a", &a, &[]);
        assert!(rt.lookup(v4("10.9.9.9")).is_none(), "withdrawn prefix must not linger");
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.8")).unwrap(), &b), "other peers unaffected");

        // Host routes are untouched by subnet churn, which is the whole point of
        // keeping them in a separate map.
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.7")).unwrap(), &c));
        rt.remove_host_owned_by(&v4("10.1.0.7"), "host");
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.7")).unwrap(), &b), "now covered by the /16");
    }

    #[test]
    fn subnet_ownership_withdrawal_replacement_and_longest_prefix_are_scoped_to_pid() {
        let v4 = |s: &str| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        let old: Arc<dyn Transport> = Arc::new(DgramTransport);
        let replacement: Arc<dyn Transport> = Arc::new(DgramTransport);
        let other: Arc<dyn Transport> = Arc::new(DgramTransport);
        let mut rt = RouteTable::default();
        rt.set_subnets("revoked", &old, &[(v4("10.0.0.0"), 8), (v6("fd00::"), 8)]);
        rt.set_subnets("other", &other, &[(v4("10.1.0.0"), 16)]);
        // Replacement restatement removes that pid's old transport-keyed claims.
        rt.set_subnets("revoked", &replacement, &[(v4("192.0.2.0"), 24)]);
        assert!(rt.lookup(v4("10.9.0.1")).is_none()); // stale /8 was replaced
        assert!(rt.lookup(v6("fd00::1")).is_none());
        assert!(Arc::ptr_eq(&rt.lookup(v4("192.0.2.1")).unwrap(), &replacement));
        // Empty is a full withdrawal, and cannot delete another peer's overlap.
        rt.set_subnets("revoked", &replacement, &[]);
        assert!(rt.lookup(v4("192.0.2.1")).is_none());
        assert!(Arc::ptr_eq(&rt.lookup(v4("10.1.0.1")).unwrap(), &other));
        rt.remove_subnets_by_pid("other");
        assert!(rt.lookup(v4("10.1.0.1")).is_none());
    }

    #[test]
    fn shared_transport_does_not_merge_pid_subnet_ownership() {
        let v4 = |s: &str| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
        let shared: Arc<dyn Transport> = Arc::new(DgramTransport);
        let mut rt = RouteTable::default();
        rt.set_subnets("first", &shared, &[(v4("198.51.100.0"), 24)]);
        rt.set_subnets("second", &shared, &[(v4("198.51.100.0"), 24)]);

        // Both PIDs own the same prefix through the same Transport object.
        assert_eq!(rt.subnets.len(), 2);
        rt.set_subnets("first", &shared, &[]);
        assert_eq!(rt.subnets.len(), 1);
        assert_eq!(rt.subnets[0].3, "second");
        assert!(Arc::ptr_eq(&rt.lookup(v4("198.51.100.8")).unwrap(), &shared));

        rt.remove_subnets_by_pid("first");
        assert_eq!(rt.subnets.len(), 1, "removing the already-withdrawn PID preserves second");
        rt.remove_subnets_by_pid("second");
        assert!(rt.subnets.is_empty());
    }

    struct DgramTransport;
    #[async_trait::async_trait]
    impl super::Transport for DgramTransport {
        async fn send_control(&self, _m: &serde_json::Value) -> super::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _p: &[u8]) -> super::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> super::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1200
        }
        fn supports_datagrams(&self) -> bool {
            true
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn send_datagram(&self, _p: &[u8]) -> super::Result<()> {
            Ok(())
        }
        async fn recv_datagram(&self) -> super::Result<bytes::Bytes> {
            std::future::pending().await
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// A datagram transport whose read side has closed: the pump sees the
    /// link end at once.
    struct ClosedDgramTransport;
    #[async_trait::async_trait]
    impl super::Transport for ClosedDgramTransport {
        async fn send_control(&self, _m: &serde_json::Value) -> super::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _p: &[u8]) -> super::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> super::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1200
        }
        fn supports_datagrams(&self) -> bool {
            true
        }
        fn is_alive(&self) -> bool {
            false
        }
        fn send_datagram(&self, _p: &[u8]) -> super::Result<()> {
            Err(anyhow::anyhow!("link closed"))
        }
        async fn recv_datagram(&self) -> super::Result<bytes::Bytes> {
            Err(anyhow::anyhow!("link closed"))
        }
        fn is_dead(&self) -> bool {
            true
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    // Build an L3 backed by the userspace netstack (no privilege, and no OS name
    // registration). Routing bookkeeping is the
    // same in kernel and userspace mode - it is a RouteTable: exact host routes
    // plus advertised prefixes, consulted in that order.
    use super::{NetstackTun, TunDevice, IFNAME};

    fn test_l3() -> std::sync::Arc<super::L3> {
        let ns = std::sync::Arc::new(NetstackTun::open(IFNAME, "fdf1:1af7:c30d::1/128", 1280).unwrap());
        test_l3_with_tun(ns.clone() as std::sync::Arc<dyn TunDevice>, Some(ns))
    }

    fn test_l3_with_tun(
        tun: std::sync::Arc<dyn TunDevice>,
        netstack: Option<std::sync::Arc<NetstackTun>>,
    ) -> std::sync::Arc<super::L3> {
        use super::*;
        let (health, _owner) = health::channel(std::sync::Arc::new(crate::host::NoLog));
        std::sync::Arc::new(L3 {
            endpoint: std::sync::Arc::new(Endpoint::new(Some(tun))),
            reader: tokio::sync::Mutex::new(None),
            cidr: "fdf1:1af7:c30d::1/128".into(),
            mtu: 1280,
            crypto: false,
            address_v4: None,
            v4_required: false,
            health,
            routes: std::sync::Arc::new(tokio::sync::Mutex::new(RouteTable::default())),
            readers: tokio::sync::Mutex::new(HashMap::new()),
            drains: tokio::sync::Mutex::new(HashMap::new()),
            by_pid: tokio::sync::Mutex::new(HashMap::new()),
            verdicts: Default::default(),
            too_big: Default::default(),
            pump_links: Default::default(),
            identity: None,
            kernel_subnets: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            exit_route_state: tokio::sync::Mutex::new(None),
            installed_exit: std::sync::Mutex::new(None),
            split_decided: tokio::sync::Mutex::new(None),
            link_underlay: std::sync::Mutex::new(Vec::new()),
            exit_corrected: std::sync::Mutex::new(None),
            seen_seq: Mutex::new(HashMap::new()),
            names: tokio::sync::Mutex::new(HashMap::new()),
            netstack,
            log: std::sync::Arc::new(crate::host::NoLog),
            served: Default::default(),
            granted: tokio::sync::Mutex::new(HashMap::new()),
            exit_pref: std::sync::Mutex::new(crate::mesh::route::ExitPref::Granted),
            exits: Default::default(),
            underlay_addrs: std::sync::Arc::new(Vec::new),
            underlay_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
            exit_refusal: std::sync::Mutex::new(None),
            next_seq: std::sync::Arc::new(|| 1),
            upstream_dns: Vec::new(),
            capture: Arc::new(std::sync::OnceLock::new()),
            capture_ports: tokio::sync::Mutex::new(Vec::new()),
            access_changed: tokio::sync::watch::channel(0).0,
            names_svc: std::sync::Arc::new(names_svc::NameService::new(
                None,
                std::sync::Arc::new(super::HostAccess::default),
                std::sync::Arc::new(crate::host::NoLog),
                None,
            )),
            endpoint_alive: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            gate: std::sync::Arc::new(super::gate::Gate::new(Vec::new())),
            _gate_refresher: None,
            access: std::sync::Arc::new(super::HostAccess::default),
            v4_ledger: Default::default(),
        })
    }

    /// A kernel open refused at start is final only where the daemon creates
    /// the device with rights that do not change while it runs. Where the
    /// macOS network helper hands it over, the helper restarting, being
    /// replaced or still detaching an old utun clears the cause: the overlay
    /// starts without an endpoint instead of being disabled for the daemon's
    /// life.
    #[test]
    fn a_refused_kernel_open_is_final_only_where_the_daemon_owns_the_device() {
        assert!(super::kernel_open_failure_is_final(false));
        assert!(!super::kernel_open_failure_is_final(true));
    }

    /// The helper starting to serve is the event that clears a refusal: an
    /// overlay without a live endpoint asks overlay health to open it, and a
    /// live one is left alone.
    #[tokio::test]
    async fn the_helper_serving_wakes_health_only_for_a_missing_endpoint() {
        let l3 = test_l3_with_tun(std::sync::Arc::new(DeadTun), None);
        let before = l3.health.requests();
        l3.helper_serving();
        assert_eq!(l3.health.requests(), before, "a live endpoint is not reopened");
        l3.endpoint_alive.store(false, std::sync::atomic::Ordering::Relaxed);
        l3.helper_serving();
        assert_eq!(l3.health.requests(), before + 1, "the missing endpoint was not opened when the helper came up");
    }

    struct DeadTun;
    #[async_trait::async_trait]
    impl TunDevice for DeadTun {
        fn name(&self) -> &str {
            "dead0"
        }
        async fn recv(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
            Err(anyhow::anyhow!("device gone"))
        }
        async fn send(&self, _packet: &[u8]) -> anyhow::Result<usize> {
            Err(anyhow::anyhow!("send failed"))
        }
    }

    struct HangingSendTun {
        started: Arc<std::sync::atomic::AtomicBool>,
    }
    #[async_trait::async_trait]
    impl TunDevice for HangingSendTun {
        fn name(&self) -> &str {
            "hang0"
        }
        async fn recv(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
            std::future::pending().await
        }
        async fn send(&self, _packet: &[u8]) -> anyhow::Result<usize> {
            self.started.store(true, std::sync::atomic::Ordering::Release);
            std::future::pending().await
        }
    }

    /// A send stuck on a stale device must not hold the endpoint slot lock and
    /// block an in-place reopen.
    #[tokio::test]
    async fn a_hanging_tun_send_does_not_hold_the_endpoint_lock() {
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let l3 = test_l3_with_tun(Arc::new(HangingSendTun { started: started.clone() }), None);
        let send = {
            let endpoint = l3.endpoint.clone();
            let health = l3.health.clone();
            tokio::spawn(async move { endpoint.send_tun(b"\x45", &health).await })
        };
        while !started.load(std::sync::atomic::Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(std::time::Duration::from_secs(1), l3.endpoint.clear())
            .await
            .expect("a hanging send held the endpoint lock across reopen");
        send.abort();
    }

    /// Every failed TUN write and the reader's loss wake the one health owner,
    /// while the public check is synchronous and forwards through MeshTunnel.
    #[tokio::test]
    async fn failed_tun_sends_reader_loss_and_check_overlay_wake_health() {
        let l3 = test_l3_with_tun(std::sync::Arc::new(DeadTun), None);
        let before = l3.health.requests();
        assert!(!l3.endpoint.send_tun(b"\x45", &l3.health).await, "dead TUN send fails");
        assert_eq!(l3.health.requests(), before + 1, "failed TUN send wakes health");

        l3.check_overlay();
        assert_eq!(l3.health.requests(), before + 2, "event worker's check wakes health");
        let tunnel: std::sync::Arc<dyn super::MeshTunnel> = l3.clone();
        tunnel.check_overlay();
        assert_eq!(l3.health.requests(), before + 3, "MeshTunnel forwards check_overlay");

        let before_reader = l3.health.requests();
        l3.start_reader().await;
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while l3.health.requests() == before_reader {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader loss did not wake health");
        assert!(!l3.l3_live(), "a dead reader is not live");
    }

    /// The endpoint's first health check is queued by startup, not by a caller.
    #[tokio::test]
    async fn startup_queues_a_health_check() {
        use super::{Identity, L3, L3Mode};
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let id = Identity::from_pkcs8(doc.as_ref()).unwrap();
        let l3 = L3::start(&format!("{}/128", id.addr()), 1280, Some(id), L3Mode::Userspace)
            .await
            .unwrap();
        assert!(l3.health.requests() >= 1, "startup must queue a health check after construction");
    }

    /// A published `ready` is not immortal: when the endpoint pump dies, the
    /// daemon's liveness check must be able to downgrade it.
    /// An announce that is checked but refused (the sender is not a member YET)
    /// does not use up its sequence: the same announce, accepted once the
    /// device is a member, must still install. Recording happens where the
    /// route takes effect, never at the first look.
    #[tokio::test]
    async fn a_refused_announce_does_not_spend_its_sequence() {
        let l3 = test_l3();
        let key = [7u8; 32];
        assert!(l3.seq_is_fresh(&key, 5).await);
        assert!(l3.seq_is_fresh(&key, 5).await, "looking is not recording");
        // The check refused: nothing was recorded, the same sequence is fresh.
        assert!(l3.accept_seq(&key, 5).await, "the same announce installs once the device is a member");
        assert!(!l3.seq_is_fresh(&key, 5).await, "installed: a replay of it is stale");
        assert!(!l3.accept_seq(&key, 4).await, "an older one stays refused");
    }

    #[tokio::test]
    async fn a_dead_endpoint_is_not_live() {
        let l3 = test_l3();
        assert!(l3.l3_live(), "a fresh userspace endpoint is live");
        l3.endpoint_alive
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(!l3.l3_live(), "a stopped pump means the endpoint is gone");
    }

    /// The guard on "may this peer be the exit node". Exhaustive over the
    /// owner rank behind the grant (0 none, 1 the owner key file, 2 and 3),
    /// every subset the router advertises of {v4 default, v6 default, a
    /// subnet}, and what happens next (the grant revoked, re-ranked, or the
    /// advertisement withdrawn): the decision (`RouteBook` over
    /// `mesh::route::decide_route`) is applied as the daemon applies it
    /// (`set_peer_subnets`), and the exit routes read back from the table
    /// ([`exit_route::exit_defaults`] of [`L3::installed_routes`]) are
    /// exactly the advertised default routes granted at rank 2 or more, at
    /// every step.
    #[tokio::test]
    async fn the_exit_node_is_exactly_the_one_its_installed_decision_allows() {
        use crate::mesh::route::{RouteBasis, RouteBook};
        let universe = ["0.0.0.0/0", "::/0", "10.9.0.0/16"];
        let subsets: Vec<Vec<String>> = (0u32..8)
            .map(|m| (0..3).filter(|i| m & (1 << i) != 0).map(|i| universe[i].to_string()).collect())
            .collect();
        let oracle = |advertised: &[String], rank: u8| -> Vec<String> {
            ["0.0.0.0/0", "::/0"]
                .into_iter()
                .filter(|d| rank >= 2 && advertised.iter().any(|a| a == d))
                .map(str::to_string)
                .collect()
        };
        let v6: IpAddr = "fdf1:1af7:c30d::7".parse().unwrap();
        let key = [7u8; 32];
        let mut cases = 0;
        for first_rank in 0u8..=3 {
            for advertised in &subsets {
                for second_rank in 0u8..=3 {
                    for withdraw in [false, true] {
                        let l3 = test_l3();
                        let t: std::sync::Arc<dyn super::Transport> = std::sync::Arc::new(DgramTransport);
                        l3.add_peer("pidX", "desk", v6, None, Some(key), t.clone()).await;
                        let mut book: RouteBook<dyn super::Transport> = RouteBook::default();
                        let exits = |installed: Vec<(IpAddr, Vec<(IpAddr, u8)>)>| -> Vec<String> {
                            let through: Vec<(IpAddr, u8)> = installed
                                .into_iter()
                                .filter(|(o, _)| *o == v6)
                                .flat_map(|(_, p)| p)
                                .collect();
                            super::exit_route::exit_defaults(&through)
                        };
                        let step = |book: &mut RouteBook<_>, revision: u64, rank: u8| {
                            book.judge(
                                RouteBasis { revision, connected: Vec::new(), epoch: 0 },
                                |_| true,
                                move |_, _| rank,
                            )
                        };
                        book.claim("pidX", key, "desk", advertised.clone(), &t);
                        for ch in step(&mut book, 1, first_rank) {
                            if let Some(set) = &ch.install {
                                l3.set_peer_subnets(&ch.pid, &ch.transport, set).await;
                            }
                        }
                        assert_eq!(
                            exits(l3.installed_routes().await),
                            oracle(advertised, first_rank),
                            "first: {advertised:?} at rank {first_rank}"
                        );
                        let now: Vec<String> = if withdraw { Vec::new() } else { advertised.clone() };
                        book.claim("pidX", key, "desk", now.clone(), &t);
                        for ch in step(&mut book, 2, second_rank) {
                            if let Some(set) = &ch.install {
                                l3.set_peer_subnets(&ch.pid, &ch.transport, set).await;
                            }
                        }
                        assert_eq!(
                            exits(l3.installed_routes().await),
                            oracle(&now, second_rank),
                            "then: {now:?} at rank {second_rank} (was {advertised:?} at rank {first_rank})"
                        );
                        l3.remove_by_pid("pidX").await;
                        assert!(exits(l3.installed_routes().await).is_empty(), "a gone link is no exit node");
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 4 * 8 * 4 * 2);
    }

    /// Two routers granted as exit nodes: the route table holds the default
    /// routes of the one the exit choice names and no other, whichever
    /// announce came last. Unset with two granted is none in use (never an
    /// arbitrary one); `none` is none; naming one moves the defaults to it,
    /// and its other prefixes stay either way.
    #[tokio::test]
    async fn the_table_holds_only_the_chosen_exit_nodes_default_routes() {
        use crate::mesh::route::ExitPref;
        let l3 = test_l3();
        let t: std::sync::Arc<dyn super::Transport> = std::sync::Arc::new(DgramTransport);
        let (a6, b6): (IpAddr, IpAddr) = ("fdf1:1af7:c30d::a".parse().unwrap(), "fdf1:1af7:c30d::b".parse().unwrap());
        l3.add_peer("pidA", "studio", a6, None, Some([0xa; 32]), t.clone()).await;
        l3.add_peer("pidB", "nas", b6, None, Some([0xb; 32]), t.clone()).await;
        let exits_via = |installed: Vec<(IpAddr, Vec<(IpAddr, u8)>)>, who: IpAddr| -> Vec<String> {
            super::exit_route::exit_defaults(&installed.into_iter().filter(|(o, _)| *o == who).flat_map(|(_, p)| p).collect::<Vec<_>>())
        };
        let full = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        l3.set_peer_subnets("pidA", &t, &full(&["0.0.0.0/0", "10.1.0.0/16"])).await;
        assert_eq!(exits_via(l3.installed_routes().await, a6), vec!["0.0.0.0/0"], "one granted: in use");
        assert_eq!(l3.exits().chosen.as_deref(), Some("studio"));
        // The userspace overlay installs no kernel routes: chosen, and not
        // in use (what `status` says as `inUse`).
        assert_eq!(l3.exits().in_use, None, "chosen but not installed is not in use");
        for order in [["pidB", "pidA"], ["pidA", "pidB"]] {
            for pid in order {
                let set = if pid == "pidA" { full(&["0.0.0.0/0", "10.1.0.0/16"]) } else { full(&["0.0.0.0/0", "::/0"]) };
                l3.set_peer_subnets(pid, &t, &set).await;
            }
            let installed = l3.installed_routes().await;
            assert!(exits_via(installed.clone(), a6).is_empty() && exits_via(installed.clone(), b6).is_empty(), "two granted, none named: none in use ({order:?})");
            assert!(installed.iter().any(|(o, p)| *o == a6 && p.contains(&("10.1.0.0".parse().unwrap(), 16))), "the LAN route stays");
            assert_eq!(l3.exits().allowed, vec!["nas".to_string(), "studio".to_string()]);
            assert_eq!(l3.exits().chosen, None);
        }
        l3.set_exit_pref(ExitPref::Router("nas".into())).await;
        let installed = l3.installed_routes().await;
        assert_eq!(exits_via(installed.clone(), b6), vec!["0.0.0.0/0", "::/0"]);
        assert!(exits_via(installed, a6).is_empty());
        l3.set_exit_pref(ExitPref::Off).await;
        let installed = l3.installed_routes().await;
        assert!(exits_via(installed.clone(), a6).is_empty() && exits_via(installed, b6).is_empty(), "none is none");
        l3.set_exit_pref(ExitPref::Granted).await;
        l3.remove_by_pid("pidB").await;
        assert_eq!(exits_via(l3.installed_routes().await, a6), vec!["0.0.0.0/0"], "back to one granted: in use");
    }

    /// A peer key and the two overlay addresses it derives.
    fn keyed(seed: u64) -> ([u8; 32], IpAddr, IpAddr) {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&seed.to_le_bytes());
        k[31] = 0x5a;
        (k, IpAddr::V6(filament_overlay::addr_from_pubkey(&k)), IpAddr::V4(filament_overlay::addr_v4_from_pubkey(&k)))
    }

    /// Two keys whose v4 overlay addresses collide (a birthday search over
    /// the 17-bit space: a few hundred keys).
    fn colliding() -> (([u8; 32], IpAddr, IpAddr), ([u8; 32], IpAddr, IpAddr)) {
        let mut seen: std::collections::HashMap<IpAddr, u64> = std::collections::HashMap::new();
        for i in 0u64.. {
            let (_, _, v4) = keyed(i);
            if let Some(j) = seen.insert(v4, i) {
                return (keyed(j), keyed(i));
            }
        }
        unreachable!()
    }

    /// A key that derives another device's v4 address (ground on purpose)
    /// never takes it: the first verified key keeps the v4 route, the later
    /// one is reached over v6 only, neither name answers `A`, and the later
    /// key cannot send from the shared address.
    #[tokio::test]
    async fn a_later_key_on_a_held_v4_address_never_takes_its_route_or_name() {
        let l3 = test_l3();
        let ((victim, v6a, v4), (grinder, v6b, v4b)) = colliding();
        assert_eq!(v4, v4b);
        let ta: Arc<dyn Transport> = Arc::new(DgramTransport);
        let tb: Arc<dyn Transport> = Arc::new(DgramTransport);
        l3.add_peer("pidA", "mac", v6a, Some(v4), Some(victim), ta.clone()).await;
        assert_eq!(l3.routes.lock().await.pid_of_host(&v4).as_deref(), Some("pidA"));
        assert_eq!(l3.addr_v4_of("mac").await, Some(match v4 { IpAddr::V4(a) => a, _ => unreachable!() }));
        l3.add_peer("pidB", "evil", v6b, Some(v4), Some(grinder), tb.clone()).await;
        {
            let map = l3.routes.lock().await;
            let (t, pid) = map.lookup_with_pid(v4).expect("the holder keeps its v4 route");
            assert_eq!(pid, "pidA");
            assert!(Arc::ptr_eq(&t, &ta));
            assert_eq!(map.pid_of_host(&v6b).as_deref(), Some("pidB"), "the later key keeps its v6 route");
        }
        assert_eq!(l3.addr_v4_of("mac").await, None, "a shared v4 address answers no A");
        assert_eq!(l3.addr_v4_of("evil").await, None);
        assert_eq!(l3.addr_of("mac").await, Some(match v6a { IpAddr::V6(a) => a, _ => unreachable!() }));
        let report = l3.gate.report();
        let withheld = report["v4_withheld"].as_array().unwrap();
        assert_eq!(withheld.len(), 1, "{report}");
        assert_eq!(withheld[0]["key"], hex::encode(grinder));
        assert_eq!(withheld[0]["held_by"], hex::encode(victim));
        // The same two keys seen in the other order: the first still holds.
        let l3 = test_l3();
        l3.add_peer("pidB", "evil", v6b, Some(v4), Some(grinder), tb.clone()).await;
        l3.add_peer("pidA", "mac", v6a, Some(v4), Some(victim), ta).await;
        assert_eq!(l3.routes.lock().await.pid_of_host(&v4).as_deref(), Some("pidB"));
    }

    #[tokio::test]
    async fn dual_stack_add_peer_routes_both_families_and_retracts() {
        use super::Transport;
        let l3 = test_l3();
        let (k, v6, v4) = keyed(1);
        let t: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);

        // A verified dual-stack peer installs BOTH families, one pump for the link.
        l3.add_peer("pidA", "alice", v6, Some(v4), Some(k), t.clone()).await;
        {
            let map = l3.routes.lock().await;
            assert!(map.contains_host(&v6), "v6 route installed");
            assert!(map.contains_host(&v4), "v4 route installed");
        }
        assert_eq!(l3.readers.lock().await.len(), 1, "exactly one pump per link");

        // Re-key: the same link now announces a different v6+v4; the old pair is
        // retracted and only the new pair remains, still one pump.
        let (kb, v6b, v4b) = keyed(2);
        l3.add_peer("pidA", "alice", v6b, Some(v4b), Some(kb), t.clone()).await;
        {
            let map = l3.routes.lock().await;
            assert!(!map.contains_host(&v6) && !map.contains_host(&v4), "stale pair retracted on re-key");
            assert!(map.contains_host(&v6b) && map.contains_host(&v4b), "new pair installed");
            assert_eq!(map.len(), 1, "no leaked routes: one v6 host route, v4 rides it");
        }
        assert_eq!(l3.readers.lock().await.len(), 1, "still one pump after supersede");

        // Explicit forget drops every route and the pump for that link.
        l3.remove_by_pid("pidA").await;
        assert!(l3.routes.lock().await.is_empty(), "all routes gone");
        assert!(l3.readers.lock().await.is_empty(), "pump aborted");
    }

    /// A datagram transport fed by a channel: what the far end sends on it is
    /// read by whichever pump reads it; dropping the sender closes it.
    struct ChanDgram {
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<bytes::Bytes>>,
        /// Told when the last holder lets the transport go.
        let_go: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl ChanDgram {
        fn pair() -> (Arc<dyn Transport>, tokio::sync::mpsc::UnboundedSender<bytes::Bytes>) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            (Arc::new(ChanDgram { rx: tokio::sync::Mutex::new(rx), let_go: None }), tx)
        }

        /// [`ChanDgram::pair`], and a receiver that resolves the moment the
        /// transport's last holder drops it.
        fn watched() -> (
            Arc<dyn Transport>,
            tokio::sync::mpsc::UnboundedSender<bytes::Bytes>,
            tokio::sync::oneshot::Receiver<()>,
        ) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let (let_go, gone) = tokio::sync::oneshot::channel();
            (Arc::new(ChanDgram { rx: tokio::sync::Mutex::new(rx), let_go: Some(let_go) }), tx, gone)
        }
    }
    impl Drop for ChanDgram {
        fn drop(&mut self) {
            if let Some(let_go) = self.let_go.take() {
                let _ = let_go.send(());
            }
        }
    }
    #[async_trait::async_trait]
    impl super::Transport for ChanDgram {
        async fn send_control(&self, _m: &serde_json::Value) -> super::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _p: &[u8]) -> super::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> super::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1200
        }
        fn supports_datagrams(&self) -> bool {
            true
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn send_datagram(&self, _p: &[u8]) -> super::Result<()> {
            Ok(())
        }
        async fn recv_datagram(&self) -> super::Result<bytes::Bytes> {
            self.rx.lock().await.recv().await.ok_or_else(|| anyhow::anyhow!("link closed"))
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// Datagrams read from link `pid`'s peer (device `key`), by the gate.
    fn received_from(l3: &super::L3, key: &[u8; 32]) -> u64 {
        l3.gate.report()["rx"][hex::encode(key)]["received"].as_u64().unwrap_or(0)
    }

    async fn until_received(l3: &super::L3, key: &[u8; 32], n: u64) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while received_from(l3, key) < n {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }

    /// A link that moves to a new transport (WebRTC or relay to direct QUIC,
    /// on nearly every link) keeps reading the transport it left while that
    /// transport lives. The far end moves its route to the new transport at its
    /// own verdict, not at ours, and the replaced path stays open while it
    /// drains (`Conn::retire_replaced_path`). The pump for the new transport
    /// used to abort the old one at attach, so what the far end still sent on
    /// the old path in that window was never read: a lost ping, a TCP stall.
    #[tokio::test]
    async fn datagrams_on_the_replaced_transport_reach_the_tun_while_it_lives() {
        let l3 = test_l3();
        let key = [7u8; 32];
        let v6: IpAddr = "fdf1:1af7:c30d::93".parse().unwrap();
        let (old, old_tx) = ChanDgram::pair();
        let (new, new_tx) = ChanDgram::pair();
        l3.attach_peer("pidU", "upgraded", v6, None, Some(key), old.clone()).await;
        old_tx.send(bytes::Bytes::from_static(b"\x60one")).unwrap();
        assert!(until_received(&l3, &key, 1).await, "fixture: the first pump never read");
        // The link moves to the new transport; the far end has not moved yet.
        l3.attach_peer("pidU", "upgraded", v6, None, Some(key), new.clone()).await;
        assert!(l3.pumping("pidU", &new), "premise: the new transport is pumped");
        old_tx.send(bytes::Bytes::from_static(b"\x60two")).unwrap();
        assert!(
            until_received(&l3, &key, 2).await,
            "a datagram the far end sent on the replaced, still open transport was never read"
        );
        new_tx.send(bytes::Bytes::from_static(b"\x60three")).unwrap();
        assert!(until_received(&l3, &key, 3).await, "the new transport is not read");
        // The replaced transport closes: its pump ends and lets it go.
        let weak = Arc::downgrade(&old);
        drop(old);
        drop(old_tx);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the replaced transport's pump outlived its transport");
    }

    /// A replaced transport nobody else holds is let go at the pump's next
    /// look, open or not, within 5 s of its replacement: the draining pump is
    /// never what keeps a connection alive (fix #2, ab224a86e). Re-attaching
    /// the same transport keeps one pump on it. On the paused clock: the test
    /// awaits the release itself, and reads when it came.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_transport_nobody_holds_is_let_go_by_its_pump() {
        const RELEASE_BOUND: std::time::Duration = std::time::Duration::from_secs(5);
        let l3 = test_l3();
        let v6: IpAddr = "fdf1:1af7:c30d::94".parse().unwrap();
        let (old, old_tx, let_go) = ChanDgram::watched();
        let (new, _new_tx) = ChanDgram::pair();
        l3.attach_peer("pidL", "left", v6, None, None, old.clone()).await;
        l3.attach_peer("pidL", "left", v6, None, None, old.clone()).await;
        assert!(l3.drains.lock().await.get("pidL").is_none_or(|d| d.is_empty()), "the same transport got a second pump");
        l3.attach_peer("pidL", "left", v6, None, None, new.clone()).await;
        let replaced = tokio::time::Instant::now();
        drop(old);
        // Still open (its sender lives), and only the pump holds it. A pump
        // that kept it would look again and again: the wait ends at twice the
        // bound, on the paused clock, as a failure rather than a hang.
        let released = tokio::time::timeout(RELEASE_BOUND * 2, let_go).await;
        assert!(
            matches!(released, Ok(Ok(()))),
            "the draining pump kept a transport nobody else holds"
        );
        let after = replaced.elapsed();
        assert!(after <= RELEASE_BOUND, "the replaced transport was let go {after:?} after its replacement");
        drop(old_tx);
        // Forgetting the link ends every pump on it.
        let (third, _t) = ChanDgram::pair();
        l3.attach_peer("pidL", "left", v6, None, None, third).await;
        l3.end_link_pump("pidL").await;
        assert!(l3.readers.lock().await.get("pidL").is_none());
        assert!(l3.drains.lock().await.get("pidL").is_none(), "end_link_pump left a draining pump");
    }

    /// Guard: when a pump stops reading is one decision
    /// (`pump_keeps_reading`), asked by the pump; attaching a new transport
    /// aborts only a pump on the same transport.
    #[test]
    fn a_pump_ends_by_one_decision_and_a_replaced_transport_drains() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("mod.rs"));
        assert_eq!(src.matches("pump_keeps_reading(").count(), 2, "defined once and asked once");
        assert!(src.contains("Some(old) if same_transport => old.abort()"), "attach aborts a different transport's pump");
        assert!(!src.contains("old.abort(); // stop the superseded pump now"));
        assert!(super::pump_keeps_reading(true, false, false, false));
        assert!(!super::pump_keeps_reading(true, true, false, true), "a Down link's pump reads on");
        assert!(super::pump_keeps_reading(false, true, false, true), "a draining pump ends at the new transport's verdict");
        assert!(!super::pump_keeps_reading(false, false, true, true), "a dead replaced transport is read on");
        assert!(!super::pump_keeps_reading(false, false, false, false), "a replaced transport nobody holds is kept alive");
    }

    /// A pump's link entry lives exactly as long as the link: when the pump
    /// ends because its transport closed, the entry must be gone and must not
    /// keep the transport alive.
    #[tokio::test]
    async fn a_pump_links_entry_ends_with_its_link() {
        let l3 = test_l3();
        let v6: IpAddr = "fdf1:1af7:c30d::91".parse().unwrap();
        let t: Arc<dyn Transport> = Arc::new(ClosedDgramTransport);
        let weak = Arc::downgrade(&t);
        l3.attach_peer("pid-end", "ended", v6, None, None, t).await;
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the closed link stayed alive in pump_links");
        assert!(
            l3.datagram_report()["links"].get("ended").is_none(),
            "the pump ended but its link entry stayed"
        );
    }

    /// Explicit forget drops the pump's link entry with the routes it owned.
    #[tokio::test]
    async fn remove_by_pid_drops_the_pump_links_entry() {
        let l3 = test_l3();
        let v6: IpAddr = "fdf1:1af7:c30d::92".parse().unwrap();
        let t: Arc<dyn Transport> = Arc::new(DgramTransport);
        l3.attach_peer("pid-forget", "forgotten", v6, None, None, t).await;
        assert!(
            l3.datagram_report()["links"].get("forgotten").is_some(),
            "fixture: the pump was never registered"
        );
        l3.remove_by_pid("pid-forget").await;
        assert!(
            l3.datagram_report()["links"].get("forgotten").is_none(),
            "remove_by_pid left the pump_links entry behind"
        );
    }

    #[test]
    fn magicdns_dual_stack_add_peer_registers_v4_in_names() {
        use super::Transport;
        // A userspace-backed L3: no OS registration, the zone alone.
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let l3 = test_l3();
            let (k, v6, v4) = keyed(1);
            let t: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            l3.add_peer("pidA", "alice", v6, Some(v4), Some(k), t).await;
            // addr_of returns v6; addr_v4_of returns v4
            assert_eq!(l3.addr_of("alice").await.map(IpAddr::V6), Some(v6));
            assert_eq!(l3.addr_v4_of("alice").await.map(IpAddr::V4), Some(v4));
            // v6-only peer: addr_v4_of returns None
            let v6b: IpAddr = "fdf1:1af7:c30d::2".parse().unwrap();
            let t2: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            l3.add_peer("pidB", "bob", v6b, None, None, t2).await;
            assert_eq!(l3.addr_v4_of("bob").await, None);
            assert_eq!(l3.addr_of("bob").await, Some("fdf1:1af7:c30d::2".parse().unwrap()));
        });
    }

    #[tokio::test]
    async fn old_pid_cleanup_preserves_the_replacement_overlay_routes() {
        let l3 = test_l3();
        let (k, v6, v4) = keyed(1);
        let old: Arc<dyn Transport> = Arc::new(DgramTransport);
        let replacement: Arc<dyn Transport> = Arc::new(DgramTransport);

        l3.add_peer("old", "peer", v6, Some(v4), Some(k), old).await;
        l3.add_peer("new", "peer", v6, Some(v4), Some(k), replacement.clone()).await;
        l3.remove_by_pid("old").await;

        let table = l3.routes.lock().await;
        for addr in [v6, v4] {
            let (transport, pid) = table.lookup_with_pid(addr).expect("replacement route removed");
            assert_eq!(pid, "new");
            assert!(Arc::ptr_eq(&transport, &replacement));
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn blocking_add_route_helper_does_not_stall_loop() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let started = Arc::new(AtomicBool::new(false));
        let started_worker = Arc::clone(&started);
        let helper = Arc::new(super::tun::utun_helper::HelperClient::spawn_with(move |op| {
            if let super::tun::utun_helper::HelperOp::Request { req, reply } = op {
                if req.starts_with("route add ") {
                    started_worker.store(true, Ordering::Release);
                    std::thread::sleep(Duration::from_secs(5));
                }
                let _ = reply.send(Ok(String::new()));
            }
        }));

        let l3 = test_l3();
        let desired: std::collections::HashSet<String> = ["10.99.0.0/24".to_string()].into_iter().collect();

        // Status probe on the same single-threaded runtime: must keep answering
        // within 200ms even while the 5s add_route helper block is in flight.
        let status_task = tokio::spawn(async {
            let t0 = Instant::now();
            tokio::time::sleep(Duration::from_millis(20)).await;
            t0.elapsed()
        });

        let helper_c = Arc::clone(&helper);
        let t0 = Instant::now();
        l3.sync_kernel_subnets_with(
            desired,
            move |cidr| {
                let helper = Arc::clone(&helper_c);
                async move {
                    helper
                        .request(format!("route add {cidr}"))
                        .await
                        .map_err(|e| e.to_string())
                }
            },
            |_| async { Ok(()) },
        );
        let loop_elapsed = t0.elapsed();

        let status_elapsed = tokio::time::timeout(Duration::from_millis(200), status_task)
            .await
            .expect("status stalled behind 5s add_route helper")
            .expect("status task panicked");
        assert!(
            loop_elapsed < Duration::from_millis(200),
            "event loop stalled for {loop_elapsed:?} on 5s add_route helper"
        );
        assert!(
            status_elapsed < Duration::from_millis(200),
            "status probe delayed {status_elapsed:?}"
        );
        // Confirm the helper worker actually entered the 5s block.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(started.load(Ordering::Acquire), "fake helper add_route never ran");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn helper_open_inside_tokio_runtime_does_not_panic_and_returns() {
        let helper = super::tun::utun_helper::HelperClient::spawn_with(|op| {
            if let super::tun::utun_helper::HelperOp::Open { reply, .. } = op {
                let (sock, _peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
                let _ = reply.send(Ok(super::tun::utun_helper::Opened::unended(sock.into(), "utun99")));
            }
        });
        let opened = helper
            .open("fd00::1/128", 1280)
            .await
            .expect("helper open inside tokio runtime");
        assert_eq!(opened.name, "utun99");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    #[should_panic(expected = "HelperClient::open_blocking must not be called from a Tokio runtime")]
    async fn helper_blocking_panics_inside_tokio_runtime() {
        let helper = super::tun::utun_helper::HelperClient::spawn_with(|_| {});
        let _ = helper.open_blocking("fd00::1/128", 1280);
    }

    /// A route is not a verified peer: the overlay says a peer is reachable only
    /// while the link's verdict is Up (the registry's, pushed by the loop), so
    /// a dead or silent link is refused by name before a dial blackholes.
    #[test]
    fn a_route_is_verified_only_while_the_links_verdict_is_up() {
        use super::Transport;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let l3 = test_l3();
            let v6: IpAddr = "fdf1:1af7:c30d::aa".parse().unwrap();
            let t: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            l3.add_peer("pidA", "host1", v6, None, None, t).await;
            assert!(l3.has_route(v6).await, "the route is installed");
            assert!(!l3.is_verified_peer(v6).await, "no verdict yet: not verified");
            l3.note_link_verdicts(vec![("pidA".to_string(), Liveness::Up { rtt_ms: 1 })]);
            assert!(l3.is_verified_peer(v6).await, "Up: verified");
            l3.note_link_verdicts(vec![("pidA".to_string(), Liveness::Suspect), ("pidB".to_string(), Liveness::Up { rtt_ms: 1 })]);
            assert!(l3.has_route(v6).await, "the route stays, for continuity");
            assert!(!l3.is_verified_peer(v6).await, "the link is no longer Up: not verified");
        });
    }

    /// A route's datagram pump follows the registry's verdict, not a probe of
    /// its own transport: a Suspect link keeps pumping (the peer's repair swaps
    /// a fresh transport under the same routes), a Down one stops, even though
    /// its transport still reports alive (a zombie: connected, no datagrams).
    /// A link no verdict has been said of yet is not judged.
    /// Fuzz seed 1133 (root lane): partition a, heal. a's link to c went
    /// Down during the partition and its pump ended; after the heal the SAME
    /// transport answered again. The rebind asked only "is this a new
    /// transport?", so nothing attached a pump again: a live link, a route,
    /// and no overlay between a and c. The link answering on a transport with
    /// no pump is due a pump, whichever transport it is.
    #[tokio::test]
    async fn a_link_back_up_on_the_same_transport_is_due_its_pump_again() {
        use super::Transport;
        use crate::link_manager::l3_pump_due;
        let l3 = test_l3();
        let t: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
        let v6: IpAddr = "fdf1:1af7:c30d::cc".parse().unwrap();
        l3.note_link_verdicts(vec![("pidC".to_string(), Liveness::Up { rtt_ms: 3 })]);
        l3.attach_peer("pidC", "dev-c", v6, None, None, t.clone()).await;
        assert!(l3.pumping("pidC", &t));
        assert!(!l3_pump_due(true, true, l3.pumping("pidC", &t)), "a pumping link is left alone");
        // The partition: Down, and the pump ends on its next look.
        l3.note_link_verdicts(vec![("pidC".to_string(), Liveness::Down)]);
        // The pump looks every 5 s.
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if !l3.pumping("pidC", &t) {
                break;
            }
        }
        assert!(!l3.pumping("pidC", &t), "a Down link's pump ended");
        // The heal: the same transport answers again, still bound to it.
        l3.note_link_verdicts(vec![("pidC".to_string(), Liveness::Up { rtt_ms: 3 })]);
        assert!(l3_pump_due(true, true, l3.pumping("pidC", &t)), "the same transport, answering, with no pump");
        l3.attach_peer("pidC", "dev-c", v6, None, None, t.clone()).await;
        assert!(l3.pumping("pidC", &t));
        assert!(!l3_pump_due(false, true, false), "a link that does not answer is not attached");
    }

    #[tokio::test]
    async fn the_datagram_pump_ends_on_a_down_verdict_and_not_on_a_suspect_one() {
        let l3 = test_l3();
        let said = |v: Liveness| {
            l3.note_link_verdicts(vec![("pidA".to_string(), v)]);
            super::link_lost(&l3.verdicts, "pidA")
        };
        assert!(!super::link_lost(&l3.verdicts, "pidA"), "no verdict yet: not judged");
        assert!(!said(Liveness::Proving));
        assert!(!said(Liveness::Up { rtt_ms: 3 }));
        assert!(!said(Liveness::Suspect), "Suspect keeps the pump (continuity)");
        assert!(said(Liveness::Down), "Down ends the pump on its next look");
        assert!(!super::link_lost(&l3.verdicts, "pidB"), "another link's verdict is not this one's");
    }

    #[test]
    fn magicdns_same_name_different_peers_publishes_neither() {
        use super::Transport;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let l3 = test_l3();
            // Two peers with the same petname "host1" but different addresses
            let (ka, v6a, v4a) = keyed(1);
            let (kb, v6b, v4b) = keyed(2);
            let ta: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            let tb: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            // Both registered under same name, different pids
            l3.add_peer("pidA", "host1", v6a, Some(v4a), Some(ka), ta).await;
            l3.add_peer("pidB", "host1", v6b, Some(v4b), Some(kb), tb).await;
            // Both addresses are routable
            assert!(l3.has_route(v6a).await);
            assert!(l3.has_route(v6b).await);
            assert!(l3.has_route(v4a).await);
            assert!(l3.has_route(v4b).await);
            // A name two devices answer to resolves to neither.
            assert_eq!(l3.addr_of("host1").await, None);
        });
    }

    #[test]
    fn magicdns_case_insensitive_collision() {
        // "Host1" and "host1" should collide after sanitization
        use super::Transport;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let l3 = test_l3();
            let v6a: IpAddr = "fdf1:1af7:c30d::aa".parse().unwrap();
            let v6b: IpAddr = "fdf1:1af7:c30d::bb".parse().unwrap();
            let ta: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            let tb: std::sync::Arc<dyn Transport> = std::sync::Arc::new(DgramTransport);
            // Different case names
            l3.add_peer("pidA", "Host1", v6a, None, None, ta).await;
            l3.add_peer("pidB", "host1", v6b, None, None, tb).await;
            // Both are routable
            assert!(l3.has_route(v6a).await);
            assert!(l3.has_route(v6b).await);
            // Names differing only in case are one DNS name: two devices
            // answering to it means neither resolves.
            assert_eq!(l3.addr_of("HOST1").await, None);
        });
    }

    #[tokio::test]
    async fn l3_start_with_ipv4() {
        use super::*;
        // The library test generates its own identity: no config dir, no host
        // key file, no process-global env. The CLI passes its loaded identity
        // through `start_with`.
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let identity = Identity::from_pkcs8(doc.as_ref()).unwrap();
        let expected_v4 = identity.addr_v4();
        let cidr = format!("{}/128", identity.addr());
        let l3 = L3::start(&cidr, 1280, Some(identity), L3Mode::Userspace).await.unwrap();
        assert!(l3.is_userspace(), "should be userspace mode");
        assert_eq!(l3.my_addr_v4(), Some(expected_v4), "v4 address from identity");
        let ns = l3.netstack.as_ref().unwrap();
        assert!(ns.is_dual_stack(), "netstack should be dual-stack with v4 CIDR");
    }
}

#[cfg(test)]
mod peerlink_tests {
    use super::*;
    use crate::mesh::MeshTunnel;
    use bytes::Bytes;
    use std::any::Any;
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    /// A datagram-only in-process link. It carries bare IP packets and nothing
    /// else, exactly the surface L3 needs, so the test exercises the real
    /// netstack dial/bind path rather than a mock of it.
    struct TestLink {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    impl TestLink {
        fn pair() -> (Arc<TestLink>, Arc<TestLink>) {
            let (a_tx, a_rx) = mpsc::unbounded_channel();
            let (b_tx, b_rx) = mpsc::unbounded_channel();
            (
                Arc::new(TestLink { tx: b_tx, rx: tokio::sync::Mutex::new(a_rx) }),
                Arc::new(TestLink { tx: a_tx, rx: tokio::sync::Mutex::new(b_rx) }),
            )
        }
    }

    #[async_trait::async_trait]
    impl Transport for TestLink {
        async fn send_control(&self, _msg: &serde_json::Value) -> Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1200
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn supports_datagrams(&self) -> bool {
            true
        }
        fn send_datagram(&self, packet: &[u8]) -> Result<()> {
            self.tx.send(packet.to_vec()).map_err(|_| anyhow!("test link closed"))
        }
        async fn recv_datagram(&self) -> Result<Bytes> {
            let mut rx = self.rx.lock().await;
            rx.recv().await.map(Bytes::from).ok_or_else(|| anyhow!("test link closed"))
        }
    }

    fn identity() -> Identity {
        identity_and_key().0
    }

    fn identity_and_key() -> (Identity, ring::signature::Ed25519KeyPair) {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        (
            Identity::from_pkcs8(doc.as_ref()).unwrap(),
            ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
        )
    }

    /// B's access store: B enrolled by owner proof, A paired by B, and port
    /// `port` published by B with a connect grant to A. Nothing else.
    fn store_sharing(b: &Identity, b_kp: &ring::signature::Ed25519KeyPair, a: [u8; 32], port: u16) -> tunlion_objects::Store {
        use ring::signature::KeyPair;
        use tunlion_objects::{
            owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, PublicKey, Signed,
            Store, Target,
        };
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        use tunlion_owner_proof::OwnerVerifier;
        let v = OwnerVerifier::tunlion();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let me = b.pubkey();
        assert_eq!(b_kp.public_key().as_ref(), &me[..]);
        let mut store = Store::new(owner_fingerprint(&sk.public_key()));
        let owner = |obj: Object| Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec()).encode();
        let here = |obj: Object| Signed::sign(obj, PublicKey::ed25519(me), |m| b_kp.sign(m).as_ref().to_vec()).encode();
        let cred = Credential { kind: CredKind::Phrase, key: sk.public_key(), label: "paper".into(), held_on: None };
        let pair = here(Object::Pair { subject: a, until: None, introduced_by: None });
        let pair_hash = Signed::decode(&pair).unwrap().hash();
        for o in [
            owner(Object::Genesis { cred }),
            owner(Object::Mesh { window: 3600, until: None }),
            owner(Object::Enrol { device: me, until: None, name: None }),
            pair,
            here(Object::Publish { service: "web".into(), port, at: None }),
            here(Object::Grant(Grant { accounts: None,
                intro: Some(pair_hash),
                from: Grantee::Device(a),
                verb: GrantVerb::Connect,
                target: Target::Service(me, "web".into()),
                until: None,
            })),
        ] {
            store.insert(&o, &v).unwrap();
        }
        store
    }

    /// The capture hook: a port the daemon serves itself on its overlay
    /// address takes the peers' connections IN FRONT of the host's listener
    /// on the same port (here B's own stack stands in for an sshd on
    /// 0.0.0.0:22), whatever the engine says about that port (A holds no grant
    /// for 22 on B); the server learns who it is from the source address.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_captured_port_reaches_the_daemons_server_in_front_of_the_host() {
        let a_id = identity();
        let (b_id, b_kp) = identity_and_key();
        let (a_addr, b_addr) = (a_id.addr(), b_id.addr());
        let (a_key, b_key) = (a_id.pubkey(), b_id.pubkey());
        let b_store = Arc::new(store_sharing(&b_id, &b_kp, a_key, 19110));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let a = L3::start(&format!("{a_addr}/128"), 1280, Some(a_id), L3Mode::Userspace).await.unwrap();
        let b = L3::start_with(
            &format!("{b_addr}/128"),
            1280,
            Some(b_id),
            L3Mode::Userspace,
            L3Options {
                access: Arc::new(move || HostAccess {
                    self_key: Some(b_key),
                    store: Some(b_store.clone()),
                    local: crate::access_store::LocalState { last_heard: now, ..Default::default() },
                    now_utc: now,
                }),
                ..L3Options::default()
            },
        )
        .await
        .unwrap();
        let (ab, ba) = TestLink::pair();
        a.add_peer("pid-b", "bob", IpAddr::V6(b_addr), None, Some(b_key), ab).await;
        b.add_peer("pid-a", "alice", IpAddr::V6(a_addr), None, Some(a_key), ba).await;
        a.note_link_verdicts(vec![("pid-b".into(), Liveness::Up { rtt_ms: 1 })]);
        b.note_link_verdicts(vec![("pid-a".into(), Liveness::Up { rtt_ms: 1 })]);

        let dial = |l3: Arc<L3>| async move { tokio::time::timeout(std::time::Duration::from_secs(10), l3.dial(b_addr, 22)).await };
        let host = b.bind(22).await.expect("the host's own listener on 22");
        let host_took = tokio::spawn(async move { host.accept().await.is_ok() });
        let captured = b.capture_listen(22).await.expect("capture 22");
        assert!(b.capture_listen(22).await.is_err(), "one server per port");
        let server = tokio::spawn(async move {
            let (mut stream, src) = captured.accept().await.expect("accept");
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(b"served").await.unwrap();
            let _ = stream.shutdown().await;
            (buf, src)
        });
        let mut conn = dial(a.clone()).await.expect("dial completes").expect("captured port reached");
        conn.write_all(b"hello").await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(10), conn.read_to_end(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply, b"served");
        let (got, src) = server.await.unwrap();
        assert_eq!(&got, b"hello");
        assert_eq!(b.device_at(src), Some((a_key, "alice".to_string())), "the server knows who by the source address");
        assert!(!host_took.is_finished(), "the host's listener never saw it");
        host_took.abort();
    }

    /// Named services end to end: B shares `web` with A and `admin` with
    /// nobody. A resolves `web` to B by the one name rule, connects to port
    /// 80 with no port given, and reaches B's service; `admin` is refused in
    /// one sentence, and a name B does not share is answered, never hung.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_service_is_reached_by_name_with_the_port_implied() {
        use ring::signature::KeyPair;
        use tunlion_objects::{Object, PublicKey, Signed};
        let a_id = identity();
        let (b_id, b_kp) = identity_and_key();
        let (a_addr, b_addr) = (a_id.addr(), b_id.addr());
        let (a_key, b_key) = (a_id.pubkey(), b_id.pubkey());
        assert_eq!(b_kp.public_key().as_ref(), &b_key[..]);
        // One mesh: A and B both enrolled; B shares `web` with A.
        let sign_b = |obj: tunlion_objects::Object| {
            tunlion_objects::Signed::sign(obj, tunlion_objects::PublicKey::ed25519(b_key), |m| b_kp.sign(m).as_ref().to_vec()).encode()
        };
        let held_grant = sign_b(tunlion_objects::Object::Grant(tunlion_objects::Grant {
            accounts: None,
            intro: None,
            from: tunlion_objects::Grantee::Device(a_key),
            verb: tunlion_objects::GrantVerb::Connect,
            target: tunlion_objects::Target::Service(b_key, "held".into()),
            until: None,
        }));
        let held_name = tunlion_objects::Signed::decode(&held_grant).unwrap().hash();
        let brief_until = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 40;
        let store = {
            use tunlion_objects::{owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Store, Target};
            use tunlion_owner_proof::phrase::RecoveryPhrase;
            let v = tunlion_owner_proof::OwnerVerifier::tunlion();
            let phrase = RecoveryPhrase::generate().unwrap();
            let sk = phrase.signing_key();
            let mut store = Store::new(owner_fingerprint(&sk.public_key()));
            let owner = |obj: Object| Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec()).encode();
            let here = |obj: Object| Signed::sign(obj, PublicKey::ed25519(b_key), |m| b_kp.sign(m).as_ref().to_vec()).encode();
            let cred = Credential { kind: CredKind::Phrase, key: sk.public_key(), label: "paper".into(), held_on: None };
            for o in [
                owner(Object::Genesis { cred }),
                owner(Object::Mesh { window: 3600, until: None }),
                owner(Object::Enrol { device: b_key, until: None, name: Some("bob".into()) }),
                owner(Object::Enrol { device: a_key, until: None, name: Some("alice".into()) }),
                here(Object::Publish { service: "web".into(), port: 19120, at: Some(1) }),
                here(Object::Publish { service: "admin".into(), port: 19121, at: Some(1) }),
                // Granted for a few seconds only: a live connection ends then.
                here(Object::Publish { service: "brief".into(), port: 19122, at: Some(1) }),
                // Granted, but with no local half (no `expose` binding).
                here(Object::Publish { service: "orphan".into(), port: 19123, at: Some(1) }),
                // Granted until the grant's signer revokes it mid-stream.
                here(Object::Publish { service: "held".into(), port: 19124, at: Some(1) }),
                held_grant.clone(),
                here(Object::Grant(Grant {
                    accounts: None,
                    intro: None,
                    from: Grantee::Device(a_key),
                    verb: GrantVerb::Connect,
                    target: Target::Service(b_key, "web".into()),
                    until: None,
                })),
                here(Object::Grant(Grant {
                    accounts: None,
                    intro: None,
                    from: Grantee::Device(a_key),
                    verb: GrantVerb::Connect,
                    target: Target::Service(b_key, "brief".into()),
                    until: Some(brief_until),
                })),
                here(Object::Grant(Grant {
                    accounts: None,
                    intro: None,
                    from: Grantee::Device(a_key),
                    verb: GrantVerb::Connect,
                    target: Target::Service(b_key, "orphan".into()),
                    until: None,
                })),
            ] {
                store.insert(&o, &v).unwrap();
            }
            store
        };
        // The store each side reads, swapped whole when a change lands (as
        // the daemon's reader is).
        let live = Arc::new(std::sync::Mutex::new(Arc::new(store)));
        let store = live.lock().unwrap().clone();
        let access = |me: [u8; 32], live: Arc<std::sync::Mutex<Arc<tunlion_objects::Store>>>| -> Arc<dyn Fn() -> HostAccess + Send + Sync> {
            // The access inputs read the clock each time, as the daemon's do.
            Arc::new(move || {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                HostAccess {
                    self_key: Some(me),
                    store: Some(live.lock().unwrap().clone()),
                    local: crate::access_store::LocalState { last_heard: now, ..Default::default() },
                    now_utc: now,
                }
            })
        };
        let opts = |a| L3Options { access: a, ..L3Options::default() };
        let a = L3::start_with(&format!("{a_addr}/128"), 1280, Some(a_id), L3Mode::Userspace, opts(access(a_key, live.clone())))
            .await
            .unwrap();
        let b = L3::start_with(&format!("{b_addr}/128"), 1280, Some(b_id), L3Mode::Userspace, opts(access(b_key, live.clone())))
            .await
            .unwrap();
        let (ab, ba) = TestLink::pair();
        a.add_peer("pid-b", "bob", IpAddr::V6(b_addr), None, Some(b_key), ab).await;
        b.add_peer("pid-a", "alice", IpAddr::V6(a_addr), None, Some(a_key), ba).await;
        a.note_link_verdicts(vec![("pid-b".into(), Liveness::Up { rtt_ms: 1 })]);
        b.note_link_verdicts(vec![("pid-a".into(), Liveness::Up { rtt_ms: 1 })]);

        // B's services, served on this host where `expose` would put them.
        let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_at = web.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = web.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
                });
            }
        });
        // `brief`: a stream that stays open until the door ends it.
        let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_at = slow.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = slow.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\npart1").await;
                    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                });
            }
        });
        let failed = b
            .start_service_door(Arc::new(move |port| match port {
                19120 => Some(web_at.to_string()),
                19122 | 19124 => Some(slow_at.to_string()),
                _ => None,
            }))
            .await;
        assert!(failed.is_empty(), "the door serves 80 and 443: {failed:?}");
        a.refresh_access().await;
        b.refresh_access().await;
        a.refresh_names().await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while a.addr_of("web.bob").await.is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(a.addr_of("web.bob").await, Some(b_addr), "the service name means its device: {:?}", a.zone());

        let ask = |host: String| {
            let a = a.clone();
            async move {
                let mut c = tokio::time::timeout(std::time::Duration::from_secs(10), a.dial(b_addr, 80))
                    .await
                    .expect("dial completes")
                    .expect("port 80 is reached");
                c.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).await.unwrap();
                let mut reply = Vec::new();
                tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut reply))
                    .await
                    .expect("answered, never hung")
                    .unwrap();
                String::from_utf8_lossy(&reply).to_string()
            }
        };
        let label = crate::access_store::mesh_label_of(&store).unwrap();
        let got = ask(format!("web.{label}")).await;
        assert!(got.starts_with("HTTP/1.1 200 OK") && got.ends_with("hello"), "{got}");
        let got = ask("web".into()).await;
        assert!(got.ends_with("hello"), "bare name: {got}");
        let got = ask("admin".into()).await;
        assert!(got.starts_with("HTTP/1.1 403") && got.ends_with("Admin refused: no grant allows it.\n"), "{got}");
        let got = ask("plex".into()).await;
        assert!(got.starts_with("HTTP/1.1 404") && got.ends_with("plex is not a service this device shares with you. You can use: brief, held, orphan, web.\n"), "{got}");
        // A port with no local half is never forwarded (not 127.0.0.1:<port>).
        let got = ask("orphan".into()).await;
        assert!(got.starts_with("HTTP/1.1 502") && got.ends_with("orphan is not shared here.\n"), "{got}");
        // A live connection under a grant that ends is ended at that end.
        let mut c = a.dial(b_addr, 80).await.expect("port 80 is reached");
        c.write_all(b"GET / HTTP/1.1\r\nHost: brief\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        while !String::from_utf8_lossy(&got).contains("part1") {
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), c.read(&mut chunk)).await.expect("the stream started").unwrap();
            assert!(n > 0, "the stream ended before its grant did");
            got.extend_from_slice(&chunk[..n]);
        }
        let left = brief_until.saturating_sub(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(left + 10), c.read_to_end(&mut rest))
            .await
            .expect("the door ended the stream when its grant ended")
            .ok();
        let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert!(after >= brief_until, "ended only at the grant's end ({after} < {brief_until})");
            // A revoke by the grant's signer, applied as every store change is
        // (`refresh_access`), ends a live connection: within 8 s.
        let mut c = a.dial(b_addr, 80).await.expect("port 80 is reached");
        c.write_all(b"GET / HTTP/1.1\r\nHost: held\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains("part1") {
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), c.read(&mut chunk)).await.expect("the stream started").unwrap();
            assert!(n > 0, "the stream ended before the revoke");
            got.extend_from_slice(&chunk[..n]);
        }
        {
            let v = tunlion_owner_proof::OwnerVerifier::tunlion();
            let mut next = (**live.lock().unwrap()).clone();
            next.insert(&sign_b(tunlion_objects::Object::Revoke { grant: held_name }), &v).unwrap();
            *live.lock().unwrap() = Arc::new(next);
        }
        b.refresh_access().await;
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(8), c.read_to_end(&mut rest))
            .await
            .expect("a revoke applied with refresh_access ends the live door connection within 8 s")
            .ok();
}

    /// The acceptance path for a zero-privilege node: two userspace L3 endpoints
    /// (no TUN), a real smoltcp listener bound on B's overlay address, and a
    /// verified-peer dial from A through PeerLink. The service answers 401, the
    /// same shape as the xats adapter's check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn userspace_bind_and_verified_peer_dial_without_a_tun() {
        let a_id = identity();
        let (b_id, b_kp) = identity_and_key();
        let a_addr = a_id.addr();
        let b_addr = b_id.addr();
        let (a_key, b_key) = (a_id.pubkey(), b_id.pubkey());
        let b_store = Arc::new(store_sharing(&b_id, &b_kp, a_key, 19110));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let a = L3::start(
            &format!("{a_addr}/128"),
            1280,
            Some(a_id),
            L3Mode::Userspace,
        )
        .await
        .expect("A userspace L3 starts with no TUN");
        // B shares 19110 with A in its access store; 19111 is bound but not shared.
        let b = L3::start_with(
            &format!("{b_addr}/128"),
            1280,
            Some(b_id),
            L3Mode::Userspace,
            L3Options {
                access: Arc::new(move || HostAccess {
                    self_key: Some(b_key),
                    store: Some(b_store.clone()),
                    local: crate::access_store::LocalState { last_heard: now, ..Default::default() },
                    now_utc: now,
                }),
                ..L3Options::default()
            },
        )
        .await
        .expect("B userspace L3 starts with no TUN");
        assert!(a.is_userspace() && b.is_userspace());

        let (ab, ba) = TestLink::pair();
        a.add_peer("pid-b", "bob", IpAddr::V6(b_addr), None, Some(b_key), ab).await;
        b.add_peer("pid-a", "alice", IpAddr::V6(a_addr), None, Some(a_key), ba).await;
        // The links answer heartbeats (the receive loop says so every pass).
        a.note_link_verdicts(vec![("pid-b".into(), Liveness::Up { rtt_ms: 1 })]);
        b.note_link_verdicts(vec![("pid-a".into(), Liveness::Up { rtt_ms: 1 })]);

        // A real listener on B's overlay address, accepting exactly one request
        // and answering 401 Unauthorized.
        let listener = b.bind(19110).await.expect("bind on the overlay");
        let server = tokio::spawn(async move {
            let (mut stream, src) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
            src
        });

        let tunnel: Arc<dyn MeshTunnel> = a.clone();
        let peer = PeerLink::new(tunnel);
        // Unknown name: refuse rather than guess.
        let bad = peer.open_overlay("nobody", 19110).await.err().expect("unknown peer refused");
        assert!(bad.contains("no verified overlay peer"), "{bad}");

        let mut conn = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            peer.open_overlay("bob", 19110),
        )
        .await
        .expect("dial completes")
        .expect("verified peer dial");
        conn.write_all(b"GET / HTTP/1.1\r\nHost: bob\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(10), conn.read_to_end(&mut response))
            .await
            .expect("response arrives")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&response).starts_with("HTTP/1.1 401"),
            "got {:?}",
            String::from_utf8_lossy(&response)
        );
        let src = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server task")
            .unwrap();
        assert_eq!(src, IpAddr::V6(a_addr), "B saw A's verified overlay source");
        assert!(b.is_verified_peer(src).await);

        // The denied arm: a listener B did not share is not reachable, and the
        // gate says why.
        let hidden = b.bind(19111).await.expect("bind a second port");
        let accepted = tokio::spawn(async move { hidden.accept().await.is_ok() });
        let dialed = tokio::time::timeout(std::time::Duration::from_secs(3), peer.open_overlay("bob", 19111)).await;
        assert!(!matches!(dialed, Ok(Ok(_))), "an unshared port must not connect");
        assert!(!accepted.is_finished(), "nothing reached the unshared listener");
        accepted.abort();
        assert!(b.gate.report()["drops"]["alice"]["port"].as_u64().unwrap_or(0) > 0, "{}", b.gate.report());
    }

    /// The kernel path must either work or fail with a real reason; it must
    /// never silently pretend it is up. CI without /dev/net/tun or CAP_NET_ADMIN
    /// takes the Err arm.
    #[tokio::test]
    async fn kernel_start_is_either_live_or_a_named_failure() {
        let id = identity();
        match L3::start(
            &format!("{}/128", id.addr()),
            1280,
            Some(id),
            L3Mode::Kernel,
        )
        .await
        {
            Ok(l3) => assert!(!l3.is_userspace(), "Kernel mode must not report userspace"),
            Err(e) => {
                let msg = e.to_string();
                assert!(!msg.is_empty(), "a kernel failure must say why");
            }
        }
    }

    /// A published port listens on BOTH overlay addresses. Mesh DNS answers a
    /// device name with its v4 and its v6 address, so a port on the v6 one
    /// alone was refused by name. Anything off the overlay is refused.
    #[tokio::test]
    async fn the_bind_set_is_both_overlay_addresses_and_nothing_else() {
        let id = identity();
        let (v6, v4) = (id.addr(), id.addr_v4());
        let l3 = L3::start(&format!("{v6}/128"), 1280, Some(id), L3Mode::Userspace).await.expect("userspace L3");
        assert_eq!(l3.listen_addrs(), vec![IpAddr::V6(v6), IpAddr::V4(v4)]);
        let tunnel: Arc<dyn MeshTunnel> = l3.clone();
        assert_eq!(tunnel.listen_addrs(), l3.listen_addrs(), "the trait reads the same set");
        for addr in l3.listen_addrs() {
            tunnel.bind_on(addr, 19120).await.unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        }
        for off in ["127.0.0.1", "::1", "0.0.0.0", "::", "192.168.1.5"] {
            let err = tunnel.bind_on(off.parse().unwrap(), 19121).await.err().expect("refused");
            assert!(err.contains("not an overlay address"), "{off}: {err}");
        }
    }

    /// The same on a real kernel TUN: a TCP client on this host reaches the
    /// port at the v4 overlay address and at the v6 one. Needs root and
    /// /dev/net/tun, so it is opt-in (TUNLION_KERNEL_RIG=1); CI runs it under
    /// sudo with `--exact`.
    #[tokio::test]
    #[ignore = "needs root + /dev/net/tun + TUNLION_KERNEL_RIG=1"]
    async fn a_published_port_answers_on_both_families_on_a_real_kernel() {
        if std::env::var("TUNLION_KERNEL_RIG").as_deref() != Ok("1") {
            return;
        }
        let id = identity();
        let (v6, v4) = (id.addr(), id.addr_v4());
        let l3 = L3::start(&format!("{v6}/128"), 1280, Some(id), L3Mode::Kernel).await.expect("kernel L3 starts");
        assert!(!l3.is_userspace());
        assert_eq!(native_v4_problem(), None, "the v4 overlay address is installed");
        let addrs = l3.listen_addrs();
        assert_eq!(addrs, vec![IpAddr::V6(v6), IpAddr::V4(v4)]);
        let port = 19130;
        for addr in addrs {
            // A fresh v6 address can be tentative for a moment (DAD).
            let mut tries = 0;
            let listener = loop {
                match l3.bind_on(addr, port).await {
                    Ok(l) => break l,
                    Err(e) if tries < 50 => {
                        tries += 1;
                        let _ = e;
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    Err(e) => panic!("bind {addr}: {e:#}"),
                }
            };
            let accept = tokio::spawn(async move { listener.accept().await.map(|(_, src)| src).map_err(|e| e.to_string()) });
            let mut c = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::TcpStream::connect(std::net::SocketAddr::new(addr, port)),
            )
            .await
            .unwrap_or_else(|_| panic!("connect to {addr}:{port} timed out"))
            .unwrap_or_else(|e| panic!("connect to {addr}:{port}: {e}"));
            c.write_all(b"x").await.unwrap();
            let src = tokio::time::timeout(std::time::Duration::from_secs(5), accept)
                .await
                .expect("accept")
                .unwrap()
                .expect("accepted");
            assert_eq!(src.is_ipv4(), addr.is_ipv4(), "{addr}: accepted from {src}");
            println!("published port answered on {addr}:{port}");
        }
    }
}
