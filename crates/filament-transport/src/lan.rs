//! Adapter for local discovery (`docs/protocol/local-discovery.md`).
//!
//! The protocol itself is `tunlion-lan`, a sans-IO core with no sockets and no
//! runtime. This module is the thin tokio adapter the CLI daemon and the
//! one-shot commands use: it enumerates interfaces by capability, owns the
//! discovery and mDNS sockets, runs the core's engine, binds the QUIC listener
//! that authenticates a connection against every held secret (spec section
//! 10), dials remembered and discovered addresses, and persists the
//! remembered-address records.
//!
//! What it reports goes back to the caller's loop as `Ev::Lan`, so the loop
//! decides what to do with a found peer or a new link, exactly as it does for
//! the signaled direct path.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use quinn::{Endpoint, RecvStream, SendStream};
use serde_json::{json, Value};
use tokio::sync::mpsc::{Sender, UnboundedSender};
use tokio::task::JoinHandle;

use tunlion_lan::engine::{Action, Channel, Engine, Known};
use tunlion_lan::iface::{self, Addr, Class, Flags, Interface, Membership};
use tunlion_lan::record::{Hello, HelloAddr, Record};
use tunlion_lan::wire;

use crate::direct;
use crate::net::{AttemptId, Ev};

/// The shown and compared route word for a link made by local discovery.
pub const ROUTE_LAN: &str = "lan";
/// How long a dial of remembered/discovered addresses may take.
pub const DIAL_BUDGET: Duration = Duration::from_secs(4);
/// Delay between successive addresses of one dial.
pub const DIAL_STAGGER: Duration = Duration::from_millis(250);
/// While the server is reachable, signaling gets this long after start to
/// link a device before local discovery dials it (no duplicate links).
pub const ONLINE_GRACE: Duration = Duration::from_secs(8);

/// May local discovery dial now? Always when the server is unreachable;
/// beside a working server only after the grace, so the signaled link (when
/// it forms) is the one kept and the two never race into duplicates.
pub fn may_dial(offline: bool, since_start: Duration) -> bool {
    offline || since_start >= ONLINE_GRACE
}
const ACCEPT_AUTH_BUDGET: Duration = Duration::from_secs(10);
const MAX_INFLIGHT_ACCEPTS: usize = 32;

/// A secret a LAN link may authenticate with.
#[derive(Clone)]
pub struct LanKey {
    pub name: String,
    pub secret: String,
    /// The fleet rendezvous secret: the link proves fleet membership only.
    pub fleet: bool,
}

/// What the adapter reports to the loop.
pub enum LanEvent {
    /// An authenticated link is up. `pid` is a fresh local id for it. The
    /// transport is not reading yet: the loop records the link, then
    /// `announce`s it, so no frame from the peer can be handled before the
    /// link exists (a file-offer arriving first was dropped).
    Linked { pid: String, name: String, secret: String, fleet: bool, attempt: AttemptId, transport: direct::UnreadTransport, remote: SocketAddr, dialer: bool },
    /// A recognized peer announced itself at `addr` (its listener).
    Found { name: String, addr: SocketAddr },
    /// A pairing code is on screen on a device at `addr` (spec section 7).
    PairingNearby { addr: SocketAddr, label: String },
}

/// A bounded pairing announcement delivered on its own channel, never on the
/// generic unbounded `Ev` queue. A paused consumer drops notices instead of
/// growing memory.
#[derive(Clone, Debug)]
pub struct PairingNotice {
    pub addr: SocketAddr,
    pub label: String,
}

/// A pairing-carrier connection, handed to the one-shot pair command. The
/// adapter does not run the ceremony: the command owns the state, consent and
/// persistence.
pub struct PairLink {
    pub conn: quinn::Connection,
    pub send: SendStream,
    pub recv: RecvStream,
    pub keying_material: [u8; 32],
    pub remote: SocketAddr,
    pub dialer: bool,
}

impl std::fmt::Debug for PairLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairLink({}, dialer={})", self.remote, self.dialer)
    }
}

/// Cooperative stop for every task a `LanService` started. `shutdown` joins
/// them, so success, expiry and cancellation leave no listener or ticker behind.
#[derive(Clone)]
pub struct Shutdown {
    tx: tokio::sync::watch::Sender<bool>,
    rx: tokio::sync::watch::Receiver<bool>,
}

impl Shutdown {
    fn new() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self { tx, rx }
    }
    pub fn stop(&self) {
        let _ = self.tx.send(true);
    }
    pub fn is_stopped(&self) -> bool {
        *self.rx.borrow()
    }
    async fn wait(&self) {
        let mut rx = self.rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Test-only interleaving points for the accept/registration/shutdown race.
/// Installed per listener port so concurrently running tests cannot cross.
#[cfg(test)]
mod accept_seam {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::sync::Notify;

    pub struct Seam {
        pub port: u16,
        pub after_spawn: Notify,
        pub release_register: Notify,
        pub parent_done: Notify,
        pub child_started: Notify,
        pub child_gate: Notify,
        pub shutdown_snapshot: Notify,
        pub release_shutdown: Notify,
        pub shutdown_seam_used: AtomicBool,
        pub registered: AtomicUsize,
        pub stopped_at_register: AtomicUsize,
        pub child_drops: AtomicUsize,
    }

    impl Seam {
        fn new(port: u16) -> Seam {
            Seam {
                port,
                after_spawn: Notify::new(),
                release_register: Notify::new(),
                parent_done: Notify::new(),
                child_started: Notify::new(),
                child_gate: Notify::new(),
                shutdown_snapshot: Notify::new(),
                release_shutdown: Notify::new(),
                shutdown_seam_used: AtomicBool::new(false),
                registered: AtomicUsize::new(0),
                stopped_at_register: AtomicUsize::new(0),
                child_drops: AtomicUsize::new(0),
            }
        }
    }

    pub struct ChildDrop(pub Arc<Seam>);

    impl Drop for ChildDrop {
        fn drop(&mut self) {
            self.0.child_drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    static SEAMS: Mutex<Vec<Arc<Seam>>> = Mutex::new(Vec::new());

    pub fn install(port: u16) -> Arc<Seam> {
        let s = Arc::new(Seam::new(port));
        SEAMS.lock().unwrap().push(s.clone());
        s
    }

    pub fn find(port: u16) -> Option<Arc<Seam>> {
        SEAMS.lock().unwrap().iter().find(|s| s.port == port).cloned()
    }

    pub fn remove(port: u16) {
        SEAMS.lock().unwrap().retain(|s| s.port != port);
    }
}

impl std::fmt::Debug for LanEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret.
        match self {
            LanEvent::Linked { pid, name, remote, dialer, fleet, .. } => write!(f, "Linked({pid}, {name}, {remote}, dialer={dialer}, fleet={fleet})"),
            LanEvent::Found { name, addr } => write!(f, "Found({name}, {addr})"),
            LanEvent::PairingNearby { addr, label } => write!(f, "PairingNearby({addr}, {label})"),
        }
    }
}

fn fresh_pid() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom_fill(&mut b);
    format!("lan-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn getrandom_fill(b: &mut [u8]) -> Result<()> {
    // ring is already in the graph through rustls/quinn.
    use rustls::crypto::ring::default_provider;
    default_provider().secure_random.fill(b).map_err(|_| anyhow!("no secure random"))
}

fn rng(b: &mut [u8]) {
    if getrandom_fill(b).is_err() {
        // Not reachable on supported platforms; a zero nonce is still only a
        // hint and cannot admit anything.
        b.fill(0);
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

// ------------------------------------------------------------- the store --

/// `<config>/lan.key` (this device's presence key) and `<config>/lan-peers.json`
/// (device name -> remembered record).
#[derive(Clone)]
pub struct LanStore {
    dir: PathBuf,
    /// The user's interface membership setting, for [`iface::lan_candidate`].
    user: Membership,
    /// This host's interfaces, read at each load and save.
    local: fn() -> Vec<Interface>,
}

/// Every read-modify-write of a store file in this process holds this. The
/// writers are not serialized otherwise (the store lane learns, the upkeep
/// task records paths, dial tasks mark addresses), and an unlocked
/// load-modify-save loses one of two concurrent updates: exactly the
/// addresses a reconnect with no server dials.
static STORE_WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn store_lock() -> std::sync::MutexGuard<'static, ()> {
    STORE_WRITES.lock().unwrap_or_else(|e| e.into_inner())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    // A temporary name of its own per write: two writers sharing one `.tmp`
    // renamed each other's file away ("No such file or directory").
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.{n}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

impl LanStore {
    pub fn new(dir: &Path) -> LanStore {
        LanStore { dir: dir.to_path_buf(), user: Membership::default(), local: interfaces }
    }

    /// The same store, judging addresses with the user's membership setting.
    pub fn with_membership(mut self, user: Membership) -> LanStore {
        self.user = user;
        self
    }

    /// Keep only local-network candidates: a peer's address is judged on the
    /// interface of ours it is on-link through ([`candidate_from_here`]). An
    /// address remembered before this rule, or from a peer that still offers
    /// it, is dropped here, so it is never dialed and never written back.
    fn purge(&self, m: &mut BTreeMap<String, Record>) {
        let ifs = (self.local)();
        for r in m.values_mut() {
            r.retain_candidates(|ip| candidate_from_here(&ifs, ip, &self.user));
        }
    }

    pub fn presence_key(&self) -> Result<[u8; 32]> {
        let _w = store_lock();
        let p = self.dir.join("lan.key");
        if let Ok(s) = std::fs::read_to_string(&p) {
            if let Ok(b) = hex_decode(s.trim()) {
                if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
                    return Ok(k);
                }
            }
        }
        let mut k = [0u8; 32];
        getrandom_fill(&mut k)?;
        secret_write::create_private_dir_all(&self.dir).ok();
        write_private(&p, hex_encode(&k).as_bytes())?;
        Ok(k)
    }

    /// The listener port this device bound last, kept so a restart binds it
    /// again (`listen_ports`). None when never recorded or unreadable.
    pub fn last_port(&self) -> Option<u16> {
        std::fs::read_to_string(self.dir.join("lan-port")).ok()?.trim().parse().ok().filter(|p| *p != 0)
    }

    pub fn save_port(&self, port: u16) {
        let _w = store_lock();
        if port != 0 && self.last_port() != Some(port) {
            secret_write::create_private_dir_all(&self.dir).ok();
            let _ = write_private(&self.dir.join("lan-port"), port.to_string().as_bytes());
        }
    }

    fn peers_path(&self) -> PathBuf {
        self.dir.join("lan-peers.json")
    }

    pub fn load(&self) -> BTreeMap<String, Record> {
        let Ok(s) = std::fs::read_to_string(self.peers_path()) else { return BTreeMap::new() };
        let Ok(v) = serde_json::from_str::<Value>(&s) else { return BTreeMap::new() };
        let mut m: BTreeMap<String, Record> = v
            .as_object()
            .map(|o| o.iter().filter_map(|(k, r)| Record::from_json(r).map(|r| (k.to_ascii_lowercase(), r))).collect())
            .unwrap_or_default();
        self.purge(&mut m);
        m
    }

    fn save(&self, m: &BTreeMap<String, Record>) -> Result<()> {
        let mut m = m.clone();
        self.purge(&mut m);
        let v: serde_json::Map<String, Value> = m.iter().map(|(k, r)| (k.clone(), r.to_json())).collect();
        secret_write::create_private_dir_all(&self.dir).ok();
        write_private(&self.peers_path(), serde_json::to_string_pretty(&Value::Object(v))?.as_bytes())
    }

    fn update(&self, name: &str, f: impl FnOnce(&mut Record)) {
        let _w = store_lock();
        let mut m = self.load();
        f(m.entry(name.to_ascii_lowercase()).or_default());
        if let Err(e) = self.save(&m) {
            crate::hooks::debug(&format!("lan: could not save remembered addresses: {e:#}"));
        }
    }

    pub fn learn(&self, name: &str, h: &Hello) {
        self.update(name, |r| r.learn(h, unix_now()));
    }

    /// A direct link to `name` is working with its far end at `ip`: keep it
    /// as the path to re-dial when the server is unreachable. Only for a
    /// device whose hello was learned (a paired device with a listener
    /// port), and written only when it changed (`Record::learn_path`).
    pub fn learn_path(&self, name: &str, ip: IpAddr) {
        let _w = store_lock();
        let mut m = self.load();
        let Some(r) = m.get_mut(&name.to_ascii_lowercase()) else { return };
        if r.port == 0 || !r.learn_path(ip, unix_now()) {
            return;
        }
        if let Err(e) = self.save(&m) {
            crate::hooks::debug(&format!("lan: could not save the path to {name}: {e:#}"));
        }
    }

    pub fn mark_ok(&self, name: &str, addr: SocketAddr) {
        self.update(name, |r| r.mark_ok(canonical(addr), unix_now()));
    }

    /// Forget a device (unpair). Its record and key go with it.
    pub fn forget(&self, name: &str) {
        let _w = store_lock();
        let mut m = self.load();
        if m.remove(&name.to_ascii_lowercase()).is_some() {
            let _ = self.save(&m);
        }
    }

    pub fn dial_order(&self, name: &str) -> Vec<SocketAddr> {
        self.load().get(&name.to_ascii_lowercase()).map(|r| r.dial_order()).unwrap_or_default()
    }

    pub fn known(&self) -> Vec<Known> {
        self.load()
            .into_iter()
            .filter_map(|(name, r)| r.presence_key.map(|presence_key| Known { name, presence_key }))
            .collect()
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(anyhow!("odd hex"));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("{e}"))).collect()
}

// --------------------------------------------------------- interfaces --

/// User opt-out: interface names or CIDRs from `network.lan-skip`.
#[derive(Clone, Default)]
pub struct Skip(pub Vec<String>);

impl Skip {
    pub fn matches(&self, i: &Interface) -> bool {
        self.0.iter().any(|item| {
            let item = item.trim();
            if item.is_empty() {
                return false;
            }
            if item.eq_ignore_ascii_case(&i.name) {
                return true;
            }
            if let Some((net, len)) = item.split_once('/') {
                if let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u8>()) {
                    return i.addrs.iter().any(|a| in_prefix(a.ip, net, len));
                }
            }
            false
        })
    }
}

fn in_prefix(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if len <= 32 => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) if len <= 128 => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

#[cfg(unix)]
fn prefix_of(mask: *const libc::sockaddr) -> u8 {
    if mask.is_null() {
        return 0;
    }
    unsafe {
        match (*mask).sa_family as i32 {
            libc::AF_INET => {
                let m = &*(mask as *const libc::sockaddr_in);
                u32::from_be(m.sin_addr.s_addr).count_ones() as u8
            }
            libc::AF_INET6 => {
                let m = &*(mask as *const libc::sockaddr_in6);
                m.sin6_addr.s6_addr.iter().map(|b| b.count_ones() as u8).sum()
            }
            _ => 0,
        }
    }
}

#[cfg(unix)]
fn ip_of(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family as i32 {
            libc::AF_INET => {
                let a = &*(sa as *const libc::sockaddr_in);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))))
            }
            libc::AF_INET6 => {
                let a = &*(sa as *const libc::sockaddr_in6);
                Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

/// Every up interface with at least one unicast address, with its flags. No
/// interface is treated specially by name.
#[cfg(unix)]
pub fn interfaces() -> Vec<Interface> {
    let mut out: BTreeMap<String, Interface> = BTreeMap::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return Vec::new();
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let Some(ip) = ip_of(ifa.ifa_addr) else { continue };
            let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
            let fl = ifa.ifa_flags as i32;
            let flags = Flags {
                up: fl & libc::IFF_UP != 0 && fl & libc::IFF_RUNNING != 0,
                loopback: fl & libc::IFF_LOOPBACK != 0,
                multicast: fl & libc::IFF_MULTICAST != 0,
                broadcast: fl & libc::IFF_BROADCAST != 0,
                point_to_point: fl & libc::IFF_POINTOPOINT != 0,
            };
            let index = libc::if_nametoindex(ifa.ifa_name);
            let e = out.entry(name.clone()).or_insert_with(|| Interface {
                index,
                name,
                flags,
                addrs: Vec::new(),
                opted_out: false,
                public_network: false,
            });
            e.addrs.push(Addr { ip, prefix: prefix_of(ifa.ifa_netmask) });
        }
        libc::freeifaddrs(head);
    }
    out.into_values().filter(|i| i.flags.up && !i.addrs.is_empty()).collect()
}

/// Every up interface with at least one unicast address, with its flags
/// (`GetAdaptersAddresses`). An interface on a network Windows classes as
/// Public is marked so: nothing is announced or probed on it. When the
/// category cannot be read, every non-loopback interface is marked Public,
/// so a failure never announces on a network it should not.
#[cfg(windows)]
pub fn interfaces() -> Vec<Interface> {
    win_ifaces::interfaces()
}

#[cfg(not(any(unix, windows)))]
pub fn interfaces() -> Vec<Interface> {
    Vec::new()
}

#[cfg(windows)]
mod win_ifaces {
    use super::{Addr, Flags, Interface};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows::core::GUID;
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_NO_MULTICAST,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NetworkListManager, NLM_NETWORK_CATEGORY_PUBLIC,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED};

    /// IANA ifType values the adapter reports.
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_TUNNEL: u32 = 131;

    pub fn interfaces() -> Vec<Interface> {
        let public = public_adapters();
        let mut out = Vec::new();
        let Some(buf) = adapters() else { return out };
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`,
            // which outlives this loop.
            let a = unsafe { &*cur };
            cur = a.Next;
            let loopback = a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
            let point_to_point = a.IfType == IF_TYPE_PPP || a.IfType == IF_TYPE_TUNNEL;
            // SAFETY: a NUL-terminated wide string inside `buf`.
            let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_default();
            // SAFETY: the union's IfIndex view, which the call fills.
            let v4_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let index = if v4_index != 0 { v4_index } else { a.Ipv6IfIndex };
            // SAFETY: the union's Flags view, which the call fills.
            let flags_word = unsafe { a.Anonymous2.Flags };
            let flags = Flags {
                up: a.OperStatus == IfOperStatusUp,
                loopback,
                multicast: flags_word & IP_ADAPTER_NO_MULTICAST == 0,
                broadcast: !loopback && !point_to_point,
                point_to_point,
            };
            let mut addrs = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                // SAFETY: a node of the unicast list inside `buf`.
                let ua = unsafe { &*u };
                u = ua.Next;
                if let Some(ip) = ip_of(ua.Address.lpSockaddr) {
                    addrs.push(Addr { ip, prefix: ua.OnLinkPrefixLength });
                }
            }
            if !flags.up || addrs.is_empty() {
                continue;
            }
            // SAFETY: a NUL-terminated ANSI string inside `buf`.
            let adapter_id = unsafe { a.AdapterName.to_string() }.ok().and_then(|s| guid_of(&s));
            let public_network = !loopback
                && match &public {
                    Some(set) => adapter_id.is_some_and(|g| set.contains(&g)),
                    None => true,
                };
            out.push(Interface { index, name, flags, addrs, opted_out: false, public_network });
        }
        out.sort_by(|x, y| x.name.cmp(&y.name));
        out
    }

    /// The adapter list, in a buffer of the size the call asks for. The first
    /// call is made with the documented starting size; ERROR_BUFFER_OVERFLOW
    /// says how much it needs, which is the protocol of this call.
    fn adapters() -> Option<Vec<u64>> {
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: `buf` holds `size` bytes, 8-aligned for the structs.
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                    None,
                    Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut size,
                )
            };
            if rc == NO_ERROR.0 {
                return Some(buf);
            }
            if rc != ERROR_BUFFER_OVERFLOW.0 {
                return None;
            }
        }
        None
    }

    fn ip_of(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        // SAFETY: a socket address the adapter list carries, read by family.
        unsafe {
            match (*sa).sa_family {
                AF_INET => {
                    let a = &*(sa as *const SOCKADDR_IN);
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.S_un.S_addr))))
                }
                AF_INET6 => {
                    let a = &*(sa as *const SOCKADDR_IN6);
                    Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    }

    /// An adapter name `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` as its GUID.
    /// Pure.
    pub(super) fn guid_of(name: &str) -> Option<GUID> {
        let hex: String = name.trim_matches(|c| c == '{' || c == '}').chars().filter(|c| *c != '-').collect();
        (hex.len() == 32).then(|| u128::from_str_radix(&hex, 16).ok().map(GUID::from_u128)).flatten()
    }

    /// The adapters on a connected network Windows classes as Public, or
    /// `None` when the categories cannot be read.
    fn public_adapters() -> Option<HashSet<GUID>> {
        // SAFETY: COM is initialised for this call on this thread (or was
        // already), and released only if this call initialised it, after every
        // COM object below is dropped.
        unsafe {
            let init = CoInitializeEx(None, COINIT_MULTITHREADED);
            let found = (|| -> windows::core::Result<HashSet<GUID>> {
                let nlm: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
                let mut set = HashSet::new();
                for conn in nlm.GetNetworkConnections()?.into_iter_conns() {
                    let adapter = conn.GetAdapterId()?;
                    if conn.GetNetwork()?.GetCategory()? == NLM_NETWORK_CATEGORY_PUBLIC {
                        set.insert(adapter);
                    }
                }
                Ok(set)
            })();
            if init.is_ok() {
                CoUninitialize();
            }
            found.ok()
        }
    }

    /// The connections an `IEnumNetworkConnections` yields, one at a time.
    trait IntoIterConns {
        fn into_iter_conns(self) -> Vec<windows::Win32::Networking::NetworkListManager::INetworkConnection>;
    }

    impl IntoIterConns for windows::Win32::Networking::NetworkListManager::IEnumNetworkConnections {
        fn into_iter_conns(self) -> Vec<windows::Win32::Networking::NetworkListManager::INetworkConnection> {
            let mut out = Vec::new();
            loop {
                let mut one = [None];
                let mut fetched = 0u32;
                // SAFETY: one slot, and the count of slots it filled.
                let hr = unsafe { self.Next(&mut one, Some(&mut fetched)) };
                if hr.is_err() || fetched == 0 {
                    break;
                }
                match one[0].take() {
                    Some(c) => out.push(c),
                    None => break,
                }
            }
            out
        }
    }
}

/// Where this platform's on-link route and neighbor tables come from: the one
/// decision, by OS name (`std::env::consts::OS`).
///
/// Only desktop Linux reads `/proc/net`. On Android those files exist but an
/// app's SELinux domain is denied them (`avc: denied { read } ... name="route"`
/// for untrusted_app), so polling them every scan only fills logcat; the phone
/// sweeps from its interface addresses alone. Elsewhere there is no such file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkTables {
    ProcNet,
    Unavailable,
}

fn link_tables_for(os: &str) -> LinkTables {
    match os {
        "linux" => LinkTables::ProcNet,
        _ => LinkTables::Unavailable,
    }
}

/// A `/proc/net` table's text, opened only where [`link_tables_for`] says the
/// platform has a readable one.
fn link_table(os: &str, path: &str, open: impl FnOnce(&str) -> Option<String>) -> Option<String> {
    match link_tables_for(os) {
        LinkTables::ProcNet => open(path),
        LinkTables::Unavailable => None,
    }
}

fn read_link_table(path: &str) -> Option<String> {
    link_table(std::env::consts::OS, path, |p| std::fs::read_to_string(p).ok())
}

const PROC_NET_ROUTE: &str = "/proc/net/route";
const PROC_NET_ARP: &str = "/proc/net/arp";

/// On-link IPv4 routes per interface index (Linux `/proc/net/route`): the
/// `10.8.0.2/32 dev wg0` kind that makes a /32 tunnel sweepable.
pub fn routes(ifs: &[Interface]) -> Vec<(u32, Ipv4Addr, u8)> {
    read_link_table(PROC_NET_ROUTE).map(|s| routes_from(&s, ifs)).unwrap_or_default()
}

fn routes_from(s: &str, ifs: &[Interface]) -> Vec<(u32, Ipv4Addr, u8)> {
    let mut out = Vec::new();
    for line in s.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Ok(dst), Ok(gw), Ok(mask)) = (u32::from_str_radix(f[1], 16), u32::from_str_radix(f[2], 16), u32::from_str_radix(f[7], 16)) else { continue };
        if gw != 0 || mask == 0 {
            continue; // only on-link, never the default route
        }
        let Some(i) = ifs.iter().find(|i| i.name == f[0]) else { continue };
        out.push((i.index, Ipv4Addr::from(u32::from_be(dst)), u32::from_be(mask).count_ones() as u8));
    }
    out
}

/// Neighbor-table hints (Linux `/proc/net/arp`), complete entries only.
pub fn neighbors() -> Vec<IpAddr> {
    read_link_table(PROC_NET_ARP).map(|s| neighbors_from(&s)).unwrap_or_default()
}

fn neighbors_from(s: &str) -> Vec<IpAddr> {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4 && f[2] == "0x2").then(|| f[0].parse().ok()).flatten()
        })
        .collect()
}

fn mark(ifs: Vec<Interface>, skip: &Skip) -> Vec<Interface> {
    ifs.into_iter()
        .map(|mut i| {
            i.opted_out = skip.matches(&i);
            i
        })
        .collect()
}

/// Is a peer's address `ip` a local-network candidate from this host? It is
/// judged on the interface of ours it is on-link through (`None`: through a
/// router): a peer's 172.17.0.1 is our own docker0 here.
pub fn candidate_from_here(ifs: &[Interface], ip: IpAddr, user: &Membership) -> bool {
    iface::lan_candidate(ip, iface::on_link(ifs, ip), user)
}

/// This device's hello: every local-network candidate address
/// ([`iface::lan_candidate`]) on every up interface.
pub fn hello(pk: [u8; 32], port: u16, skip: &Skip, user: &Membership) -> Hello {
    hello_from(mark(interfaces(), skip), pk, port, user)
}

fn hello_from(ifs: Vec<Interface>, pk: [u8; 32], port: u16, user: &Membership) -> Hello {
    let mut addrs = Vec::new();
    let known = !ifs.is_empty();
    for i in ifs {
        if i.opted_out || i.public_network || !i.flags.up {
            continue;
        }
        let class = iface::classify(&i.flags);
        for a in &i.addrs {
            if iface::lan_candidate(a.ip, Some(&i), user) && !addrs.iter().any(|h: &HelloAddr| h.ip == a.ip) {
                addrs.push(HelloAddr { ip: a.ip, class });
            }
        }
    }
    if !known {
        // No interface list (getifaddrs failed): the default-route sources.
        for ip in direct::local_ips() {
            if iface::lan_candidate(ip, None, user) {
                addrs.push(HelloAddr { ip, class: Class::Shared });
            }
        }
    }
    Hello { presence_key: pk, port, addrs }
}

// ------------------------------------------------------------ the QUIC side --

/// The listener ports to try, in order: the default, then the port this
/// device bound last, then any. Where another daemon holds the default (a
/// second config dir on the host, #932), a restart used to take a fresh
/// random port each time, so every peer's remembered port for this device
/// went stale with no server to tell them the new one. Pure.
pub fn listen_ports(last: Option<u16>) -> Vec<u16> {
    let mut out = vec![wire::DEFAULT_LISTEN_PORT];
    if let Some(p) = last.filter(|p| *p != 0 && *p != wire::DEFAULT_LISTEN_PORT) {
        out.push(p);
    }
    out.push(0);
    out
}

/// A dual-stack QUIC endpoint on `port` (0 = any), accepting and dialing.
pub fn bind(port: u16) -> Result<(Endpoint, u16)> {
    bind_with(port, false)
}

/// `pair` adds the pairing ALPN to the listener. The daemon and one-shot
/// senders keep the frozen direct-only listener.
fn bind_with(port: u16, pair: bool) -> Result<(Endpoint, u16)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).context("lan UDP socket")?;
    sock.set_only_v6(false).ok();
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    sock.bind(&addr.into()).with_context(|| format!("bind lan listener on {port}"))?;
    let port = sock.local_addr()?.as_socket().map(|a| a.port()).unwrap_or(port);
    let server = if pair { direct::server_config_lan()? } else { direct::server_config()? };
    let ep = direct::counted_endpoint(sock.into(), Some(server))?;
    Ok((ep, port))
}

/// The ALPN the peer selected, if the handshake exposed one.
pub(crate) fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.protocol)
}

fn to_dial(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), a.port()),
        _ => a,
    }
}

/// Acceptor side of spec section 10: read the dialer's tag, find the secret
/// that produced it, answer with ours.
async fn accept_auth(conn: &quinn::Connection, keys: &[LanKey]) -> Result<(LanKey, quinn::SendStream, quinn::RecvStream)> {
    let km = direct::keying_material(conn)?;
    let (mut send, mut recv) = conn.accept_bi().await.context("accept auth stream")?;
    let mut tag = [0u8; 32];
    recv.read_exact(&mut tag).await.context("read auth tag")?;
    let mut hit: Option<&LanKey> = None;
    for k in keys {
        let tkey = direct::transport_key(&k.secret);
        // Every key is tried even after a match, so timing does not say which.
        if direct::ct_eq(&direct::auth_tag(&tkey, &km, "dialer"), &tag) && hit.is_none() {
            hit = Some(k);
        }
    }
    let k = hit.ok_or_else(|| anyhow!("DIRECT-AUTH-FAIL: no held secret matches this lan dialer"))?;
    let tkey = direct::transport_key(&k.secret);
    send.write_all(&direct::auth_tag(&tkey, &km, "acceptor")).await.context("write auth tag")?;
    Ok((k.clone(), send, recv))
}

/// Accept loop on the listener. A direct connection becomes
/// `Ev::Lan(Linked)`; a `filament-pair/1` connection becomes a `PairLink` on
/// `pair`, and is closed when no pairing code is on screen.
pub fn spawn_accept(
    ep: Endpoint,
    keys: Arc<dyn Fn() -> Vec<LanKey> + Send + Sync>,
    pair: Option<Sender<PairLink>>,
    shutdown: Shutdown,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    allow: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    tx: UnboundedSender<Ev>,
) -> JoinHandle<()> {
    #[cfg(test)]
    let test_port = ep.local_addr().map(|a| a.port()).unwrap_or(0);
    tokio::spawn(async move {
        let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_ACCEPTS));
        loop {
            let incoming = tokio::select! {
                _ = shutdown.wait() => break,
                incoming = ep.accept() => match incoming { Some(i) => i, None => break },
            };
            let Ok(permit) = inflight.clone().try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            #[cfg(test)]
            let seam = accept_seam::find(test_port);
            let keys = keys.clone();
            let tx = tx.clone();
            let pair = pair.clone();
            let allow = allow.clone();
            let ep2 = ep.clone();
            let shutdown2 = shutdown.clone();
            let tasks2 = tasks.clone();
            #[cfg(test)]
            let seam_child = seam.clone();
            let h = tokio::spawn(async move {
                let _permit = permit;
                #[cfg(test)]
                let _drop = seam_child.as_ref().map(|s| accept_seam::ChildDrop(s.clone()));
                #[cfg(test)]
                if let Some(s) = &seam_child {
                    s.child_started.notify_one();
                    s.child_gate.notified().await;
                }
                let r = tokio::time::timeout(ACCEPT_AUTH_BUDGET, async {
                    let conn = incoming.await.map_err(|e| direct::handshake_error(e, "lan accept handshake"))?;
                    let alpn = negotiated_alpn(&conn);
                    if alpn.as_deref() == Some(direct::PAIR_ALPN) {
                        // Pairing is fail-closed until interfaces are known and
                        // the source is on an allowed interface. Direct links
                        // keep their established policy below.
                        if !allow(conn.remote_address().ip()) {
                            conn.close(quinn::VarInt::from_u32(0x5247), b"interface off");
                            return Ok(None);
                        }
                        let Some(pair) = pair else {
                            conn.close(quinn::VarInt::from_u32(0x5041), b"no pairing code");
                            return Ok(None);
                        };
                        let (send, recv) = conn.accept_bi().await.context("accept pairing stream")?;
                        let keying_material = direct::pairing_keying_material(&conn)?;
                        let remote = canonical(conn.remote_address());
                        let sent = pair.try_send(PairLink {
                            conn,
                            send,
                            recv,
                            keying_material,
                            remote,
                            dialer: false,
                        });
                        if sent.is_err() {
                            return Ok(None);
                        }
                        return Ok(None);
                    }
                    let (k, send, recv) = accept_auth(&conn, &keys()).await?;
                    Ok::<_, anyhow::Error>(Some((conn, k, send, recv)))
                })
                .await;
                match r {
                    Ok(Ok(Some((conn, k, send, recv)))) => {
                        if shutdown2.is_stopped() { conn.close(quinn::VarInt::from_u32(0), b"lan stopped"); return; }
                        let remote = canonical(conn.remote_address());
                        let pid = fresh_pid();
                        let attempt = AttemptId::next();
                        let transport = direct::make_transport_unread(pid.clone(), conn, send, recv, tx.clone(), true, Some(ep2), Some(attempt));
                        let _ = tx.send(Ev::Lan(LanEvent::Linked { pid, name: k.name, secret: k.secret, fleet: k.fleet, attempt, transport, remote, dialer: false }));
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => crate::hooks::debug(&format!("lan: inbound refused: {e:#}")),
                    Err(_) => crate::hooks::debug("lan: inbound did not authenticate in time"),
                }
            });
            // Test-only: pause after the child handle exists but before it is
            // registered, so the shutdown snapshot can be forced into the gap.
            // `h` stays owned by this frame across the pause. There is no such
            // await in production.
            #[cfg(test)]
            if let Some(s) = &seam {
                s.after_spawn.notify_one();
                s.release_register.notified().await;
            }
            // The stop check and the registration are one critical section:
            // `shutdown` sets the watch before it takes this same vector, so
            // either this child is in that snapshot or it is pushed after the
            // snapshot and the shutdown loop takes it on a later pass. An abort
            // is only a request; the handle stays owned and is joined.
            let mut g = tasks2.lock().unwrap();
            g.retain(|h| !h.is_finished());
            // Over the cap, an aborted handle is still retained (not dropped),
            // so this iteration can transiently reach 257. The next retain
            // prunes finished handles; every shutdown pass takes the whole
            // vector, so growth is bounded by spawns during one pass.
            let stopped = shutdown.is_stopped();
            if stopped || g.len() >= 256 {
                h.abort();
            }
            #[cfg(test)]
            if let Some(s) = &seam {
                if stopped {
                    s.stopped_at_register.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                s.registered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            g.push(h);
        }
        #[cfg(test)]
        if let Some(s) = accept_seam::find(test_port) {
            s.parent_done.notify_one();
        }
    })
}

/// Dial one of up to five pairing candidates with the pairing ALPN only. The
/// caller owns the ceremony and consent; this returns the first session that
/// completed the QUIC handshake, not an authenticated peer.
pub async fn pair_dial(ep: &Endpoint, addrs: Vec<SocketAddr>) -> Result<PairLink> {
    let cfg = direct::pair_client_config()?;
    let mut last: Option<anyhow::Error> = None;
    for (i, a) in addrs.into_iter().take(5).enumerate() {
        if i > 0 {
            tokio::time::sleep(DIAL_STAGGER).await;
        }
        let r = tokio::time::timeout(Duration::from_secs(5), async {
            let conn = ep.connect_with(cfg.clone(), to_dial(a), "filament-pair")?.await.map_err(|e| direct::handshake_error(e, "pair dial handshake"))?;
            let (send, recv) = conn.open_bi().await.context("open pairing stream")?;
            let keying_material = direct::pairing_keying_material(&conn)?;
            let remote = canonical(conn.remote_address());
            Ok::<_, anyhow::Error>(PairLink {
                conn,
                send,
                recv,
                keying_material,
                remote,
                dialer: true,
            })
        })
        .await;
        match r {
            Ok(Ok(link)) => return Ok(link),
            Ok(Err(e)) => last = Some(e),
            Err(_) => last = Some(anyhow!("pair dial timed out")),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no pairing candidate")))
}

/// One pairing frame is a u32-BE length plus JSON. The cap is deliberately
/// far above the contract frames and far below anything that could pin memory.
pub const PAIR_MAX_FRAME: usize = 64 * 1024;
const PAIR_FRAME_BUDGET: Duration = Duration::from_secs(10);

pub async fn pair_write(send: &mut SendStream, v: &Value) -> Result<()> {
    let body = serde_json::to_vec(v)?;
    if body.is_empty() || body.len() > PAIR_MAX_FRAME {
        return Err(anyhow!("pairing frame is {} bytes", body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    tokio::time::timeout(PAIR_FRAME_BUDGET, send.write_all(&out))
        .await
        .map_err(|_| anyhow!("pairing frame write timed out"))??;
    Ok(())
}

pub async fn pair_read(recv: &mut RecvStream) -> Result<Value> {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(PAIR_FRAME_BUDGET, recv.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow!("pairing frame header timed out"))??;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > PAIR_MAX_FRAME {
        return Err(anyhow!("pairing frame length {len} is outside 1..={PAIR_MAX_FRAME}"));
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout(PAIR_FRAME_BUDGET, recv.read_exact(&mut body))
        .await
        .map_err(|_| anyhow!("pairing frame body timed out"))??;
    serde_json::from_slice(&body).context("pairing frame is not JSON")
}

/// Dial `addrs` concurrently with `key`; the first authenticated connection
/// wins and is announced as `Ev::Lan(Linked)` with `dialer: true`. Returns
/// the address that answered.
pub async fn dial(ep: Endpoint, key: LanKey, addrs: Vec<SocketAddr>, tx: UnboundedSender<Ev>) -> Option<SocketAddr> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    if addrs.is_empty() {
        return None;
    }
    let tkey = direct::transport_key(&key.secret);
    // Staggered, best first (happy eyeballs): one address usually wins before
    // the next is tried, so the far end does not authenticate several
    // connections of which all but one are dropped at once.
    let mut set: FuturesUnordered<_> = addrs
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            let ep = ep.clone();
            async move {
                tokio::time::sleep(DIAL_STAGGER * i as u32).await;
                let conn = ep.connect(to_dial(a), "filament-direct")?.await.map_err(|e| direct::handshake_error(e, "lan dial handshake"))?;
                let (s, r) = direct::authenticate(&conn, &tkey, true).await?;
                Ok::<_, anyhow::Error>((a, conn, s, r))
            }
        })
        .collect();
    let won = tokio::time::timeout(DIAL_BUDGET, async {
        while let Some(r) = set.next().await {
            match r {
                Ok(w) => return Some(w),
                Err(e) => crate::hooks::debug(&format!("lan: dial attempt failed: {e:#}")),
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    let (addr, conn, send, recv) = won?;
    let pid = fresh_pid();
    let remote = canonical(conn.remote_address());
    let attempt = AttemptId::next();
    let transport = direct::make_transport_unread(pid.clone(), conn, send, recv, tx.clone(), false, Some(ep), Some(attempt));
    let _ = tx.send(Ev::Lan(LanEvent::Linked { pid, name: key.name, secret: key.secret, fleet: key.fleet, attempt, transport, remote, dialer: true }));
    Some(addr)
}

// ----------------------------------------------------------- the service --

#[derive(Clone, Default)]
pub struct Options {
    /// Bind the listener and send beacons (the daemon). A one-shot command
    /// only queries and dials.
    pub serve: bool,
    /// Receive discovery datagrams without announcing (a pairing joiner).
    /// Binds the discovery port with reuse so it hears pairing beacons.
    pub listen_discovery: bool,
    /// Advertise this pairing id while a code is on screen. `None` never sends
    /// a pairing beacon and never accepts a pairing connection.
    pub pairing: Option<[u8; 16]>,
    pub skip: Skip,
    /// The user's interface membership (`only`/`include`/`avoid`), read
    /// with [`membership`].
    pub membership: Membership,
}

struct Shared {
    engine: Engine,
    ifaces: Vec<Interface>,
    port: u16,
    started: Option<Instant>,
    errors: Vec<String>,
    pairing_forward: (u64, u32),
}

impl Shared {
    /// At most 20 pairing announcements per second reach the caller's queue.
    fn allow_pairing_forward(&mut self, now_ms: u64) -> bool {
        let (window, count) = self.pairing_forward;
        if now_ms.saturating_sub(window) >= 1_000 {
            self.pairing_forward = (now_ms, 1);
            true
        } else if count < 20 {
            self.pairing_forward = (window, count + 1);
            true
        } else {
            false
        }
    }
}

/// A running discovery service.
#[derive(Clone)]
pub struct LanService {
    shared: Arc<Mutex<Shared>>,
    pub store: LanStore,
    pk: [u8; 32],
    port: u16,
    skip: Skip,
    user: Membership,
    listen_ep: Option<Endpoint>,
    dial_ep: Endpoint,
    shutdown: Shutdown,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    tx: UnboundedSender<Ev>,
}

fn mcast_v4() -> Ipv4Addr {
    let g = wire::GROUP_V4;
    Ipv4Addr::new(g[0], g[1], g[2], g[3])
}

fn mcast_v6() -> Ipv6Addr {
    let g = wire::GROUP_V6;
    Ipv6Addr::new(g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7])
}

fn udp(domain_v6: bool, port: u16, reuse: bool) -> Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(if domain_v6 { Domain::IPV6 } else { Domain::IPV4 }, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse {
        s.set_reuse_address(true)?;
        #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
        let _ = s.set_reuse_port(true);
    }
    let addr: SocketAddr = if domain_v6 {
        s.set_only_v6(true)?;
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        s.set_broadcast(true)?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    };
    s.bind(&addr.into())?;
    if domain_v6 {
        let _ = s.set_multicast_hops_v6(1);
        let _ = s.set_multicast_loop_v6(true);
    } else {
        let _ = s.set_multicast_ttl_v4(1);
        let _ = s.set_multicast_loop_v4(true);
    }
    s.set_nonblocking(true)?;
    Ok(tokio::net::UdpSocket::from_std(s.into())?)
}

struct Sockets {
    beacon4: Option<tokio::net::UdpSocket>,
    beacon6: Option<tokio::net::UdpSocket>,
    mdns4: Option<tokio::net::UdpSocket>,
}

impl Sockets {
    fn join(&self, ifs: &[Interface]) {
        for i in ifs {
            if iface::classify(&i.flags) != Class::Shared || !i.flags.multicast || i.opted_out || i.public_network {
                continue;
            }
            for a in &i.addrs {
                if let IpAddr::V4(v4) = a.ip {
                    if let Some(s) = &self.beacon4 {
                        let _ = s.join_multicast_v4(mcast_v4(), v4);
                    }
                    if let Some(s) = &self.mdns4 {
                        let g = tunlion_lan::mdns::MDNS_V4;
                        let _ = s.join_multicast_v4(Ipv4Addr::new(g[0], g[1], g[2], g[3]), v4);
                    }
                }
            }
            if let Some(s) = &self.beacon6 {
                let _ = s.join_multicast_v6(&mcast_v6(), i.index);
            }
        }
    }

    async fn send(&self, s: &tunlion_lan::engine::Send) {
        let sock = match (s.chan, s.to.is_ipv4()) {
            (Channel::Beacon, true) => self.beacon4.as_ref(),
            (Channel::Beacon, false) => self.beacon6.as_ref(),
            (Channel::Mdns, true) => self.mdns4.as_ref(),
            (Channel::Mdns, false) => None,
        };
        let Some(sock) = sock else { return };
        let r = socket2::SockRef::from(sock);
        if let Some(src) = s.src_v4 {
            let _ = r.set_multicast_if_v4(&src);
        }
        if let (Some(ix), false) = (s.iface, s.to.is_ipv4()) {
            let _ = r.set_multicast_if_v6(ix);
        }
        if let Err(e) = sock.send_to(&s.bytes, s.to).await {
            crate::hooks::trace(&format!("lan: send to {} failed: {e}", s.to));
        }
    }
}

fn allowed_from(ifs: &[Interface], src: IpAddr) -> bool {
    let src = src.to_canonical();
    // Discovery is off on a source that falls in an opted-out or public
    // interface's prefix; an unknown source (routed, VPN) is fine.
    !ifs.iter().any(|i| (i.opted_out || i.public_network) && i.addrs.iter().any(|a| in_prefix(src, a.ip, a.prefix)))
}

/// The pairing source gate (spec section 10): a source on an opted-out or
/// public interface is refused on every platform, even when it is loopback.
/// Otherwise a source is admitted only once the interface list has been read,
/// so a non-loopback source cannot pair while an opted-out or public interface
/// might still be unknown. Loopback is exempt from that wait: it is never on a
/// public network, and it is the local transport the fault fixtures use where
/// interface enumeration does not exist yet (Windows). The ceremony, not the
/// interface list, authenticates a loopback source.
fn pairing_source_allowed(ifs: &[Interface], src: IpAddr) -> bool {
    let src = src.to_canonical();
    (!ifs.is_empty() || src.is_loopback()) && allowed_from(ifs, src)
}

impl LanService {
    /// Start the service. With `opts.serve` the listener is bound (default
    /// port, else any), beacons go out, queries are answered and inbound links
    /// are accepted with `keys`.
    pub async fn start(
        config_dir: &Path,
        opts: Options,
        keys: Arc<dyn Fn() -> Vec<LanKey> + Send + Sync>,
        pair_tx: Option<Sender<PairLink>>,
        pairing_tx: Option<Sender<PairingNotice>>,
        tx: UnboundedSender<Ev>,
    ) -> Result<LanService> {
        let store = LanStore::new(config_dir).with_membership(opts.membership.clone());
        let pk = store.presence_key()?;
        let mut errors = Vec::new();
        let pairing = opts.pairing.is_some();
        let (listen_ep, port) = if opts.serve {
            let mut bound = Err(anyhow!("no listener port to try"));
            for p in listen_ports(store.last_port()) {
                bound = bind_with(p, pairing);
                if bound.is_ok() {
                    break;
                }
            }
            match bound {
                Ok((ep, port)) => {
                    store.save_port(port);
                    (Some(ep), port)
                }
                Err(e) => {
                    errors.push(format!("listener: {e:#}"));
                    (None, 0)
                }
            }
        } else {
            (None, 0)
        };
        let (dial_ep, _) = bind(0)?;
        let shutdown = Shutdown::new();
        let tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new(pk, port);
        // A one-shot command has no listener: it queries, never announces.
        engine.set_announce(opts.serve);
        engine.set_pairing(opts.pairing);
        engine.set_known(store.known());
        let initial_ifaces = mark(interfaces(), &opts.skip);
        let shared = Arc::new(Mutex::new(Shared { engine, ifaces: initial_ifaces, port, started: Some(Instant::now()), errors, pairing_forward: (0, 0) }));
        if let Some(ep) = listen_ep.clone() {
            let allow_shared = shared.clone();
            let allow: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> =
                Arc::new(move |ip| {
                    let g = allow_shared.lock().unwrap();
                    pairing_source_allowed(&g.ifaces, ip)
                });
            let h = spawn_accept(ep, keys, pair_tx, shutdown.clone(), tasks.clone(), allow, tx.clone());
            tasks.lock().unwrap().push(h);
        }
        let store_tick = store.clone();
        let svc = LanService {
            shared: shared.clone(),
            store,
            pk,
            port,
            skip: opts.skip.clone(),
            user: opts.membership.clone(),
            listen_ep,
            dial_ep,
            shutdown: shutdown.clone(),
            tasks: tasks.clone(),
            tx: tx.clone(),
        };

        // Sockets: the daemon owns the discovery port; a pairing joiner binds
        // it with reuse but never announces, so it hears beacons without
        // answering them. Other one-shots bind any port for query replies.
        let receive_only = opts.listen_discovery;
        let bport = if opts.serve || receive_only { wire::DISCOVERY_PORT } else { 0 };
        let reuse = opts.serve || receive_only;
        let note = |what: &str, r: Result<tokio::net::UdpSocket>, errs: &mut Vec<String>| match r {
            Ok(s) => Some(s),
            Err(e) => {
                errs.push(format!("{what}: {e:#}"));
                None
            }
        };
        let mut errs = Vec::new();
        let socks = Arc::new(Sockets {
            beacon4: note("discovery socket (v4)", udp(false, bport, reuse).or_else(|_| udp(false, 0, false)), &mut errs),
            beacon6: note("discovery socket (v6)", udp(true, bport, reuse).or_else(|_| udp(true, 0, false)), &mut errs),
            mdns4: if opts.serve { note("mDNS socket", udp(false, tunlion_lan::mdns::MDNS_PORT, true), &mut errs) } else { None },
        });
        shared.lock().unwrap().errors.extend(errs);

        // Receivers.
        for (chan, which) in [(Channel::Beacon, 4u8), (Channel::Beacon, 6), (Channel::Mdns, 4)] {
            let socks = socks.clone();
            let shared = shared.clone();
            let tx = tx.clone();
            let pairing_tx = pairing_tx.clone();
            let shutdown = shutdown.clone();
            let h = tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let sock = match (chan, which) {
                        (Channel::Beacon, 4) => socks.beacon4.as_ref(),
                        (Channel::Beacon, _) => socks.beacon6.as_ref(),
                        (Channel::Mdns, _) => socks.mdns4.as_ref(),
                    };
                    let Some(sock) = sock else { return };
                    let recv = tokio::select! {
                        _ = shutdown.wait() => return,
                        recv = sock.recv_from(&mut buf) => recv,
                    };
                    let Ok((n, src)) = recv else {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    };
                    let src = canonical(src);
                    let actions = {
                        let mut g = shared.lock().unwrap();
                        let allowed = allowed_from(&g.ifaces, src.ip());
                        let now_ms = now_ms();
                        let unix = unix_now();
                        g.engine.on_datagram(tunlion_lan::engine::Clock { now_ms, unix }, chan, src, &buf[..n], allowed, &mut rng)
                    };
                    for a in actions {
                        match a {
                            Action::Send(s) => socks.send(&s).await,
                            Action::Found { peer, addr, .. } => {
                                let _ = tx.send(Ev::Lan(LanEvent::Found { name: peer, addr }));
                            }
                            Action::PairingNearby { addr, label, .. } => {
                                let keep = {
                                    let mut g = shared.lock().unwrap();
                                    pairing_source_allowed(&g.ifaces, addr.ip())
                                        && g.allow_pairing_forward(now_ms())
                                };
                                if keep {
                                    if let Some(tx) = pairing_tx.as_ref() {
                                        let _ = tx.try_send(PairingNotice { addr, label });
                                    }
                                }
                            }
                        }
                    }
                }
            });
            tasks.lock().unwrap().push(h);
        }

        // Ticker: interfaces are re-read every 5 s; the engine paces itself.
        {
            let shared = shared.clone();
            let skip = opts.skip.clone();
            let shutdown = shutdown.clone();
            let h = tokio::spawn(async move {
                let mut last_scan: Option<Instant> = None;
                let mut routes_cache = Vec::new();
                let mut hints = Vec::new();
                loop {
                    if last_scan.map_or(true, |t| t.elapsed() >= Duration::from_secs(5)) {
                        last_scan = Some(Instant::now());
                        let ifs = mark(interfaces(), &skip);
                        routes_cache = routes(&ifs);
                        hints = neighbors();
                        socks.join(&ifs);
                        // Read the peer file BEFORE taking the lock: the
                        // daemon loop takes the same lock (`query_soon`), and
                        // must not wait for this disk read through it.
                        let known = store_tick.known();
                        let mut g = shared.lock().unwrap();
                        g.ifaces = ifs;
                        g.engine.set_known(known);
                    }
                    let actions = {
                        let mut g = shared.lock().unwrap();
                        let ifs = g.ifaces.clone();
                        g.engine.tick(now_ms(), unix_now(), &ifs, &routes_cache, &hints, &mut rng)
                    };
                    for a in actions {
                        if let Action::Send(s) = a {
                            socks.send(&s).await;
                        }
                    }
                    tokio::select! {
                        _ = shutdown.wait() => break,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
            });
            tasks.lock().unwrap().push(h);
        }
        Ok(svc)
    }

    /// This device's hello, to send on every new authenticated link.
    pub fn hello_json(&self) -> Value {
        hello(self.pk, self.port, &self.skip, &self.user).to_json()
    }

    /// A hello arrived on an authenticated link to `name`.
    pub fn learn(&self, name: &str, v: &Value) -> bool {
        let Some(h) = Hello::from_json(v) else { return false };
        self.store.learn(name, &h);
        // Read the store before taking the lock, so no file read runs under it.
        let known = self.store.known();
        self.shared.lock().unwrap().engine.set_known(known);
        true
    }

    pub fn query_soon(&self) {
        self.shared.lock().unwrap().engine.query_soon();
    }

    /// Stop every task this service started and release both endpoints. Used by
    /// the one-shot pair command on success, expiry, cancellation and failure.
    ///
    /// Consumes this handle. Awaited to completion, all service tasks are
    /// joined and both endpoints are dropped, so their sockets are released
    /// once no other `LanService` or `Endpoint` clone still exists. The
    /// `Clone` impl is unchanged: consuming one handle does not invalidate
    /// aliases, and a remaining alias can keep the listener port bound.
    ///
    /// Cancelling this future drops `self`, so the endpoints and watch sender
    /// drop and tasks stop through the shutdown watch, but unjoined task
    /// handles are detached rather than joined. An empty task vector alone
    /// proves ownership was taken, not that every join completed.
    pub async fn shutdown(self) {
        self.shutdown.stop();
        if let Some(ep) = &self.listen_ep {
            ep.close(quinn::VarInt::from_u32(0), b"lan stopped");
        }
        self.dial_ep.close(quinn::VarInt::from_u32(0), b"lan stopped");
        // Registration and the snapshot above are serialized by the same
        // mutex. A child registered after a pass still lands in this vector,
        // so keep taking passes until no owned handle remains. Joining the
        // accept parent is what proves it can no longer publish a child.
        loop {
            let handles = {
                let mut g = self.tasks.lock().unwrap();
                std::mem::take(&mut *g)
            };
            #[cfg(test)]
            if let Some(s) = accept_seam::find(self.port) {
                if !s.shutdown_seam_used.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    s.shutdown_snapshot.notify_one();
                    s.release_shutdown.notified().await;
                }
            }
            if handles.is_empty() {
                break;
            }
            for mut h in handles {
                tokio::select! {
                    _ = &mut h => {}
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        // Existing bounded-join policy: wait two seconds, then
                        // request abort. The final await is intentionally the
                        // prior unbounded cancellation join; a task that ignores
                        // abort can delay completion. The handle is never
                        // dropped unjoined, so ownership is preserved.
                        h.abort();
                        let _ = h.await;
                    }
                }
            }
        }
    }

    /// Dial pairing candidates with the pairing ALPN only.
    pub async fn pair_dial(&self, addrs: Vec<SocketAddr>) -> Result<PairLink> {
        pair_dial(&self.dial_ep, addrs).await
    }

    /// Dial `addrs` for `key` in the background. The result arrives as
    /// `Ev::Lan(Linked)`; a dial that wins also marks the address ok.
    pub fn dial(&self, key: LanKey, addrs: Vec<SocketAddr>) {
        // The guard at the one place every local-discovery dial passes:
        // remembered, beacon and path addresses alike.
        let addrs = {
            let g = self.shared.lock().unwrap();
            addrs.into_iter().filter(|a| candidate_from_here(&g.ifaces, a.ip(), &self.user)).collect::<Vec<_>>()
        };
        if addrs.is_empty() {
            return;
        }
        let ep = self.dial_ep.clone();
        let tx = self.tx.clone();
        let store = self.store.clone();
        tokio::spawn(async move {
            let name = key.name.clone();
            let fleet = key.fleet;
            if let Some(addr) = dial(ep, key, addrs, tx).await {
                if !fleet {
                    // A store write (lock, fsync, rename): never on a runtime
                    // worker.
                    let _ = tokio::task::spawn_blocking(move || store.mark_ok(&name, addr)).await;
                }
            }
        });
    }

    /// Publish the snapshot to `<config>/lan-state.json` for `doctor`, with the
    /// time it was taken (a stale file means the daemon is not running it).
    pub fn write_state(&self, dir: &Path) {
        let mut v = self.snapshot();
        v["at"] = json!(unix_now());
        v["remembered"] = json!(self.store.load().iter().map(|(n, r)| json!({"name": n, "addrs": r.addrs.len(), "has_key": r.presence_key.is_some()})).collect::<Vec<_>>());
        if let Ok(text) = serde_json::to_string_pretty(&v) {
            let _ = write_private(&dir.join("lan-state.json"), text.as_bytes());
        }
    }

    /// For `doctor` and `status`: listener, counters, interfaces by class.
    pub fn snapshot(&self) -> Value {
        let g = self.shared.lock().unwrap();
        let st = &g.engine.stats;
        json!({
            "on": true,
            "listen_port": g.port,
            "up_s": g.started.map(|t| t.elapsed().as_secs()),
            "beacons_sent": st.beacons_sent,
            "queries_sent": st.queries_sent,
            "probes_sent": st.probes_sent,
            "received": st.received,
            "recognized": st.recognized,
            "replies_sent": st.replies_sent,
            "known_peers": self.store.known().len(),
            "interfaces": g.ifaces.iter().map(|i| {
                let plan = iface::plan(i, &[]);
                json!({
                    "name": i.name,
                    "class": iface::classify(&i.flags).as_str(),
                    "addrs": i.addrs.iter().map(|a| format!("{}/{}", a.ip, a.prefix)).collect::<Vec<_>>(),
                    "multicast": plan.multicast_v4 || plan.multicast_v6,
                    "broadcast": !plan.broadcast.is_empty(),
                    "sweep": plan.sweep.len(),
                    "off": if i.opted_out { Some("opted out") } else if i.public_network { Some("public network") } else { None },
                })
            }).collect::<Vec<_>>(),
            "errors": g.errors,
        })
    }
}

fn now_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[cfg(test)]
mod tests {

    /// Android never opens /proc/net/route or /proc/net/arp: SELinux denies an
    /// app both, and each denied read was logged every 5 s. Only Linux reads them.
    #[test]
    fn android_never_opens_the_proc_net_tables() {
        assert_eq!(link_tables_for("android"), LinkTables::Unavailable);
        for path in [PROC_NET_ROUTE, PROC_NET_ARP] {
            for os in ["android", "macos", "ios", "windows"] {
                let opened = link_table(os, path, |p| panic!("{os} opened {p}"));
                assert_eq!(opened, None);
            }
            assert_eq!(link_table("linux", path, |p| Some(p.to_string())).as_deref(), Some(path));
        }
        // The one reader of the PROC_NET tables is link_table's gate: no other
        // production line names a path constant or the literal paths.
        let shipped = tunlion_source_scan::production(&tunlion_source_scan::source!("lan.rs"));
        let reads: Vec<&str> = shipped
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| l.contains(&["PROC_", "NET_"].concat()) || l.contains(&["/proc", "/net/"].concat()))
            .collect();
        assert_eq!(reads.len(), 4, "only the two consts and the two gated reads: {reads:#?}");
        for l in reads {
            assert!(l.contains("const ") || l.contains("read_link_table("), "ungated read: {}", l.trim());
        }
    }
    }

    #[test]
    fn the_proc_net_tables_parse_on_link_routes_and_complete_neighbors() {
        let ifs = vec![Interface { name: "wg0".into(), index: 7, ..gate_iface(&["10.8.0.2"], false, false) }];
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wg0\t0200080A\t00000000\t0001\t0\t0\t0\tFFFFFFFF\n\
                     wg0\t00000000\t0100080A\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(routes_from(route, &ifs), vec![(7, Ipv4Addr::new(10, 8, 0, 2), 32)]);
        let arp = "IP address HW type Flags HW address Mask Device\n\
                   192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * wlan0\n\
                   192.168.1.9 0x1 0x0 00:00:00:00:00:00 * wlan0\n";
        assert_eq!(neighbors_from(arp), vec!["192.168.1.1".parse::<IpAddr>().unwrap()]);
    }

    /// The interface listing reads the OS on every platform: the loopback is
    /// there, up, flagged loopback, with its address, and never marked as a
    /// Public network (Windows reads that from the Network List Manager).
    #[cfg(any(unix, windows))]
    #[test]
    fn the_os_listing_has_the_loopback() {
        use std::net::{IpAddr, Ipv4Addr};
        let ifs = super::interfaces();
        let lo = ifs.iter().find(|i| i.flags.loopback).unwrap_or_else(|| panic!("no loopback in {ifs:?}"));
        assert!(lo.flags.up, "{lo:?}");
        assert!(lo.addrs.iter().any(|a| a.ip == IpAddr::V4(Ipv4Addr::LOCALHOST)), "{lo:?}");
        assert!(!lo.public_network, "{lo:?}");
    }

    #[cfg(windows)]
    #[test]
    fn an_adapter_name_reads_as_its_guid() {
        let g = super::win_ifaces::guid_of("{4D36E972-E325-11CE-BFC1-08002BE10318}").expect("a guid");
        assert_eq!(g, windows::core::GUID::from_u128(0x4D36E972_E325_11CE_BFC1_08002BE10318));
        assert!(super::win_ifaces::guid_of("not-a-guid").is_none());
    }
    /// #932: concurrent writers of the remembered-address file (the store
    /// lane, the upkeep task, dial tasks) each keep their update, and leave no
    /// temporary file behind.
    #[test]
    fn concurrent_store_updates_are_all_kept() {
        use super::LanStore;
        let dir = std::env::temp_dir().join(format!("lan-store-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LanStore::new(&dir);
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let s = store.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        s.mark_ok(&format!("d{t}-{i}"), "10.0.0.1:47821".parse().unwrap());
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(store.load().len(), 200, "an update was lost");
        let stray: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.path().to_string_lossy().ends_with(".tmp")).collect();
        assert!(stray.is_empty(), "temporary files left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #932: a device that could not have the default port binds the one it
    /// had last before any random one, and remembers what it bound.
    #[test]
    fn a_restart_binds_the_last_listener_port_again() {
        use super::{listen_ports, LanStore};
        use tunlion_lan::wire::DEFAULT_LISTEN_PORT as D;
        assert_eq!(listen_ports(None), vec![D, 0]);
        assert_eq!(listen_ports(Some(51234)), vec![D, 51234, 0]);
        assert_eq!(listen_ports(Some(D)), vec![D, 0]);
        assert_eq!(listen_ports(Some(0)), vec![D, 0]);
        let dir = std::env::temp_dir().join(format!("lan-port-{}", std::process::id()));
        let store = LanStore::new(&dir);
        assert_eq!(store.last_port(), None);
        store.save_port(51234);
        assert_eq!(store.last_port(), Some(51234));
        assert_eq!(LanStore::new(&dir).last_port(), Some(51234), "it survives a restart");
        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::*;
    use crate::net::Transport;

    /// If the seam test panics before its explicit releases, unblock the
    /// test-only waits so the runtime can tear the tasks down instead of
    /// leaving a paused parent/child behind. Notifications are idempotent.
    struct ReleaseSeamOnDrop(Arc<accept_seam::Seam>);

    impl Drop for ReleaseSeamOnDrop {
        fn drop(&mut self) {
            self.0.release_register.notify_one();
            self.0.child_gate.notify_one();
            self.0.release_shutdown.notify_one();
        }
    }

    #[tokio::test]
    async fn shutdown_wakes_every_waiter_without_a_lost_permit() {
        let s = Shutdown::new();
        let mut waits = Vec::new();
        for _ in 0..8 {
            let s2 = s.clone();
            waits.push(tokio::spawn(async move { s2.wait().await }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.stop();
        for w in waits {
            tokio::time::timeout(Duration::from_secs(2), w)
                .await
                .expect("a shutdown waiter was not woken")
                .expect("waiter task panicked");
        }
        assert!(s.is_stopped());
    }

    #[tokio::test]
    async fn pair_carrier_negotiates_and_frames_both_ways() {
        let (srv, port) = bind_with(0, true).unwrap();
        let (cli, _) = bind_with(0, false).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let (ptx, mut prx) = tokio::sync::mpsc::channel(1);
        let accept = spawn_accept(
            srv,
            Arc::new(Vec::<LanKey>::new),
            Some(ptx),
            Shutdown::new(),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(|_| true),
            tx,
        );
        let mut dial = tokio::time::timeout(
            Duration::from_secs(10),
            pair_dial(&cli, vec![format!("127.0.0.1:{port}").parse().unwrap()]),
        )
        .await
        .expect("pair dial did not finish")
        .expect("pair dial failed");
        // Open_bi is local until the first byte, so write before waiting for the
        // host to accept the stream.
        pair_write(&mut dial.send, &serde_json::json!({"type":"pake-msg","v":2})).await.unwrap();
        let mut host = tokio::time::timeout(Duration::from_secs(10), prx.recv())
            .await
            .expect("host did not receive a pair link")
            .expect("pair link channel closed");
        let got = tokio::time::timeout(Duration::from_secs(10), pair_read(&mut host.recv))
            .await
            .expect("host read timed out")
            .unwrap();
        assert_eq!(got["type"], "pake-msg");
        pair_write(&mut host.send, &serde_json::json!({"type":"pake-confirm","v":2})).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), pair_read(&mut dial.recv))
            .await
            .expect("dial read timed out")
            .unwrap();
        assert_eq!(got["type"], "pake-confirm");
        accept.abort();
    }

    #[test]
    fn skip_matches_by_user_name_or_cidr() {
        let i = Interface {
            index: 3,
            name: "wg0".into(),
            flags: Flags { up: true, point_to_point: true, ..Flags::default() },
            addrs: vec![Addr { ip: "10.8.0.1".parse().unwrap(), prefix: 24 }],
            opted_out: false,
            public_network: false,
        };
        assert!(Skip(vec!["WG0".into()]).matches(&i));
        assert!(Skip(vec!["10.8.0.0/16".into()]).matches(&i));
        assert!(!Skip(vec!["eth0".into(), "192.168.0.0/16".into()]).matches(&i));
    }

    fn gate_iface(addrs: &[&str], opted_out: bool, public_network: bool) -> Interface {
        Interface {
            index: 3,
            name: "test0".into(),
            flags: Flags::default(),
            addrs: addrs.iter().map(|a| Addr { ip: a.parse().unwrap(), prefix: 24 }).collect(),
            opted_out,
            public_network,
        }
    }

    /// With no interface list (where enumeration is unavailable) only loopback
    /// may pair; every non-loopback source stays fail-closed.
    #[test]
    fn pairing_source_gate_admits_only_loopback_while_interfaces_are_unknown() {
        let empty: Vec<Interface> = Vec::new();
        for allowed in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(
                pairing_source_allowed(&empty, allowed.parse().unwrap()),
                "{allowed} is loopback and must pair"
            );
        }
        for denied in ["10.0.0.7", "192.168.1.7", "8.8.8.8", "2001:4860:4860::8888"] {
            assert!(
                !pairing_source_allowed(&empty, denied.parse().unwrap()),
                "{denied} is not loopback and must stay fail-closed"
            );
        }
    }

    /// A known opted-out or public interface keeps refusing its source, and
    /// loopback does not bypass that exclusion. A known normal interface still
    /// admits its source.
    #[test]
    fn pairing_source_gate_keeps_known_exclusions_even_for_loopback() {
        let normal = gate_iface(&["10.0.0.5"], false, false);
        assert!(pairing_source_allowed(std::slice::from_ref(&normal), "10.0.0.7".parse().unwrap()));
        for iface in [
            gate_iface(&["10.0.0.5"], false, true),
            gate_iface(&["10.0.0.5"], true, false),
        ] {
            assert!(!pairing_source_allowed(std::slice::from_ref(&iface), "10.0.0.7".parse().unwrap()));
        }
        for iface in [
            gate_iface(&["127.0.0.1"], false, true),
            gate_iface(&["127.0.0.1"], true, false),
        ] {
            assert!(
                !pairing_source_allowed(std::slice::from_ref(&iface), "127.0.0.1".parse().unwrap()),
                "a known public/opted-out loopback interface is still excluded"
            );
        }
    }

    #[test]
    fn store_round_trips_and_forgets() {
        let dir = std::env::temp_dir().join(format!("lan-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = LanStore::new(&dir);
        let k1 = s.presence_key().unwrap();
        assert_eq!(s.presence_key().unwrap(), k1, "the presence key is stable once made");
        let h = Hello { presence_key: [4; 32], port: 47821, addrs: vec![HelloAddr { ip: "10.8.0.2".parse().unwrap(), class: Class::PointToPoint }] };
        s.learn("Laptop", &h);
        assert_eq!(s.dial_order("laptop"), vec!["10.8.0.2:47821".parse::<SocketAddr>().unwrap()]);
        s.mark_ok("laptop", "[::ffff:192.168.1.4]:47821".parse().unwrap());
        assert_eq!(s.dial_order("laptop")[0], "192.168.1.4:47821".parse::<SocketAddr>().unwrap());
        assert_eq!(s.known().len(), 1);
        s.forget("LAPTOP");
        assert!(s.dial_order("laptop").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// dovm as it is: eth0, docker0 (172.17.0.1/16), a Docker network, veths
    /// and the overlay.
    fn dovm_ifaces() -> Vec<Interface> {
        let ether = Flags { up: true, loopback: false, multicast: true, broadcast: true, point_to_point: false };
        let tun = Flags { up: true, loopback: false, multicast: false, broadcast: false, point_to_point: true };
        let lo = Flags { up: true, loopback: true, multicast: false, broadcast: false, point_to_point: false };
        let i = |name: &str, flags: Flags, addrs: &[(&str, u8)]| Interface {
            index: 1,
            name: name.into(),
            flags,
            addrs: addrs.iter().map(|(ip, prefix)| Addr { ip: ip.parse().unwrap(), prefix: *prefix }).collect(),
            opted_out: false,
            public_network: false,
        };
        vec![
            i("lo", lo, &[("127.0.0.1", 8), ("::1", 128)]),
            i("eth0", ether, &[("162.35.114.254", 25), ("2a01:4f9:aaaa::2", 64)]),
            i("br-54f0cc529191", ether, &[("172.18.0.1", 16), ("fe80::c17:edff:fe34:ed32", 64)]),
            i("docker0", ether, &[("172.17.0.1", 16)]),
            i("vetha1ae175", ether, &[("fe80::b0a8:73ff:fe5d:bcf4", 64)]),
            i("tunlion0", tun, &[("198.19.146.231", 32), ("fdf1:1af7:c30d:bf95:7742:2ad9:809a:f390", 128)]),
        ]
    }

    /// The hello offers the shared network's addresses only: never the
    /// docker bridge (172.17.0.1 is on many hosts), a Docker network, a
    /// veth, the overlay or the loopback.
    #[test]
    fn the_hello_offers_only_shared_network_addresses() {
        let h = hello_from(dovm_ifaces(), [1; 32], 47821, &Membership::default());
        let ips: Vec<String> = h.addrs.iter().map(|a| a.ip.to_string()).collect();
        assert_eq!(ips, vec!["162.35.114.254", "2a01:4f9:aaaa::2"]);
        // `include` names the bridge back in.
        let h = hello_from(dovm_ifaces(), [1; 32], 47821, &Membership::parse(r#"{"m":"only","i":"eth0,docker0"}"#));
        let ips: Vec<String> = h.addrs.iter().map(|a| a.ip.to_string()).collect();
        assert_eq!(ips, vec!["162.35.114.254", "2a01:4f9:aaaa::2", "172.17.0.1"]);
    }

    /// build-1's record as dovm remembered it (2026-12-30): its docker0
    /// address and overlay addresses beside the real ones. Loading the file
    /// drops them, they are never dialed, and the next write leaves them out.
    #[test]
    fn remembered_addresses_that_are_not_candidates_are_purged_at_load() {
        let dir = std::env::temp_dir().join(format!("lan-store-purge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = |ip: &str, class: &str| json!({"ip": ip, "port": 47821, "class": class, "seen": unix_now(), "ok": 0});
        let file = json!({"build-1": {"v": 1, "pk": "11".repeat(32), "port": 47821, "addrs": [
            rec("46.62.187.220", "shared"),
            rec("172.17.0.1", "shared"),
            rec("198.19.46.142", "p2p"),
            rec("2a01:4f9:3090:1c68::2", "shared"),
            rec("fdf1:1af7:c30d:4739:2fe6:9e19:e915:4b10", "p2p"),
            rec("169.254.3.3", "shared"),
        ], "path": {"ip": "172.17.0.2", "seen": unix_now()}}});
        std::fs::write(dir.join("lan-peers.json"), file.to_string()).unwrap();
        let mut s = LanStore::new(&dir);
        s.local = dovm_ifaces;
        let want: Vec<SocketAddr> = vec!["46.62.187.220:47821".parse().unwrap(), "[2a01:4f9:3090:1c68::2]:47821".parse().unwrap()];
        let mut order = s.dial_order("build-1");
        order.sort();
        assert_eq!(order, want);
        assert_eq!(s.load()["build-1"].path, None);
        s.mark_ok("build-1", "46.62.187.220:47821".parse().unwrap());
        let raw = std::fs::read_to_string(dir.join("lan-peers.json")).unwrap();
        for gone in ["172.17.0", "198.19.46.142", "fdf1:", "169.254."] {
            assert!(!raw.contains(gone), "{gone} written back: {raw}");
        }
        // A peer that still offers its bridge address is not remembered at it.
        s.learn("build-1", &Hello { presence_key: [1; 32], port: 47821, addrs: vec![HelloAddr { ip: "172.17.0.1".parse().unwrap(), class: Class::Shared }] });
        assert!(!std::fs::read_to_string(dir.join("lan-peers.json")).unwrap().contains("172.17.0.1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two endpoints on loopback: the dialer authenticates with the pair
    /// secret and the listener finds it among several held secrets; a dialer
    /// with a secret the listener does not hold is refused.
    #[tokio::test]
    async fn trial_mac_listener_admits_only_held_secrets() {
        let (lep, lport) = bind(0).unwrap();
        let held: Arc<dyn Fn() -> Vec<LanKey> + Send + Sync> = Arc::new(|| {
            vec![
                LanKey { name: "other".into(), secret: "11".repeat(32), fleet: false },
                LanKey { name: "laptop".into(), secret: "22".repeat(32), fleet: false },
            ]
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        spawn_accept(lep, held, None, Shutdown::new(), Arc::new(Mutex::new(Vec::new())), Arc::new(|_| true), tx.clone());
        let target: SocketAddr = format!("127.0.0.1:{lport}").parse().unwrap();

        let (dep, _) = bind(0).unwrap();
        let won = tokio::time::timeout(Duration::from_secs(8), dial(dep, LanKey { name: "desk".into(), secret: "22".repeat(32), fleet: false }, vec![target], tx.clone()))
            .await
            .unwrap();
        assert_eq!(won, Some(target));
        let mut names = Vec::new();
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(8), rx.recv()).await.unwrap() {
                Some(Ev::Lan(LanEvent::Linked { name, dialer, .. })) => names.push((name, dialer)),
                other => panic!("unexpected {other:?}"),
            }
        }
        names.sort();
        assert_eq!(names, vec![("desk".to_string(), true), ("laptop".to_string(), false)]);

        // (Linked events carry unread transports; dropping them here starts
        // their readers, as an unannounced UnreadTransport does.)
        let (bad, _) = bind(0).unwrap();
        let lost = tokio::time::timeout(Duration::from_secs(8), dial(bad, LanKey { name: "x".into(), secret: "33".repeat(32), fleet: false }, vec![target], tx))
            .await
            .unwrap();
        assert_eq!(lost, None, "a secret the listener does not hold never links");
    }

    /// The ordering the loops rely on: a frame the peer sends the moment the
    /// link is up is not delivered before the link is announced, and after
    /// announce it arrives behind the ready event. (The failure this pins: a
    /// one-shot's file-offer reached the daemon before the link existed and
    /// was dropped.)
    #[tokio::test]
    async fn lan_link_frames_wait_for_announce() {
        let (lep, lport) = bind(0).unwrap();
        let held: Arc<dyn Fn() -> Vec<LanKey> + Send + Sync> =
            Arc::new(|| vec![LanKey { name: "desk".into(), secret: "44".repeat(32), fleet: false }]);
        let (atx, mut arx) = tokio::sync::mpsc::unbounded_channel();
        spawn_accept(lep, held, None, Shutdown::new(), Arc::new(Mutex::new(Vec::new())), Arc::new(|_| true), atx.clone());
        let (dtx, mut drx) = tokio::sync::mpsc::unbounded_channel();
        let (dep, _) = bind(0).unwrap();
        let target: SocketAddr = format!("127.0.0.1:{lport}").parse().unwrap();
        let key = LanKey { name: "laptop".into(), secret: "44".repeat(32), fleet: false };
        assert!(tokio::time::timeout(Duration::from_secs(8), dial(dep, key, vec![target], dtx.clone())).await.unwrap().is_some());
        // Dialer: announce its side and send a control frame at once.
        let Some(Ev::Lan(LanEvent::Linked { transport: dt, .. })) = tokio::time::timeout(Duration::from_secs(8), drx.recv()).await.unwrap() else {
            panic!("dialer did not link")
        };
        dt.announce(&dtx, |t| Ev::DirectReady("d".into(), t, ROUTE_LAN));
        let Some(Ev::DirectReady(_, dtrans, _)) = drx.recv().await else { panic!("no dialer ready") };
        dtrans.send_control(&json!({"type": "file-offer", "probe": 1})).await.unwrap();
        // Acceptor: the link event comes first, and nothing else until announce.
        let Some(Ev::Lan(LanEvent::Linked { transport: at, pid, attempt, .. })) = tokio::time::timeout(Duration::from_secs(8), arx.recv()).await.unwrap() else {
            panic!("acceptor did not link")
        };
        let expected_source = at.transport().source_id().expect("LAN primary has a source");
        assert_eq!(at.transport().attempt_id(), Some(attempt));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), arx.recv()).await.is_err(),
            "a frame was delivered before the link was announced"
        );
        at.announce(&atx, |t| Ev::DirectReady(pid.clone(), t, ROUTE_LAN));
        assert!(matches!(arx.recv().await, Some(Ev::DirectReady(..))), "the ready event comes first");
        match tokio::time::timeout(Duration::from_secs(5), arx.recv()).await.unwrap() {
            Some(Ev::Sourced { pid: envelope_pid, source, inner }) => {
                assert_eq!(envelope_pid, pid);
                assert_eq!(source, expected_source, "the frame keeps its announced source");
                let Ev::Control(p, v) = *inner else {
                    panic!("the sourced frame is not a control frame")
                };
                assert_eq!(p, pid);
                assert_eq!(v["type"], "file-offer");
                assert_eq!(v["probe"], 1);
            }
            other => panic!("expected the peer's frame, got {other:?}"),
        }
    }

    /// Cancellation is a `LanService::shutdown`: every accept, frame, discovery
    /// receiver and ticker task must be joined, and the listener's UDP port
    /// must be free again. A surviving task is an orphan pair service that can
    /// keep beacons or an accepted link alive after the command returned.
    #[tokio::test]
    async fn shutdown_joins_every_pair_service_task_and_frees_the_listener() {
        let dir = std::env::temp_dir().join(format!(
            "lan-shutdown-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let (pair_tx, _pair_rx) = tokio::sync::mpsc::channel(2);
        let svc = LanService::start(
            &dir,
            Options { serve: true, pairing: Some([9; 16]), ..Default::default() },
            Arc::new(Vec::<LanKey>::new),
            Some(pair_tx),
            None,
            tx,
        )
        .await
        .expect("pairing service starts");
        let port = svc.port;
        assert_ne!(port, 0, "the listener actually bound a UDP port");
        let tasks = svc.tasks.clone();
        assert!(!tasks.lock().unwrap().is_empty(), "the service owns tasks to join");

        svc.shutdown().await;

        assert!(tasks.lock().unwrap().is_empty(), "every service task joined");
        let mut freed = false;
        for _ in 0..40 {
            if std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).is_ok() {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(freed, "listener port {port} stayed bound after shutdown");
        // A consumed LanService has no second shutdown call. Repeated cancel
        // is exercised at the HostHandle seam, where ownership is optional.
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression for the check-then-register gap: the accept parent has spawned
    /// its child and is paused before registration; shutdown stops and takes its
    /// first snapshot in that gap. The child must still be registered into the
    /// same owned vector, then joined, so shutdown cannot return before the
    /// child's destructor ran and the listener port is free.
    #[tokio::test]
    async fn shutdown_owns_accept_child_registered_after_stop_snapshot() {
        use std::sync::atomic::Ordering;

        let dir = std::env::temp_dir().join(format!(
            "lan-shutdown-seam-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let held: Arc<dyn Fn() -> Vec<LanKey> + Send + Sync> = Arc::new(|| {
            vec![LanKey { name: "peer".into(), secret: "55".repeat(32), fleet: false }]
        });
        let svc = LanService::start(
            &dir,
            Options { serve: true, ..Default::default() },
            held,
            None,
            None,
            tx,
        )
        .await
        .expect("service starts");
        let port = svc.port;
        let tasks = svc.tasks.clone();
        let seam = accept_seam::install(port);
        // Also releases the seam waits if an assertion panics before the
        // explicit notify sequence below.
        let _seam_release = ReleaseSeamOnDrop(seam.clone());

        let (dep, _) = bind(0).unwrap();
        let target: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let (dtx, _drx) = tokio::sync::mpsc::unbounded_channel();
        let dialer = tokio::spawn(async move {
            let key = LanKey { name: "peer".into(), secret: "55".repeat(32), fleet: false };
            let _ = tokio::time::timeout(Duration::from_secs(8), dial(dep, key, vec![target], dtx)).await;
        });

        tokio::time::timeout(Duration::from_secs(8), seam.after_spawn.notified())
            .await
            .expect("the accept parent reached registration");
        tokio::time::timeout(Duration::from_secs(8), seam.child_started.notified())
            .await
            .expect("the accept child reached its gate");

        let stopping = tokio::spawn(svc.shutdown());
        tokio::time::timeout(Duration::from_secs(8), seam.shutdown_snapshot.notified())
            .await
            .expect("shutdown took its first snapshot");

        // The snapshot is already taken. Let the parent publish its child; the
        // shutdown loop must take that later registration on a following pass.
        seam.release_register.notify_one();
        tokio::time::timeout(Duration::from_secs(8), seam.parent_done.notified())
            .await
            .expect("the accept parent exited after registering");
        seam.release_shutdown.notify_one();

        tokio::time::timeout(Duration::from_secs(8), stopping)
            .await
            .expect("shutdown finished")
            .expect("shutdown task did not panic");
        accept_seam::remove(port);

        assert_eq!(seam.stopped_at_register.load(Ordering::SeqCst), 1, "the child took the stopped abort->push->join path");
        assert_eq!(seam.registered.load(Ordering::SeqCst), 1, "the child was registered into shutdown's owned set");
        assert_eq!(seam.child_drops.load(Ordering::SeqCst), 1, "the accept child's drop marker ran before shutdown returned");
        assert!(tasks.lock().unwrap().is_empty(), "every owned task joined");

        // The client end must not outlive the assertion and keep a connection
        // alive; the listener's own endpoint is the single owner tested here.
        dialer.abort();
        let _ = dialer.await;
        let mut freed = false;
        for _ in 0..40 {
            if std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).is_ok() {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(freed, "listener port {port} stayed bound after shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Is local discovery on? `network.transports` is `auto` (the default) or a
/// list that includes `lan`.
pub fn enabled(ctx: &crate::TransportContext) -> bool {
    let v = ctx.setting("network.transports", None).unwrap_or_else(|| "auto".into());
    let v = v.trim().to_ascii_lowercase();
    v.is_empty() || v == "auto" || v.split(',').any(|t| t.trim() == "lan")
}

/// The user's interface membership (`only`/`include`/`avoid`), device-wide.
pub fn membership(ctx: &crate::TransportContext) -> Membership {
    Membership::parse(&ctx.membership(None))
}

/// The user's per-interface opt-out (`network.lan-skip`).
pub fn skip(ctx: &crate::TransportContext) -> Skip {
    Skip(ctx.setting("network.lan-skip", None).unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
}
