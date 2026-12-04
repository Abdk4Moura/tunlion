//! The imperative shell around `dns`: builds the served zone from the verified
//! name table, the owner's mesh name, and the host checks that need I/O (the
//! hosts file, upstream DNS), and registers the mesh domain with the OS.
//!
//! Fail closed for bare names: a bare name is served only after the upstream
//! check answered that it does not exist there. An unsettled check (offline,
//! no nameserver) keeps the last settled answer; a name never settled is not
//! served bare until it is, and `<name>.<mesh>` resolves meanwhile.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::dns::{self, Entry, Upstream, Zone};
use super::gate::HostAccess;
use crate::host::LogSink;

/// How long an upstream answer about a name is trusted.
const CHECKED_FOR: Duration = Duration::from_secs(600);
/// How soon an unsettled check is retried.
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// One upstream query's wait.
const QUERY_WAIT: Duration = Duration::from_millis(1200);
/// Periodic rebuild: picks up a new mesh name and retries unsettled checks.
const REBUILD_EVERY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    checked: HashMap<String, (Upstream, Instant)>,
    /// What the OS was last told: `Some(mesh)` once registration ran.
    registered: Option<Option<String>>,
}

pub(crate) struct NameService {
    /// The kernel TUN's name; `None` on the userspace netstack, where there is
    /// no route to the responder and so nothing to register with the OS.
    dev: Option<String>,
    access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    pub(crate) log: Arc<dyn LogSink>,
    zone: RwLock<(u64, Zone)>,
    seq: AtomicU64,
    state: Mutex<State>,
}

impl NameService {
    pub(crate) fn new(dev: Option<String>, access: Arc<dyn Fn() -> HostAccess + Send + Sync>, log: Arc<dyn LogSink>) -> NameService {
        NameService { dev, access, log, zone: RwLock::new((0, Zone::default())), seq: AtomicU64::new(0), state: Mutex::new(State::default()) }
    }

    /// The zone served now.
    pub(crate) fn zone(&self) -> Zone {
        self.zone.read().map(|z| z.1.clone()).unwrap_or_default()
    }

    /// Rebuild from `entries` off the caller's task. A rebuild that finishes
    /// after a newer one never replaces it.
    pub(crate) fn refresh(self: &Arc<Self>, entries: Vec<Entry>) {
        if let Ok(mut st) = self.state.lock() {
            st.entries = entries;
        }
        self.rebuild_soon();
    }

    fn rebuild_soon(self: &Arc<Self>) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let me = self.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || me.rebuild(seq));
        }
    }

    /// Keep the zone current: a mesh name signed elsewhere arrives by gossip,
    /// and an unsettled check needs a retry. Ends with the endpoint.
    pub(crate) fn spawn_rebuilder(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        let weak = Arc::downgrade(self);
        let rt = tokio::runtime::Handle::try_current().ok()?;
        Some(rt.spawn(async move {
            loop {
                tokio::time::sleep(REBUILD_EVERY).await;
                let Some(me) = weak.upgrade() else { return };
                me.rebuild_soon();
            }
        }))
    }

    fn rebuild(&self, seq: u64) {
        let mesh = (self.access)().store.as_deref().and_then(crate::access_store::current_mesh_name);
        let hosts = read_hosts_names();
        let (servers, search) = read_resolv_conf();
        let entries = self.state.lock().map(|st| st.entries.clone()).unwrap_or_default();
        let labels: BTreeSet<String> = entries.iter().map(|e| dns::canonical(&e.name)).collect();
        let now = Instant::now();
        let stale: Vec<String> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            labels
                .iter()
                .filter(|l| !hosts.contains(*l))
                .filter(|l| match st.checked.get(*l) {
                    Some((Upstream::Unknown, at)) => now.duration_since(*at) >= RETRY_AFTER,
                    Some((_, at)) => now.duration_since(*at) >= CHECKED_FOR,
                    None => true,
                })
                .cloned()
                .collect()
        };
        let fresh: Vec<(String, Upstream)> =
            stale.into_iter().map(|l| (l.clone(), check_upstream(&l, &servers, &search, mesh.as_deref()))).collect();
        let shadowed: BTreeSet<String> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (l, v) in fresh {
                // An unsettled answer never replaces a settled one; it only
                // schedules the retry.
                let keep = match (v, st.checked.get(&l)) {
                    (Upstream::Unknown, Some((prev, _))) if *prev != Upstream::Unknown => *prev,
                    _ => v,
                };
                st.checked.insert(l, (keep, now));
            }
            labels
                .iter()
                .filter(|l| hosts.contains(*l) || !matches!(st.checked.get(*l), Some((Upstream::Absent, _))))
                .cloned()
                .collect()
        };
        let zone = Zone::new(mesh.as_deref(), entries, &shadowed);
        for (name, why) in zone.unserved() {
            self.log.debug(&format!("  names: '{name}' not served: {why}"));
        }
        if let Ok(mut z) = self.zone.write() {
            if seq >= z.0 {
                *z = (seq, zone);
            }
        }
        let Some(dev) = &self.dev else { return };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.registered.as_ref() != Some(&mesh) {
            match register(dev, mesh.as_deref()) {
                Ok(()) => {
                    match &mesh {
                        Some(m) => self.log.say(&format!("  device names: `<device>` and `<device>.{m}` resolve on this host")),
                        None => self.log.debug("  device names: no mesh name set (`tunlion set mesh-name <name>`)"),
                    }
                    st.registered = Some(mesh);
                }
                Err(e) => {
                    self.log.say(&format!("  device names are not registered with the system resolver: {e}"));
                    // Do not retry every rebuild; a new mesh name tries again.
                    st.registered = Some(mesh);
                }
            }
        }
    }
}

/// Names the hosts file gives (outside the legacy tunlion block).
fn read_hosts_names() -> BTreeSet<String> {
    std::fs::read_to_string(hosts_path()).map(|t| dns::hosts_file_names(&t, dns::LEGACY_HOSTS_BEGIN)).unwrap_or_default()
}

fn hosts_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        std::path::PathBuf::from(root).join("System32\\drivers\\etc\\hosts")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/etc/hosts")
    }
}

/// The upstream servers and search domains. systemd-resolved's own upstream
/// list is preferred: its stub (127.0.0.53) would answer from every source,
/// this responder included.
fn read_resolv_conf() -> (Vec<IpAddr>, Vec<String>) {
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            return dns::resolv_conf(&text);
        }
    }
    (Vec::new(), Vec::new())
}

/// Does `name` exist in the host's upstream DNS as a domain (a top-level
/// domain such as `dev`)? Asks for its SOA and NS records.
pub fn public_domain_check(name: &str) -> Upstream {
    let (servers, _) = read_resolv_conf();
    let responses: Vec<_> = [dns::TYPE_SOA, dns::TYPE_NS].iter().map(|t| ask_upstream(&dns::canonical(name), *t, &servers)).collect();
    dns::upstream_verdict(&responses)
}

/// Ask the upstream servers about `label` and its search-domain forms.
fn check_upstream(label: &str, servers: &[IpAddr], search: &[String], mesh: Option<&str>) -> Upstream {
    let mut responses = Vec::new();
    for name in dns::shadow_queries(label, search, mesh) {
        for qtype in [dns::TYPE_A, dns::TYPE_AAAA] {
            responses.push(ask_upstream(&name, qtype, servers));
        }
    }
    dns::upstream_verdict(&responses)
}

/// One query, to the first server that answers.
fn ask_upstream(name: &str, qtype: u16, servers: &[IpAddr]) -> Option<dns::Response> {
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).ok()?;
    let id = u16::from_be_bytes(id);
    let query = dns::build_query(id, &format!("{name}."), qtype).ok()?;
    for server in servers {
        let bind: SocketAddr = if server.is_ipv6() { "[::]:0".parse().ok()? } else { "0.0.0.0:0".parse().ok()? };
        let Ok(sock) = UdpSocket::bind(bind) else { continue };
        if sock.set_read_timeout(Some(QUERY_WAIT)).is_err() || sock.connect(SocketAddr::new(*server, 53)).is_err() {
            continue;
        }
        if sock.send(&query).is_err() {
            continue;
        }
        let mut buf = [0u8; 1500];
        let deadline = Instant::now() + QUERY_WAIT;
        while Instant::now() < deadline {
            let Ok(n) = sock.recv(&mut buf) else { break };
            match dns::parse_response(&buf[..n]) {
                Ok(r) if r.id == id => return Some(r),
                _ => continue,
            }
        }
    }
    None
}

/// Remove the hosts-file block earlier versions wrote, once, keeping every
/// other line byte for byte. Silent when there is none or it cannot be written.
pub(crate) fn remove_legacy_hosts_block(log: &dyn LogSink) {
    let path = hosts_path();
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let Some(clean) = dns::strip_legacy_hosts_block(&text) else { return };
    match std::fs::write(&path, clean) {
        Ok(()) => log.debug("  names: removed the old tunlion block from the hosts file"),
        Err(e) => log.say(&format!(
            "  the hosts file still holds an old tunlion block ({e}); remove the lines between `{}` and `{}`",
            dns::LEGACY_HOSTS_BEGIN,
            dns::LEGACY_HOSTS_END
        )),
    }
}

/// Point the OS at the responder for the mesh domain, with the mesh name as a
/// search domain (which is what resolves a bare `dovm`). `None` withdraws it.
#[cfg(target_os = "linux")]
fn register(dev: &str, mesh: Option<&str>) -> Result<(), String> {
    // systemd-resolved, per link: only queries under the mesh name (and bare
    // names, through the search domain) reach the responder, and the link never
    // becomes a default DNS route. Without resolved nothing is registered:
    // rewriting resolv.conf would fight its owner (NetworkManager, dhclient)
    // and put every lookup through this responder.
    let plan: Vec<Vec<String>> = match mesh {
        Some(m) => vec![
            vec!["dns".into(), dev.into(), dns::RESPONDER_V6.to_string()],
            vec!["domain".into(), dev.into(), m.into()],
            vec!["default-route".into(), dev.into(), "false".into()],
        ],
        None => vec![vec!["revert".into(), dev.into()]],
    };
    for args in plan {
        super::tun::raise_net_admin_ambient();
        let out = super::command("resolvectl")
            .args(&args)
            .output()
            .map_err(|e| format!("systemd-resolved is required (resolvectl: {e}); use `tunlion ssh` or the proxy meanwhile"))?;
        if !out.status.success() {
            return Err(format!("resolvectl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    Ok(())
}

/// macOS: one volatile dynamic-store key naming the responder for the mesh
/// domain (also a search domain), through the network helper when not root.
#[cfg(target_os = "macos")]
fn register(_dev: &str, mesh: Option<&str>) -> Result<(), String> {
    super::tun::set_mesh_dns(mesh).map_err(|e| format!("{e:#}"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn register(_dev: &str, _mesh: Option<&str>) -> Result<(), String> {
    Err("not supported on this system yet; use `tunlion ssh` or the proxy".into())
}
