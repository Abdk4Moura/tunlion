//! The imperative shell around `dns`: builds the served zone from the verified
//! name table, the owner's mesh name, and the host checks that need I/O (the
//! hosts file, the system resolver), and registers the mesh domain with the OS.
//!
//! Fail closed for bare names: a bare name is served only after the system
//! resolver answered that the name does not exist elsewhere. An unsettled
//! check (offline, no nameserver) keeps the last settled answer, which is
//! persisted across restarts; a name never settled is not served bare until it
//! is, and `<name>.<mesh>` resolves meanwhile.
//!
//! Rebuilds are single-flight: a refresh while one runs marks it to run once
//! more, so they never pile up behind slow lookups, and the OS registration
//! always follows the newest inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::dns::{self, Entry, Upstream, Zone};
use super::gate::HostAccess;
use crate::host::LogSink;

/// How long a settled "absent elsewhere" is trusted before it is re-checked:
/// the longest a host name that appears later can share a bare name with a
/// device (both answer) before the device yields.
const CHECKED_FOR: u64 = 120;
/// How soon a name that resolved elsewhere is checked again, so a device
/// takes its bare name back soon after the host's own one goes away.
const RESOLVED_RECHECK: u64 = 60;
/// How soon an unsettled check is retried.
const RETRY_AFTER: u64 = 30;
/// Periodic rebuild: picks up a new mesh name and retries unsettled checks.
const REBUILD_EVERY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    /// name -> (verdict, unix seconds checked). Only settled verdicts persist.
    checked: BTreeMap<String, (Upstream, u64)>,
    reg: Reg,
}

/// The OS registration, as far as this daemon knows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reg {
    /// What the OS holds: `Some(Some(mesh))` registered, `Some(None)`
    /// withdrawn, `None` not yet applied.
    pub applied: Option<Option<String>>,
    /// The last failure (unix seconds, attempts), for the retry backoff.
    pub failed: Option<(u64, u32)>,
    /// The last line said about it, so each state is reported once.
    pub said: Option<String>,
}

/// How long to wait after `attempts` failures before trying again.
pub(crate) fn backoff(attempts: u32) -> u64 {
    (30u64 << attempts.min(5)).min(600)
}

/// What the OS should hold: the mesh name, unless this host already resolves
/// a domain it would capture (then nothing). Pure.
pub(crate) fn desired(mesh: Option<&str>, taken: Option<&str>) -> Option<String> {
    mesh.filter(|_| taken.is_none()).map(str::to_string)
}

/// Whether to apply `want` now. Pure.
pub(crate) fn due(reg: &Reg, want: &Option<String>, now: u64) -> bool {
    match reg.failed {
        Some((at, n)) => now >= at.saturating_add(backoff(n)),
        None => reg.applied.as_ref() != Some(want),
    }
}

/// The host's domains without our own `b.<mesh>`, which a crashed daemon may
/// have left on the search list: it must never count as the host's. Pure.
pub(crate) fn without_ours(mut domains: Vec<String>, mesh: Option<&str>) -> Vec<String> {
    if let Some(m) = mesh {
        let ours = dns::bare_domain(m);
        domains.retain(|d| dns::canonical(d.trim_start_matches('~')) != ours);
    }
    domains
}

pub(crate) struct NameService {
    /// The kernel TUN's name; `None` on the userspace netstack, where there is
    /// no route to the responder and so nothing to register with the OS.
    dev: Option<String>,
    access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    pub(crate) log: Arc<dyn LogSink>,
    /// Where settled verdicts persist (`None`: memory only).
    cache: Option<PathBuf>,
    zone: RwLock<Zone>,
    state: Mutex<State>,
    running: AtomicBool,
    again: AtomicBool,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl NameService {
    pub(crate) fn new(
        dev: Option<String>,
        access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
        log: Arc<dyn LogSink>,
        cache: Option<PathBuf>,
    ) -> NameService {
        let checked = cache.as_deref().map(load_checked).unwrap_or_default();
        NameService {
            dev,
            access,
            log,
            cache,
            zone: RwLock::new(Zone::default()),
            state: Mutex::new(State { checked, ..State::default() }),
            running: AtomicBool::new(false),
            again: AtomicBool::new(false),
        }
    }

    /// The zone served now.
    pub(crate) fn zone(&self) -> Zone {
        self.zone.read().map(|z| z.clone()).unwrap_or_default()
    }

    /// Rebuild from `entries` off the caller's task.
    pub(crate) fn refresh(self: &Arc<Self>, entries: Vec<Entry>) {
        if let Ok(mut st) = self.state.lock() {
            st.entries = entries;
        }
        self.rebuild_soon();
    }

    fn rebuild_soon(self: &Arc<Self>) {
        // Single flight: a rebuild already running picks this one up.
        if self.running.swap(true, Ordering::AcqRel) {
            self.again.store(true, Ordering::Release);
            return;
        }
        let me = self.clone();
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.running.store(false, Ordering::Release);
            return;
        };
        rt.spawn_blocking(move || {
            loop {
                me.again.store(false, Ordering::Release);
                me.rebuild();
                if !me.again.swap(false, Ordering::AcqRel) {
                    break;
                }
            }
            me.running.store(false, Ordering::Release);
            // A refresh that arrived between the last check and the store.
            if me.again.swap(false, Ordering::AcqRel) {
                me.rebuild_soon();
            }
        });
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

    fn rebuild(&self) {
        let now = now_secs();
        let raw_mesh = (self.access)().store.as_deref().and_then(|s| crate::access_store::current_mesh_name(s, now));
        let hosts = read_hosts_names();
        let search = host_search_domains();
        let entries = self.state.lock().map(|st| st.entries.clone()).unwrap_or_default();
        let labels: BTreeSet<String> = entries.iter().map(|e| dns::canonical(&e.name)).collect();
        let stale: Vec<String> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            labels
                .iter()
                .filter(|l| !hosts.contains(*l))
                .filter(|l| match st.checked.get(*l) {
                    Some((Upstream::Unknown, at)) => now.saturating_sub(*at) >= RETRY_AFTER,
                    Some((Upstream::Resolves, at)) => now.saturating_sub(*at) >= RESOLVED_RECHECK,
                    Some((Upstream::Absent, at)) => now.saturating_sub(*at) >= CHECKED_FOR,
                    None => true,
                })
                .cloned()
                .collect()
        };
        let fresh: Vec<(String, Upstream)> =
            stale.into_iter().map(|l| (l.clone(), check_elsewhere(&l, &search, raw_mesh.as_deref()))).collect();
        let shadowed: BTreeSet<String> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut changed = false;
            for (l, v) in fresh {
                // An unsettled answer never replaces a settled one; it only
                // schedules the retry.
                let keep = match (v, st.checked.get(&l)) {
                    (Upstream::Unknown, Some((prev, _))) if *prev != Upstream::Unknown => *prev,
                    _ => v,
                };
                changed |= keep != Upstream::Unknown;
                st.checked.insert(l, (keep, now));
            }
            if changed {
                if let Some(path) = &self.cache {
                    save_checked(path, &st.checked);
                }
            }
            labels
                .iter()
                .filter(|l| hosts.contains(*l) || !matches!(st.checked.get(*l), Some((Upstream::Absent, _))))
                .cloned()
                .collect()
        };
        let zone = Zone::new(raw_mesh.as_deref(), entries, &shadowed);
        for (name, why) in zone.unserved() {
            self.log.debug(&format!("  names: '{name}' not served: {why}"));
        }
        // Only the validated name the zone holds ever reaches the OS.
        let mesh = zone.mesh().map(str::to_string);
        if let Ok(mut z) = self.zone.write() {
            *z = zone;
        }
        let Some(dev) = &self.dev else { return };
        // Checked on every rebuild (every 30 s, and on every refresh), so a
        // move to a network that uses the mesh name, or away from it, takes
        // effect without a restart.
        let domains = without_ours(host_domains(dev, &search), mesh.as_deref());
        let taken = mesh.as_deref().and_then(|m| dns::domain_taken(m, &domains).map(str::to_string));
        let want = desired(mesh.as_deref(), taken.as_deref());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !due(&st.reg, &want, now) {
            return;
        }
        let line = match register(dev, want.as_deref()) {
            Ok(()) => {
                st.reg.applied = Some(want.clone());
                st.reg.failed = None;
                match (&mesh, &taken) {
                    (Some(m), Some(d)) => format!("  device names are not registered: this host already resolves {d}, which the mesh name {m} would capture"),
                    (Some(m), None) => format!("  device names: `<device>` and `<device>.{m}` resolve on this host"),
                    (None, _) => "  device names: no mesh name set (`tunlion set mesh-name <name>`)".to_string(),
                }
            }
            Err(e) => {
                if want.is_some() {
                    let _ = register(dev, None);
                }
                st.reg.applied = None;
                let n = st.reg.failed.map_or(0, |(_, n)| n) + 1;
                st.reg.failed = Some((now, n));
                format!("  device names are not registered with the system resolver: {e}")
            }
        };
        if st.reg.said.as_deref() != Some(line.as_str()) {
            if mesh.is_none() { self.log.debug(&line) } else { self.log.say(&line) }
            st.reg.said = Some(line);
        }
    }
}

impl Drop for NameService {
    /// A root macOS daemon registered the key itself: withdraw it with the
    /// endpoint (a helper session withdraws its own when it closes; a Linux
    /// link's DNS settings go with the link). This is one short blocking call
    /// (scutil) at shutdown, on whichever thread drops the endpoint.
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let (Some(dev), Ok(st)) = (&self.dev, self.state.lock()) {
            if matches!(st.reg.applied, Some(Some(_))) {
                let _ = register(dev, None);
            }
        }
    }
}

fn load_checked(path: &std::path::Path) -> BTreeMap<String, (Upstream, u64)> {
    let Ok(text) = std::fs::read_to_string(path) else { return BTreeMap::new() };
    let Ok(v) = serde_json::from_str::<BTreeMap<String, (String, u64)>>(&text) else { return BTreeMap::new() };
    v.into_iter()
        .filter_map(|(k, (verdict, at))| match verdict.as_str() {
            "absent" => Some((k, (Upstream::Absent, at))),
            "resolves" => Some((k, (Upstream::Resolves, at))),
            _ => None,
        })
        .collect()
}

fn save_checked(path: &std::path::Path, checked: &BTreeMap<String, (Upstream, u64)>) {
    let v: BTreeMap<&String, (&str, u64)> = checked
        .iter()
        .filter_map(|(k, (verdict, at))| match verdict {
            Upstream::Absent => Some((k, ("absent", *at))),
            Upstream::Resolves => Some((k, ("resolves", *at))),
            Upstream::Unknown => None,
        })
        .collect();
    if let Ok(text) = serde_json::to_string(&v) {
        let tmp = path.with_extension("tmp");
        if write_owner_only(&tmp, text.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// Write a state file only its owner can read or write, whatever the umask:
/// the device names it holds are this mesh's business.
fn write_owner_only(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)
}

/// Names the hosts file gives.
fn read_hosts_names() -> BTreeSet<String> {
    std::fs::read_to_string(hosts_path()).map(|t| dns::hosts_file_names(&t)).unwrap_or_default()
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

/// The resolv.conf this host's own lookups use: systemd-resolved's full list
/// (every link's search domains) where it runs, else /etc/resolv.conf. macOS
/// reads only /etc/resolv.conf.
fn read_resolv_conf() -> (Vec<IpAddr>, Vec<String>) {
    #[cfg(target_os = "linux")]
    let paths = ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"];
    #[cfg(not(target_os = "linux"))]
    let paths = ["/etc/resolv.conf"];
    for path in paths {
        if let Ok(text) = std::fs::read_to_string(path) {
            let (servers, search) = dns::resolv_conf(&text);
            // Never our own responder, nor anything in the overlay.
            let servers = servers
                .into_iter()
                .filter(|ip| match ip {
                    IpAddr::V6(a) => !filament_overlay::prefix_contains_v6(a),
                    IpAddr::V4(a) => !filament_overlay::prefix_contains_v4(a),
                })
                .collect();
            return (servers, search);
        }
    }
    (Vec::new(), Vec::new())
}

fn host_search_domains() -> Vec<String> {
    read_resolv_conf().1
}

/// Every domain this host resolves by itself, not counting link `dev` (ours).
/// Linux with systemd-resolved: every other link's routing and search domains
/// and the global ones, read per link so our own registration never counts.
/// Elsewhere: the resolv.conf search list.
fn host_domains(dev: &str, search: &[String]) -> Vec<String> {
    #[cfg(target_os = "linux")]
    if let Ok(o) = super::command("resolvectl").arg("domain").output() {
        if o.status.success() {
            return dns::resolvectl_domains(&String::from_utf8_lossy(&o.stdout), dev);
        }
    }
    let _ = dev;
    search.to_vec()
}

/// Does `label` resolve anywhere else on this host: as a single-label name
/// in the upstream DNS, or under one of the host's own search domains (the
/// mesh excluded)? The search forms are asked through the system resolver, so
/// each goes where the host's own lookups for it go (split DNS, the hosts
/// file). The single-label form is asked of the upstream servers directly:
/// systemd-resolved answers every single-label lookup with a temporary
/// failure, which would never settle. The hosts file is checked separately.
fn check_elsewhere(label: &str, search: &[String], mesh: Option<&str>) -> Upstream {
    let (servers, _) = read_resolv_conf();
    let mut forms = dns::shadow_queries(label, search, mesh).into_iter();
    let root = forms.next().unwrap_or_default();
    let root_answers: Vec<_> = [dns::TYPE_A, dns::TYPE_AAAA].iter().map(|t| ask_upstream(&root, *t, &servers)).collect();
    let mut verdicts = vec![dns::upstream_verdict(&root_answers)];
    verdicts.extend(forms.map(|n| system_lookup(&format!("{n}."))));
    dns::fold_verdicts(&verdicts)
}

/// One absolute name through the system resolver. Pure apart from the call.
#[cfg(unix)]
fn system_lookup(name: &str) -> Upstream {
    let Ok(c) = std::ffi::CString::new(name) else { return Upstream::Unknown };
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: a valid C string, null service and hints, an out pointer that
    // is freed below whenever the call succeeded.
    let rc = unsafe { libc::getaddrinfo(c.as_ptr(), std::ptr::null(), std::ptr::null(), &mut res) };
    if rc == 0 {
        unsafe { libc::freeaddrinfo(res) };
        return Upstream::Resolves;
    }
    gai_verdict(rc)
}

/// A getaddrinfo failure: "no such name" settles it, anything else does not.
#[cfg(unix)]
fn gai_verdict(rc: libc::c_int) -> Upstream {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let absent = rc == libc::EAI_NONAME || rc == libc::EAI_NODATA;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let absent = rc == libc::EAI_NONAME;
    if absent { Upstream::Absent } else { Upstream::Unknown }
}

#[cfg(not(unix))]
fn system_lookup(name: &str) -> Upstream {
    use std::net::ToSocketAddrs;
    match (name, 0).to_socket_addrs() {
        Ok(_) => Upstream::Resolves,
        Err(_) => Upstream::Unknown,
    }
}

/// Does `name` exist in the host's upstream DNS as a domain (a top-level
/// domain such as `dev`)? Asks for its SOA and NS records.
pub fn public_domain_check(name: &str) -> Upstream {
    let (servers, _) = read_resolv_conf();
    let responses: Vec<_> =
        [dns::TYPE_SOA, dns::TYPE_NS].iter().map(|t| ask_upstream(&dns::canonical(name), *t, &servers)).collect();
    dns::upstream_verdict(&responses)
}

/// The host's own domains (search and, on Linux, every link's routing and
/// search domains), for refusing a mesh name that would capture one.
pub fn host_domains_now() -> Vec<String> {
    host_domains(crate::mesh::IFNAME, &host_search_domains())
}

/// One query, to the first server that answers.
fn ask_upstream(name: &str, qtype: u16, servers: &[IpAddr]) -> Option<dns::Response> {
    use std::net::{SocketAddr, UdpSocket};
    const QUERY_WAIT: Duration = Duration::from_millis(1200);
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
        let deadline = std::time::Instant::now() + QUERY_WAIT;
        while std::time::Instant::now() < deadline {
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
/// other line byte for byte. Written to a sibling file and renamed over the
/// original (crash-safe); where rename cannot work (a bind-mounted file in a
/// container), one in-place write. Silent when there is no block.
pub(crate) fn remove_legacy_hosts_block(log: &dyn LogSink) {
    let path = hosts_path();
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let Some(clean) = dns::strip_legacy_hosts_block(&text) else { return };
    let tmp = path.with_extension("tunlion.tmp");
    let atomic = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        f.set_permissions(std::fs::metadata(&path)?.permissions())?;
        f.write_all(clean.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    let result = atomic.or_else(|_| {
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(&path, &clean)
    });
    match result {
        Ok(()) => log.debug("  names: removed the old tunlion block from the hosts file"),
        Err(e) => log.say(&format!(
            "  the hosts file still holds an old tunlion block ({e}); remove the lines between `{}` and `{}`",
            dns::LEGACY_HOSTS_BEGIN,
            dns::LEGACY_HOSTS_END
        )),
    }
}

/// Point the OS at the responder for the mesh domain (routing only) and add
/// `b.<mesh>` as a search domain (which is what resolves a bare `dovm`).
/// `None` withdraws it.
#[cfg(target_os = "linux")]
fn register(dev: &str, mesh: Option<&str>) -> Result<(), String> {
    // systemd-resolved accepts link changes only from root or through polkit;
    // CAP_NET_ADMIN is not enough. A non-root daemon registers nothing.
    if unsafe { libc::geteuid() } != 0 {
        // Nothing was registered, so there is nothing to withdraw.
        return match mesh {
            Some(_) => Err("on Linux this needs the daemon to run as root (the system service); names still work through the proxy and `tunlion ssh`".into()),
            None => Ok(()),
        };
    }
    // systemd-resolved, per link: only queries under the mesh name (and bare
    // names, through the search domain) reach the responder. `default-route
    // false` goes FIRST, so the link is never a default DNS route in between;
    // a failure part way reverts the link. Without resolved nothing is
    // registered: rewriting resolv.conf would fight its owner (NetworkManager,
    // dhclient) and put every lookup through this responder.
    let plan: Vec<Vec<String>> = match mesh {
        Some(m) => vec![
            vec!["default-route".into(), dev.into(), "false".into()],
            vec!["dns".into(), dev.into(), dns::RESPONDER_V6.to_string()],
            vec!["domain".into(), dev.into(), format!("~{m}"), dns::bare_domain(m)],
        ],
        None => vec![vec!["revert".into(), dev.into()]],
    };
    for args in &plan {
        super::tun::raise_net_admin_ambient();
        let out = super::command("resolvectl")
            .args(args)
            .output()
            .map_err(|e| format!("systemd-resolved is required (resolvectl: {e}); use `tunlion ssh` or the proxy meanwhile"));
        let failed = match out {
            Ok(o) if o.status.success() => None,
            Ok(o) => Some(format!("resolvectl {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => Some(e),
        };
        if let Some(e) = failed {
            if mesh.is_some() {
                let _ = super::command("resolvectl").args(["revert", dev]).output();
            }
            return Err(e);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_follows_the_host_and_retries_with_backoff() {
        // Taken by a host domain: nothing is wanted; free again: the mesh.
        assert_eq!(desired(Some("lab"), Some("office.lab")), None);
        assert_eq!(desired(Some("lab"), None), Some("lab".into()));
        assert_eq!(desired(None, None), None);
        let want = Some("lab".to_string());
        let mut reg = Reg::default();
        assert!(due(&reg, &want, 0), "never applied");
        reg.applied = Some(want.clone());
        assert!(!due(&reg, &want, 0), "applied and unchanged");
        // The host starts using the mesh name: withdrawn on the next rebuild.
        assert!(due(&reg, &None, 0));
        // A failure is retried after the backoff, not every rebuild.
        reg.failed = Some((100, 1));
        assert!(!due(&reg, &want, 100 + backoff(1) - 1));
        assert!(due(&reg, &want, 100 + backoff(1)));
        assert_eq!(backoff(0), 30);
        assert_eq!(backoff(9), 600);
    }

    /// After a crash, our own `b.<mesh>` may still be on the search list: it
    /// never makes the mesh name look taken.
    /// The verdict cache is owner-only even under a permissive umask.
    #[cfg(unix)]
    #[test]
    fn the_verdict_cache_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("names-cache-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("names-checked.json");
        let old = unsafe { libc::umask(0) };
        let mut c = BTreeMap::new();
        c.insert("dovm".to_string(), (Upstream::Absent, 1));
        save_checked(&path, &c);
        unsafe { libc::umask(old) };
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_checked(&path).get("dovm"), Some(&(Upstream::Absent, 1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn our_own_stale_search_domain_never_counts() {
        let doms = vec!["b.lab".to_string(), "corp.example".to_string()];
        let mine = without_ours(doms.clone(), Some("lab"));
        assert_eq!(mine, vec!["corp.example".to_string()]);
        assert_eq!(dns::domain_taken("lab", &mine), None);
        assert_eq!(dns::domain_taken("lab", &doms), Some("b.lab"), "control: unfiltered, it would");
        // A real host domain under the mesh name still counts.
        let real = without_ours(vec!["office.lab".into()], Some("lab"));
        assert_eq!(dns::domain_taken("lab", &real), Some("office.lab"));
    }
}
