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
//! Offline, devices this daemon has known keep their names: every verified
//! link's name is remembered on disk (`names-known.json`), and a remembered
//! device is served while the local access store still lists it as a member
//! and no live link holds its address. No server is asked.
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

use anyhow::anyhow;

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
    /// The live links' names.
    entries: Vec<Entry>,
    /// Devices known from earlier links, by device key, with their last name.
    known: BTreeMap<[u8; 32], Entry>,
    /// `entries` with the remembered members merged in, as of the last rebuild.
    merged: Vec<Entry>,
    /// name -> (verdict, unix seconds checked). Only settled verdicts persist.
    checked: BTreeMap<String, (Upstream, u64)>,
    reg: Reg,
    /// A domain the OS side refused for good (an older helper's second
    /// domain): the live check leaves it out until the session is replaced.
    refused: Option<String>,
    /// A live check found the OS registration missing; the next rebuild
    /// applies it again within the failure backoff.
    reapply: bool,
    /// Device names whose being served was already announced.
    served_said: BTreeSet<String>,
    /// Who holds each v4 overlay address (`v4_owner`): what may answer `A`.
    v4: super::v4_owner::Held,
}

/// The OS registration, as far as this daemon knows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reg {
    /// What the OS holds: `Some(domains)` (empty: withdrawn), `None` not
    /// yet applied. The first domain is the label, whose `b.<label>` is the
    /// search domain.
    pub applied: Option<Vec<String>>,
    /// The last failure (unix seconds, attempts), for the retry backoff.
    pub failed: Option<(u64, u32)>,
    /// What the failed attempts tried to apply: a different `want` (a
    /// rename during a failure streak) is tried at once.
    pub failed_want: Option<Vec<String>>,
    /// The last line said about it, so each state is reported once.
    pub said: Option<String>,
}

/// How long to wait after `attempts` failures before trying again.
pub(crate) fn backoff(attempts: u32) -> u64 {
    (30u64 << attempts.min(5)).min(600)
}

/// What the OS should hold: each of our domains (the label, then the local mesh name)
/// except one this host already resolves, which it would capture. Pure.
pub(crate) fn desired(apexes: &[String], host_domains: &[String]) -> Vec<String> {
    apexes.iter().filter(|a| dns::domain_taken(a, host_domains).is_none()).cloned().collect()
}

/// Names served bare now that were not served bare before. Pure.
pub(crate) fn newly_served(before: &BTreeSet<String>, now: &BTreeSet<String>) -> Vec<String> {
    now.difference(before).cloned().collect()
}

/// The domains the live check asks the OS about: the wanted set without a
/// domain the OS side refused for good. The recorded apply stays `want`. Pure.
pub(crate) fn live_want(want: &[String], refused: Option<&str>) -> Vec<String> {
    want.iter().filter(|d| refused != Some(d.as_str())).cloned().collect()
}

/// Whether to apply `want` now. Pure.
pub(crate) fn due(reg: &Reg, want: &[String], now: u64) -> bool {
    match reg.failed {
        Some((at, n)) => reg.failed_want.as_deref() != Some(want) || now >= at.saturating_add(backoff(n)),
        None => reg.applied.as_deref() != Some(want),
    }
}

/// Whether to apply `want` now, including a live check's request to apply
/// again: it cannot override an active failure backoff. Pure.
pub(crate) fn due_with_live(reg: &Reg, want: &[String], now: u64, reapply: bool) -> bool {
    due(reg, want, now) || (reapply && reg.failed.is_none())
}

/// Whether applying `want` needs the OS at all. Withdrawing what was never
/// applied needs nothing where the settings live on our own link (Linux,
/// Windows' suffix): the link is new with every daemon. Where they outlive
/// the daemon (the macOS key, the Windows NRPT rule), a withdraw always runs,
/// so a start cleans up after a crash. Pure.
pub(crate) fn needs_call(reg: &Reg, want: &[String], link_scoped: bool) -> bool {
    !want.is_empty() || !link_scoped || reg.applied.as_ref().is_some_and(|a| !a.is_empty())
}

/// What a registration put in place: the domains, and a domain the OS side
/// refused while the rest went in (the macOS helper, one bad local name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    pub domains: Vec<String>,
    /// A domain refused while the rest went in: (domain, why, permanent).
    /// Permanent means the OS side does not know the request at all (an
    /// older helper), so retrying cannot help.
    pub refused: Option<(String, String, bool)>,
}

impl Applied {
    fn all(domains: &[String]) -> Applied {
        Applied { domains: domains.to_vec(), refused: None }
    }
}

/// What to record after a registration that may have gone in only in part,
/// and whether to retry it: what went in, retried under the backoff when
/// the refusal may pass; `want` itself, not retried, when the refusal is
/// permanent (an older helper that does not know the request). Pure.
pub(crate) fn record_partial(want: &[String], applied: &Applied) -> (Vec<String>, bool) {
    match &applied.refused {
        None | Some((_, _, true)) => (want.to_vec(), false),
        Some((_, _, false)) => (applied.domains.clone(), true),
    }
}

/// The OS registration lives only on our own link.
const LINK_SCOPED: bool = cfg!(target_os = "linux");

/// The most devices remembered for offline names.
const KNOWN_MAX: usize = 1024;

/// The served entries: the live links' names, plus each remembered device
/// that is a member now and that no live link clashes with. A live link
/// always wins: a remembered entry is dropped when a live one holds its v6
/// or its name (a stale same-name entry would make the live name
/// ambiguous). A shared v4 address drops nothing: it only loses its `A`
/// record ([`a_records`]), so a key that derives another device's v4 address
/// cannot take that device's name off the zone. A
/// device that left the mesh, was removed or is cut is never served from
/// memory. Pure.
pub(crate) fn merge_known(
    live: &[Entry],
    known: &BTreeMap<[u8; 32], Entry>,
    members: &BTreeSet<[u8; 32]>,
) -> Vec<Entry> {
    let mut out = live.to_vec();
    for (key, e) in known {
        if members.contains(key) && !clashes_with_live(live, e) {
            out.push(e.clone());
        }
    }
    out
}

/// The owner-signed name is the device's DNS label: each entry whose overlay
/// address is a signed-named device's takes that name (an entry's v6 is the
/// hash of its key, so the key finds it); one no signed name covers keeps the
/// name its link proved. A name two devices share still resolves to nothing
/// (the zone), and signed names are unique by construction. Pure.
pub(crate) fn signed_labels(entries: Vec<Entry>, given: &BTreeMap<[u8; 32], String>) -> Vec<Entry> {
    let by_addr: BTreeMap<std::net::Ipv6Addr, &String> =
        given.iter().map(|(k, n)| (filament_overlay::addr_from_pubkey(k), n)).collect();
    entries
        .into_iter()
        .map(|mut e| {
            if let Some(n) = by_addr.get(&e.v6) {
                e.name = crate::mesh::sanitize_host(n);
            }
            e
        })
        .collect()
}

/// The members whose remembered names are served: none when THIS device was
/// removed or frozen by its owner (it belongs to no mesh now, so it serves no
/// mesh's names), else the members the store lists. Pure.
pub(crate) fn names_served_from_memory(
    own: Option<crate::access_store::Standing>,
    members: BTreeSet<[u8; 32]>,
) -> BTreeSet<[u8; 32]> {
    if own.is_some_and(|s| s.is_cut()) { BTreeSet::new() } else { members }
}

/// Every entry this device serves: none at all when THIS device was removed
/// or frozen by its owner (it belongs to no mesh, so it answers for no mesh
/// name, a link still up included), else [`merge_known`]. Pure.
pub(crate) fn served_entries(
    own: Option<crate::access_store::Standing>,
    live: &[Entry],
    known: &BTreeMap<[u8; 32], Entry>,
    members: &BTreeSet<[u8; 32]>,
) -> Vec<Entry> {
    if own.is_some_and(|standing| standing.is_cut()) {
        return Vec::new();
    }
    merge_known(live, known, members)
}

/// Does a live entry hold this remembered entry's v6 or name? Pure.
fn clashes_with_live(live: &[Entry], e: &Entry) -> bool {
    live.iter().any(|l| l.v6 == e.v6 || dns::canonical(&l.name) == dns::canonical(&e.name))
}

/// Each entry keeps its v4 address only when its key holds it and no other
/// key claims it ([`super::v4_owner::Held::answers_a`]): a name answers
/// `AAAA` always and `A` only then. The one place a name's `A` is decided.
/// Pure.
pub(crate) fn a_records(entries: Vec<Entry>, held: &super::v4_owner::Held) -> Vec<Entry> {
    entries
        .into_iter()
        .map(|mut e| {
            e.v4 = e.v4.filter(|a| held.answers_a(*a, e.v6));
            e
        })
        .collect()
}

/// The host's domains without our own `b.<apex>`, which a crashed daemon may
/// have left on the search list: it must never count as the host's. Pure.
pub(crate) fn without_ours(mut domains: Vec<String>, apexes: &[String]) -> Vec<String> {
    let ours: Vec<String> = apexes.iter().map(|a| dns::bare_domain(a)).collect();
    domains.retain(|d| !ours.contains(&dns::canonical(d.trim_start_matches('~'))));
    domains
}

/// Linux readback: our link holds exactly the desired plan's domains and the
/// responder, and nothing stale. Pure.
pub(crate) fn resolved_registration_matches(
    link: Option<i32>,
    rows: &[(i32, String, bool)],
    has_responder: bool,
    want: &[String],
) -> bool {
    let mut observed: Vec<(String, bool)> = rows
        .iter()
        .filter(|(i, _, _)| Some(*i) == link)
        .map(|(_, d, routing)| (dns::canonical(d.trim_start_matches('~')), *routing))
        .collect();
    observed.sort();
    observed.dedup();
    match super::resolve1::plan(dns::RESPONDER_V6, want) {
        Some(plan) => {
            let mut expected: Vec<(String, bool)> =
                plan.domains.iter().map(|(d, routing)| (dns::canonical(d), *routing)).collect();
            expected.sort();
            expected.dedup();
            has_responder && observed == expected
        }
        None => !has_responder && observed.is_empty(),
    }
}

/// macOS readback: whether a resolver block is the responder's, every domain
/// those blocks hold, and the match domains of every other resolver. Pure.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn scutil_responder(scutil: &str) -> (bool, BTreeSet<String>, Vec<String>) {
    fn value(line: &str) -> Option<&str> {
        line.split_once(':').map(|(_, v)| v.trim())
    }
    let responder = dns::RESPONDER_V6.to_string();
    // Per block: (search and match domains, match domains, ours).
    let mut blocks: Vec<(Vec<String>, Vec<String>, bool)> = Vec::new();
    for line in scutil.lines().map(str::trim) {
        if line.starts_with("resolver #") {
            blocks.push((Vec::new(), Vec::new(), false));
            continue;
        }
        let Some(block) = blocks.last_mut() else { continue };
        let search = line.starts_with("search domain");
        if search || line.starts_with("domain") {
            if let Some(v) = value(line) {
                let d = dns::canonical(v);
                if !d.is_empty() {
                    if !search {
                        block.1.push(d.clone());
                    }
                    block.0.push(d);
                }
            }
        } else if line.starts_with("nameserver") {
            if value(line).is_some_and(|v| dns::canonical(v) == responder) {
                block.2 = true;
            }
        }
    }
    let mut has_responder = false;
    let mut domains = BTreeSet::new();
    let mut foreign = Vec::new();
    for (d, matched, ours) in blocks {
        if ours {
            has_responder = true;
            domains.extend(d);
        } else {
            foreign.extend(matched);
        }
    }
    (has_responder, domains, foreign)
}

/// macOS readback compared with the wanted apexes plus the searched bare
/// domain of the first, with no other resolver matching one of them (it
/// would answer for our names). Pure.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn scutil_registration_matches(scutil: &str, want: &[String]) -> bool {
    let (has_responder, observed, foreign) = scutil_responder(scutil);
    let expected: BTreeSet<String> = want
        .iter()
        .map(|m| dns::canonical(m))
        .chain(want.first().map(|m| dns::bare_domain(&dns::canonical(m))))
        .filter(|d| !d.is_empty())
        .collect();
    if expected.is_empty() {
        !has_responder && observed.is_empty()
    } else {
        has_responder && observed == expected && want.iter().all(|w| dns::domain_taken(w, &foreign).is_none())
    }
}

/// Windows: read back our NRPT rules (`rule|<namespace>|<servers>`) and our
/// adapter's suffix (`suffix|<value>`). Pure.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn windows_registration_script(dev: &str) -> String {
    format!(
        "$ErrorActionPreference = 'SilentlyContinue'; \
         Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{}' }} | \
         ForEach-Object {{ 'rule|' + $_.Namespace + '|' + (($_.NameServers | ForEach-Object {{ $_ -replace '%.*$', '' }}) -join ',') }}; \
         $s = (Get-DnsClient -InterfaceAlias '{dev}').ConnectionSpecificSuffix; \
         if ($s) {{ 'suffix|' + $s }} else {{ 'suffix|' }}",
        nrpt_comment(dev)
    )
}

/// Windows readback compared with the wanted NRPT rules, responder and bare
/// adapter suffix. Pure.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn windows_registration_matches(readback: &str, want: &[String]) -> bool {
    let mut rules: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut suffix: Option<String> = None;
    for line in readback.lines().map(|l| l.trim_end_matches('\r').trim()) {
        if let Some(rest) = line.strip_prefix("rule|") {
            let Some((namespace, servers)) = rest.split_once('|') else { return false };
            let namespace = dns::canonical(namespace.trim_start_matches('.'));
            let servers: BTreeSet<String> = servers
                .split(',')
                .map(|s| dns::canonical(s.trim().trim_start_matches('[').trim_end_matches(']')))
                .filter(|s| !s.is_empty())
                .collect();
            rules.push((namespace, servers));
        } else if let Some(s) = line.strip_prefix("suffix|") {
            suffix = Some(dns::canonical(s));
        }
    }
    let Some(suffix) = suffix else { return false };
    let expected: BTreeSet<String> = want.iter().map(|m| dns::canonical(m)).collect();
    let observed: BTreeSet<String> = rules.iter().map(|(ns, _)| ns.clone()).collect();
    if rules.len() != expected.len() || observed != expected {
        return false;
    }
    let responder = dns::RESPONDER_V6.to_string();
    if rules.iter().any(|(_, servers)| servers.len() != 1 || !servers.contains(&responder)) {
        return false;
    }
    let expected_suffix =
        want.first().map(|m| dns::bare_domain(&dns::canonical(m))).unwrap_or_default();
    suffix == expected_suffix
}

pub(crate) struct NameService {
    /// The kernel TUN's name; `None` on the userspace netstack, where there is
    /// no route to the responder and so nothing to register with the OS.
    dev: RwLock<Option<String>>,
    access: Arc<dyn Fn() -> HostAccess + Send + Sync>,
    pub(crate) log: Arc<dyn LogSink>,
    /// Where settled verdicts persist (`None`: memory only).
    cache: Option<PathBuf>,
    /// The phone's upstream resolvers, supplied by the host (Android has no
    /// resolv.conf to read). Used for bare-name shadow checks and kept in the
    /// shape the checks expect.
    upstream: Vec<IpAddr>,
    zone: RwLock<Zone>,
    state: Mutex<State>,
    running: AtomicBool,
    again: AtomicBool,
    done: tokio::sync::Notify,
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
        let known = cache.as_deref().map(|c| load_known(&known_path(c))).unwrap_or_default();
        NameService {
            dev: RwLock::new(dev),
            access,
            log,
            cache,
            upstream: Vec::new(),
            zone: RwLock::new(Zone::default()),
            state: Mutex::new(State { checked, known, ..State::default() }),
            running: AtomicBool::new(false),
            again: AtomicBool::new(false),
            done: tokio::sync::Notify::new(),
        }
    }

    /// Use these upstream resolvers instead of reading `/etc/resolv.conf` for
    /// the bare-name shadow checks. An empty list leaves the host path alone.
    pub(crate) fn with_upstream(mut self, upstream: Vec<IpAddr>) -> NameService {
        self.upstream = upstream;
        self
    }

    fn dev(&self) -> Option<String> {
        self.dev.read().map(|d| d.clone()).unwrap_or(None)
    }

    fn set_dev(&self, dev: &str) {
        if let Ok(mut slot) = self.dev.write() {
            if slot.is_some() {
                *slot = Some(dev.to_string());
            }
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

    /// Who holds each v4 overlay address now: rebuild when it changed.
    pub(crate) fn set_v4(self: &Arc<Self>, held: super::v4_owner::Held) {
        {
            let Ok(mut st) = self.state.lock() else { return };
            if st.v4 == held {
                return;
            }
            st.v4 = held;
        }
        self.rebuild_soon();
    }

    /// Remember a verified link's device and name, for offline restarts.
    pub(crate) fn remember(self: &Arc<Self>, device: [u8; 32], entry: Entry) {
        let Ok(mut st) = self.state.lock() else { return };
        if st.known.get(&device) == Some(&entry) {
            return;
        }
        if st.known.len() >= KNOWN_MAX && !st.known.contains_key(&device) {
            return;
        }
        st.known.insert(device, entry);
        if let Some(c) = &self.cache {
            save_known(&known_path(c), &st.known);
        }
    }

    /// The names the owner signed for this mesh's devices, read from the one
    /// name reader (empty with no store).
    fn given_names(&self) -> BTreeMap<[u8; 32], String> {
        let access = (self.access)();
        access
            .store
            .as_deref()
            .map(|s| crate::access_store::owner_given_names(s, access.self_key.as_ref(), &access.local, now_secs()))
            .unwrap_or_default()
    }

    /// This device's own entry (for its own services) and every live service
    /// the store holds, as the engine decides them
    /// (`access_gate::services_in`): the signed publishes are the one state.
    fn services(&self, access: &HostAccess, now: u64) -> (Option<Entry>, Vec<dns::Svc>) {
        let (Some(store), Some(me)) = (access.store.as_deref(), access.self_key.as_ref()) else {
            return (None, Vec::new());
        };
        let svcs = crate::access_gate::services_in(store, &access.local, me, now)
            .into_iter()
            .map(|s| dns::Svc { name: s.name, device: filament_overlay::addr_from_pubkey(&s.device), port: s.port, bare: s.owners })
            .collect();
        let name = self.given_names().get(me).cloned().unwrap_or_default();
        let own = Entry {
            name,
            v6: filament_overlay::addr_from_pubkey(me),
            // Its own services answer with its v6 address: a v4 alias is
            // the v4 holder's to name (l3::v4_owner), not this zone's.
            v4: None,
        };
        (Some(own), svcs)
    }

    /// The names as a peer's request means them: the zone with no bare name
    /// withheld (see [`Zone::without_shadows`]), and this device and the
    /// services read from the store now, not at the last rebuild.
    pub(crate) fn zone_for_peers(&self, entries: Option<Vec<Entry>>) -> Zone {
        let access = (self.access)();
        let now = now_secs();
        let (own, services) = self.services(&access, now);
        let label = access.store.as_deref().and_then(crate::access_store::mesh_label_of);
        let alias = access.store.as_deref().and_then(|s| crate::access_store::current_mesh_name(s, now));
        let entries = entries.unwrap_or_else(|| self.state.lock().map(|st| st.merged.clone()).unwrap_or_default());
        Zone::new(label.as_deref(), entries, &BTreeSet::new())
            .with_local_name(alias.as_deref())
            .with_own(own)
            .with_services(services)
    }

    /// The live services as the zone would serve them now, for a caller that
    /// rebuilds only when they changed.
    pub(crate) fn services_changed(self: &Arc<Self>) -> bool {
        let access = (self.access)();
        let (_, mut now) = self.services(&access, now_secs());
        let zone = self.zone();
        // The zone leaves out a service of a device it does not hold; compare
        // only what it could hold.
        for s in now.iter_mut() {
            s.name = dns::canonical(&s.name);
        }
        now.retain(|s| dns::servable(&s.name) && zone.holds_device(&s.device));
        now.sort();
        now.dedup();
        let mut had: Vec<dns::Svc> = zone.services().to_vec();
        had.sort();
        now != had
    }

    /// The live entries with the remembered members merged in, as of the last
    /// rebuild (for `dial`, which must agree with what the OS resolves): the
    /// same signed labels the zone serves.
    pub(crate) fn with_known(&self, live: Vec<Entry>) -> Vec<Entry> {
        let live = signed_labels(live, &self.given_names());
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let remembered: Vec<Entry> = st.merged.iter().filter(|e| !clashes_with_live(&live, e)).cloned().collect();
        let mut out = live;
        out.extend(remembered);
        a_records(out, &st.v4)
    }

    pub(crate) fn rebuild_soon(self: &Arc<Self>) -> bool {
        // Record the request before claiming the slot: a task that has just
        // released `running` still checks `again` after dropping its latch,
        // so storing it after seeing `running == true` can be lost.
        self.again.store(true, Ordering::Release);
        if self.running.swap(true, Ordering::AcqRel) {
            return true;
        }
        let me = self.clone();
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.running.store(false, Ordering::Release);
            self.again.store(false, Ordering::Release);
            return false;
        };
        // On the runtime: the OS registration is awaited (the network
        // helper's request, the resolver's bus call), and only the blocking
        // part of a rebuild goes to the blocking pool (`rebuild`).
        rt.spawn(async move {
            let latch = RebuildLatch(me.clone());
            loop {
                me.again.store(false, Ordering::Release);
                me.rebuild().await;
                if !me.again.swap(false, Ordering::AcqRel) {
                    break;
                }
            }
            drop(latch);
            // A refresh that arrived between the last check and the release.
            if me.again.swap(false, Ordering::AcqRel) {
                me.rebuild_soon();
            }
        });
        true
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

    /// Does the OS hold the registration we want? Read from what the OS
    /// applied (the dynamic store, resolved's link state, NRPT), never the
    /// remembered `applied` and never a live lookup, which a network outage
    /// fails while the registration stands. A resolver of another network
    /// that would answer for one of our domains is in that state too.
    pub(super) async fn registration_intact(&self) -> anyhow::Result<bool> {
        let Some(dev) = self.dev() else { return Ok(true) };
        let zone = self.zone();
        let apexes: Vec<String> = zone.apexes().into_iter().map(str::to_string).collect();
        let (_, search) = tokio::task::spawn_blocking(read_resolv_conf)
            .await
            .map_err(|e| anyhow!("read resolver settings task failed: {e}"))?;
        let domains = without_ours(host_domains(&dev, &search).await, &apexes);
        let want = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            live_want(&desired(&apexes, &domains), st.refused.as_deref())
        };
        registration_readback(&dev, &want).await
    }

    /// Point the rebuilder at `dev` (a replacement device has a new name),
    /// apply again through the existing single-flight owner within the failure
    /// backoff, and report success only if the readback now confirms the
    /// registration.
    pub(super) async fn repair_registration(self: &Arc<Self>, dev: &str) -> anyhow::Result<()> {
        if self.dev().is_none() {
            return Ok(());
        }
        self.set_dev(dev);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.refused = None;
            st.reapply = true;
        }
        if !self.rebuild_soon() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.reapply = false;
            return Err(anyhow!("the names rebuild has no runtime"));
        }
        self.wait_rebuilt().await;
        if self.registration_intact().await? {
            Ok(())
        } else {
            Err(anyhow!("name registration on {dev} is not intact after repair"))
        }
    }

    async fn wait_rebuilt(&self) {
        loop {
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pending = self.state.lock().unwrap_or_else(|e| e.into_inner()).reapply;
            if !pending && !self.running.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// One rebuild: the zone (files, the hosts file, the upstream checks:
    /// blocking work, on the blocking pool), then the OS registration, awaited
    /// on the runtime.
    async fn rebuild(self: &Arc<Self>) {
        let reapply = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut st.reapply)
        };
        let me = self.clone();
        let Ok(Some(z)) = tokio::task::spawn_blocking(move || me.rebuild_zone()).await else { return };
        // Checked on every rebuild (every 30 s, and on every refresh), so a
        // move to a network that uses the mesh name, or away from it, takes
        // effect without a restart.
        let domains = without_ours(host_domains(&z.dev, &z.search).await, &z.apexes);
        let want = desired(&z.apexes, &domains);
        let call = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !due_with_live(&st.reg, &want, z.now, reapply) {
                return;
            }
            needs_call(&st.reg, &want, LINK_SCOPED) || (reapply && st.reg.failed.is_none())
        };
        let result = if call { register(&z.dev, &want).await } else { Ok(Applied::all(&want)) };
        if result.is_err() && !want.is_empty() {
            let _ = register(&z.dev, &[]).await;
        }
        self.record_registration(&z, &want, result);
    }

    /// The zone for this rebuild, served from now on, and what the OS
    /// registration needs (`None` with no kernel TUN: nothing to register).
    fn rebuild_zone(&self) -> Option<RebuiltZone> {
        let now = now_secs();
        let access = (self.access)();
        // The label is the mesh's own (from its root); the local mesh name, if any, is
        // the owner-signed mesh name.
        let label = access.store.as_deref().and_then(crate::access_store::mesh_label_of);
        let alias = access.store.as_deref().and_then(|s| crate::access_store::current_mesh_name(s, now));
        // Members per the local store only: offline, nothing else is asked.
        let own = access.store.as_deref().and_then(|s| {
            access.self_key.as_ref().map(|me| crate::access_store::standing_of(s, Some(me), &access.local, me, now))
        });
        let members: BTreeSet<[u8; 32]> = access
            .store
            .as_deref()
            .map(|s| {
                names_served_from_memory(
                    own,
                    crate::access_store::member_keys(s, access.self_key.as_ref(), &access.local, now).into_iter().collect(),
                )
            })
            .unwrap_or_default();
        let hosts = read_hosts_names();
        // Read once per rebuild (on Windows it costs a PowerShell run). A host
        // that injected its upstream resolvers (Android) uses those directly.
        let (servers, search) = if self.upstream.is_empty() {
            read_resolv_conf()
        } else {
            (self.upstream.clone(), Vec::new())
        };
        let entries = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let merged = a_records(
                signed_labels(served_entries(own, &st.entries, &st.known, &members), &self.given_names()),
                &st.v4,
            );
            st.merged = merged.clone();
            merged
        };
        let (own_entry, services) = self.services(&access, now);
        // Every bare name the zone would serve is checked against the host:
        // device names and service names alike.
        let labels: BTreeSet<String> =
            Zone::new(None, entries.clone(), &BTreeSet::new()).with_own(own_entry.clone()).with_services(services.clone()).bare_candidates();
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
        // The host's own search domains, never ours.
        let own: Vec<&str> = label.iter().chain(alias.iter()).map(String::as_str).collect();
        let host_search: Vec<String> = search
            .iter()
            .filter(|d| !own.iter().any(|m| *d == m || d.ends_with(&format!(".{m}"))))
            .cloned()
            .collect();
        let fresh: Vec<(String, Upstream)> =
            stale.into_iter().map(|l| (l.clone(), check_elsewhere(&l, &servers, &host_search, None))).collect();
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
        let zone = Zone::new(label.as_deref(), entries, &shadowed)
            .with_local_name(alias.as_deref())
            .with_own(own_entry)
            .with_services(services);
        for (name, why) in zone.unserved() {
            self.log.debug(&format!("  names: '{name}' not served: {why}"));
        }
        // Only the validated names the zone holds ever reach the OS.
        let apexes: Vec<String> = zone.apexes().into_iter().map(str::to_string).collect();
        let served = zone.served_names();
        if self.zone.write().map(|mut z| *z = zone).is_ok() {
            self.announce_served(served);
        }
        let dev = self.dev()?;
        // Read here, on the blocking pool: whether the host's lookups would
        // reach the registration at all.
        #[cfg(target_os = "linux")]
        let (resolved, in_path) = crate::names_reach::linux_lookup_path();
        #[cfg(not(target_os = "linux"))]
        let (resolved, in_path) = (true, true);
        let reach = crate::names_reach::reach(
            std::env::consts::OS,
            &crate::names_reach::HostResolver { resolved, in_path, registered: true },
        );
        Some(RebuiltZone { dev, search, apexes, now, reach })
    }

    /// Announce each bare name when the zone starts serving it, after the
    /// swap, so a waiter seeing the line finds the zone already serving it.
    fn announce_served(&self, served: BTreeSet<String>) {
        let fresh = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = newly_served(&st.served_said, &served);
            st.served_said = served;
            fresh
        };
        for name in fresh {
            self.log.debug(&format!("  names: '{name}' served on this host"));
        }
    }

    /// Record what the OS registration did, and say it once.
    fn record_registration(&self, z: &RebuiltZone, want: &[String], result: Result<Applied, String>) {
        let (apexes, now) = (&z.apexes, z.now);
        let want = want.to_vec();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let line = match result {
            Ok(applied) => {
                // What went in is what is recorded. A part refused for a
                // reason that may pass (a resolver timing out) is retried
                // under the backoff; a helper that does not know the request
                // (an older protocol) is not, and status asks for a refresh.
                st.refused = match &applied.refused {
                    Some((d, _, true)) => Some(dns::canonical(d)),
                    _ => None,
                };
                let (recorded, retry) = record_partial(&want, &applied);
                st.reg.applied = Some(recorded);
                match retry {
                    true => {
                        let n = match st.reg.failed_want.as_ref() == Some(&want) {
                            true => st.reg.failed.map_or(0, |(_, n)| n) + 1,
                            false => 1,
                        };
                        st.reg.failed = Some((now, n));
                        st.reg.failed_want = Some(want.clone());
                    }
                    false => {
                        st.reg.failed = None;
                        st.reg.failed_want = None;
                    }
                }
                // Skipped: this host resolves names under it.
                let skipped: Vec<&str> = apexes.iter().filter(|a| !want.contains(a)).map(String::as_str).collect();
                let refused = applied.refused.as_ref().map(|(d, why, _)| (d.as_str(), why.as_str()));
                registered_line(&applied.domains, &skipped, refused, z.reach)
            }
            Err(e) => {
                st.reg.applied = None;
                let n = match st.reg.failed_want.as_ref() == Some(&want) {
                    true => st.reg.failed.map_or(0, |(_, n)| n) + 1,
                    false => 1,
                };
                st.reg.failed = Some((now, n));
                st.reg.failed_want = Some(want.clone());
                format!("  device names are not registered with the system resolver: {e}")
            }
        };
        if st.reg.said.as_deref() != Some(line.as_str()) {
            if apexes.is_empty() { self.log.debug(&line) } else { self.log.say(&line) }
            st.reg.said = Some(line);
        }
    }
}

/// What a rebuild's zone step hands its OS registration step.
struct RebuiltZone {
    dev: String,
    search: Vec<String>,
    apexes: Vec<String>,
    now: u64,
    /// How far names reach on this host once registered
    /// ([`crate::names_reach::reach`], the verdict `status` and `doctor` read).
    reach: crate::names_reach::Reach,
}

/// The daemon's line for a registration that went in: `domains` registered,
/// `skipped` apexes the host already resolves, the local mesh name `refused`
/// (with why). It claims what `reach` decides and nothing more. Pure.
fn registered_line(domains: &[String], skipped: &[&str], refused: Option<(&str, &str)>, reach: crate::names_reach::Reach) -> String {
    let forms: Vec<String> = domains.iter().map(|d| format!("`<device>.{d}`")).collect();
    // What the registered names give this host: every form, or (the host's
    // lookups bypassing resolved's search list) the full names alone.
    let reached = match reach {
        crate::names_reach::Reach::Partial => format!(
            "{} registered with systemd-resolved; bare names are not searched here: /etc/resolv.conf is not its stub file (`tunlion doctor` says how)",
            forms.join(", ")
        ),
        _ => format!("`<device>` and {} resolve", forms.join(", ")),
    };
    let mut line = match (domains.is_empty(), skipped.is_empty()) {
        (true, true) => "  device names: no mesh yet (`tunlion setup`)".to_string(),
        (_, false) => format!(
            "  device names: {} not registered, this host already resolves names under {}{}",
            skipped.join(", "),
            if skipped.len() == 1 { "it" } else { "them" },
            if forms.is_empty() { String::new() } else { format!("; {reached}") }
        ),
        (false, true) => match reach {
            crate::names_reach::Reach::Partial => format!("  device names: {reached}"),
            _ => format!("  device names: {reached} on this host"),
        },
    };
    if let Some((d, why)) = refused {
        line.push_str(&format!("; the local mesh name {d} was refused: {why}"));
    }
    line
}

/// The rebuild single-flight latch, released when the rebuild task ends by
/// any way out, a panic included. Left set, it kept every later refresh from
/// rebuilding for the life of the daemon (a macOS rebuild panicked in the
/// helper request and never cleared it).
struct RebuildLatch(Arc<NameService>);

impl Drop for RebuildLatch {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        self.0.done.notify_waiters();
    }
}

impl Drop for NameService {
    /// A root macOS daemon registered the key itself, and a Windows daemon
    /// the NRPT rule: withdraw it with the endpoint (a helper session
    /// withdraws its own when it closes; a Linux link's DNS settings go with
    /// the link). This is one short blocking call (scutil, powershell) at
    /// shutdown, on whichever thread drops the endpoint.
    fn drop(&mut self) {
        #[cfg(any(target_os = "macos", windows))]
        if let Some(dev) = self.dev() {
            if let Ok(st) = self.state.lock() {
                if st.reg.applied.as_ref().is_some_and(|a| !a.is_empty()) {
                    let _ = register_blocking(&dev, &[]);
                }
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

/// Where remembered devices persist: beside the verdict cache.
fn known_path(cache: &std::path::Path) -> PathBuf {
    cache.with_file_name("names-known.json")
}

type KnownFile = BTreeMap<String, (String, std::net::Ipv6Addr, Option<std::net::Ipv4Addr>)>;

fn load_known(path: &std::path::Path) -> BTreeMap<[u8; 32], Entry> {
    let Ok(text) = std::fs::read_to_string(path) else { return BTreeMap::new() };
    let Ok(v) = serde_json::from_str::<KnownFile>(&text) else { return BTreeMap::new() };
    v.into_iter()
        .filter_map(|(k, (name, v6, v4))| {
            let key: [u8; 32] = hex::decode(&k).ok()?.try_into().ok()?;
            // Only overlay addresses and servable names, whatever the file says.
            let ok = dns::servable(&dns::canonical(&name))
                && filament_overlay::prefix_contains_v6(&v6)
                && v6 != dns::RESPONDER_V6
                && v4.map_or(true, |a| filament_overlay::prefix_contains_v4(&a));
            ok.then(|| (key, Entry { name, v6, v4 }))
        })
        .take(KNOWN_MAX)
        .collect()
}

fn save_known(path: &std::path::Path, known: &BTreeMap<[u8; 32], Entry>) {
    let v: KnownFile = known.iter().map(|(k, e)| (hex::encode(k), (e.name.clone(), e.v6, e.v4))).collect();
    if let Ok(text) = serde_json::to_string(&v) {
        let tmp = path.with_extension("tmp");
        if write_owner_only(&tmp, text.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// Write a state file only its owner can read or write, whatever the umask:
/// the device names it holds are this mesh's business.
pub(super) fn write_owner_only(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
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
    #[cfg(windows)]
    {
        let (servers, search) = windows_resolv(crate::mesh::IFNAME);
        if !servers.is_empty() || !search.is_empty() {
            return (servers, search);
        }
    }
    #[cfg(target_os = "linux")]
    let paths: &[&str] = &["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"];
    #[cfg(windows)]
    let paths: &[&str] = &[];
    #[cfg(not(any(target_os = "linux", windows)))]
    let paths: &[&str] = &["/etc/resolv.conf"];
    for path in paths {
        if let Ok(text) = std::fs::read_to_string(path) {
            let (servers, search) = dns::resolv_conf(&text);
            return (servers.into_iter().filter(not_overlay).collect(), search);
        }
    }
    (Vec::new(), Vec::new())
}

/// Windows: every adapter's DNS servers and search suffixes but `dev`'s, and
/// the NRPT namespaces that are not ours.
#[cfg(windows)]
fn windows_resolv(dev: &str) -> (Vec<IpAddr>, Vec<String>) {
    let out = super::tun::windows::powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", &windows_resolver_script(dev)])
        .output();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let (servers, search) = dns::resolv_conf(&text);
    (servers.into_iter().filter(not_overlay).collect(), search)
}

/// The domains this Windows host resolves by itself, not counting adapter
/// `dev` (the overlay service's own): what a `dns set` must not claim.
#[cfg(windows)]
pub(crate) fn host_search_domains_beside(dev: &str) -> Vec<String> {
    windows_resolv(dev).1
}

/// Never our own responder, nor anything in the overlay.
fn not_overlay(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(a) => !filament_overlay::prefix_contains_v6(a),
        IpAddr::V4(a) => !filament_overlay::prefix_contains_v4(a),
    }
}

/// Windows: the DNS servers and search suffixes of every adapter but ours,
/// printed in resolv.conf form so one parser reads both. Pure.
pub fn windows_resolver_script(dev: &str) -> String {
    format!(
        "Get-DnsClientServerAddress | Where-Object {{ $_.InterfaceAlias -ne '{dev}' }} | \
         ForEach-Object {{ $_.ServerAddresses }} | ForEach-Object {{ 'nameserver ' + ($_ -replace '%.*$', '') }}; \
         $d = @((Get-DnsClientGlobalSetting).SuffixSearchList) + \
         @(Get-DnsClient | Where-Object {{ $_.InterfaceAlias -ne '{dev}' -and $_.ConnectionSpecificSuffix }} | ForEach-Object {{ $_.ConnectionSpecificSuffix }}) + \
         @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -ne '{}' }} | ForEach-Object {{ $_.Namespace }} | ForEach-Object {{ $_.TrimStart('.') }}); \
         if ($d.Count -gt 0) {{ 'search ' + ($d -join ' ') }}",
        nrpt_comment(dev)
    )
}

fn host_search_domains() -> Vec<String> {
    read_resolv_conf().1
}

/// Every domain this host resolves by itself, not counting link `dev` (ours).
/// Linux with systemd-resolved: every other link's routing and search domains
/// and the global ones, read per link so our own registration never counts.
/// Elsewhere: the resolv.conf search list.
async fn host_domains(dev: &str, search: &[String]) -> Vec<String> {
    #[cfg(target_os = "linux")]
    if let Ok(rows) = super::resolve1::domains().await {
        // No such link yet: it holds no domains, so nothing to skip.
        return dns::resolved_domains(&rows, super::resolve1::ifindex(dev).unwrap_or(0));
    }
    let _ = dev;
    search.to_vec()
}

/// What the OS holds for our names, read live on each platform.
async fn registration_readback(dev: &str, want: &[String]) -> anyhow::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let link = match super::resolve1::ifindex(dev) {
            Ok(link) => Some(link),
            Err(_) if want.is_empty() => return Ok(true),
            Err(_) => return Ok(false),
        };
        let Ok(rows) = super::resolve1::domains().await else { return Ok(want.is_empty()) };
        let has_responder = super::resolve1::has_dns(dev, dns::RESPONDER_V6).await;
        Ok(resolved_registration_matches(link, &rows, has_responder, want))
    }
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| super::command("/usr/sbin/scutil").arg("--dns").output())
            .await
            .map_err(|e| anyhow!("scutil task failed: {e}"))?;
        let Ok(out) = out else { return Ok(false) };
        if !out.status.success() {
            return Ok(false);
        }
        Ok(scutil_registration_matches(&String::from_utf8_lossy(&out.stdout), want))
    }
    #[cfg(windows)]
    {
        let dev = dev.to_string();
        let out = tokio::task::spawn_blocking(move || {
            super::tun::windows::powershell()
                .args(["-NoProfile", "-NonInteractive", "-Command", &windows_registration_script(&dev)])
                .output()
        })
        .await
        .map_err(|e| anyhow!("registration readback task failed: {e}"))?;
        let Ok(out) = out else { return Ok(false) };
        if !out.status.success() {
            return Ok(false);
        }
        Ok(windows_registration_matches(&String::from_utf8_lossy(&out.stdout), want))
    }
    #[cfg(target_os = "android")]
    {
        let _ = (dev, want);
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "android")))]
    {
        let _ = (dev, want);
        Ok(false)
    }
}

/// Does `label` resolve anywhere else on this host: as a single-label name
/// in the upstream DNS, or under one of the host's own search domains (the
/// mesh excluded)? The search forms are asked through the system resolver, so
/// each goes where the host's own lookups for it go (split DNS, the hosts
/// file). The single-label form is asked of the upstream servers directly:
/// systemd-resolved answers every single-label lookup with a temporary
/// failure, which would never settle. The hosts file is checked separately.
fn check_elsewhere(label: &str, servers: &[IpAddr], search: &[String], mesh: Option<&str>) -> Upstream {
    let forms = dns::shadow_queries(label, search, mesh);
    // Android's system resolver sends every lookup to the VPN's resolver,
    // including the app's own lookups. Asking the phone's upstream servers
    // directly avoids reading our own served answer back as "elsewhere". A
    // phone resolver that cannot answer a single label (SERVFAIL or timeout:
    // an emulator's stub resolver, or a link whose resolver does not recurse
    // bare names) offers no name to preserve, so the mesh name is served and
    // the check runs again on the settled recheck interval.
    #[cfg(target_os = "android")]
    {
        let servers = port53(servers);
        let mut verdicts = Vec::new();
        for form in forms {
            for t in [dns::TYPE_A, dns::TYPE_AAAA] {
                verdicts.push(dns::upstream_verdict(&[ask_upstream(&form, t, &servers)]));
            }
        }
        return android_shadow_verdict(dns::fold_verdicts(&verdicts));
    }
    #[cfg(not(target_os = "android"))]
    {
        let mut forms = forms.into_iter();
        let root = forms.next().unwrap_or_default();
        let root_answers: Vec<_> = [dns::TYPE_A, dns::TYPE_AAAA].iter().map(|t| ask_upstream(&root, *t, &port53(servers))).collect();
        let mut verdicts = vec![dns::upstream_verdict(&root_answers)];
        verdicts.extend(forms.map(|n| system_lookup(&format!("{n}."))));
        dns::fold_verdicts(&verdicts)
    }
}

/// The shadow verdict on Android, where the VPN resolver receives every
/// lookup: a phone resolver that cannot answer a single label (SERVFAIL or
/// timeout) has no name to preserve, so the mesh name is served and the check
/// reruns on the settled interval. A name that resolves stays shadowed. Pure.
#[cfg(any(target_os = "android", test))]
fn android_shadow_verdict(verdict: Upstream) -> Upstream {
    match verdict {
        Upstream::Unknown => Upstream::Absent,
        v => v,
    }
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
        Err(e) => wsa_verdict(e.raw_os_error()),
    }
}

/// A Windows lookup failure: WSAHOST_NOT_FOUND and WSANO_DATA settle "no such
/// name", anything else does not. Pure.
pub fn wsa_verdict(code: Option<i32>) -> Upstream {
    match code {
        Some(11001) | Some(11004) => Upstream::Absent,
        _ => Upstream::Unknown,
    }
}

fn port53(servers: &[IpAddr]) -> Vec<std::net::SocketAddr> {
    servers.iter().map(|ip| std::net::SocketAddr::new(*ip, 53)).collect()
}

/// Public resolvers asked when the host's own resolver drops queries for
/// unknown top-level domains (many home routers do: no answer at all, while
/// real domains resolve).
pub const PUBLIC_RESOLVERS: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
];

/// A name every working resolver answers: the control that tells a resolver
/// that drops unknown names from one that is not reachable at all.
const CONTROL_DOMAIN: &str = "com";

/// Does `name` exist in the upstream DNS as a domain (a top-level domain
/// such as `dev`)? Asks the host's resolvers for its SOA and NS records;
/// when they give no answer but do answer the control, asks the public
/// resolvers too.
pub fn public_domain_check(name: &str) -> Upstream {
    let (servers, _) = read_resolv_conf();
    let public: Vec<_> = PUBLIC_RESOLVERS.iter().map(|ip| std::net::SocketAddr::new(*ip, 53)).collect();
    public_domain_check_via(name, &port53(&servers), &public)
}

/// `public_domain_check` against the given resolvers.
pub(crate) fn public_domain_check_via(
    name: &str,
    host: &[std::net::SocketAddr],
    public: &[std::net::SocketAddr],
) -> Upstream {
    let ask = |n: &str, servers: &[std::net::SocketAddr]| {
        let r: Vec<_> = [dns::TYPE_SOA, dns::TYPE_NS].iter().map(|t| ask_upstream(n, *t, servers)).collect();
        dns::upstream_verdict(&r)
    };
    let name = dns::canonical(name);
    let local = ask(&name, host);
    if local != Upstream::Unknown {
        return local;
    }
    let control = ask_upstream(CONTROL_DOMAIN, dns::TYPE_SOA, host).is_some();
    if !control {
        return Upstream::Unknown;
    }
    let each: Vec<Upstream> = public.iter().map(|p| ask(&name, std::slice::from_ref(p))).collect();
    public_verdict(local, control, &each)
}

/// The verdict on a candidate mesh name: the host's resolver when it
/// answered; otherwise, when it answered the control (it drops unknown
/// names), the public resolvers: any positive answer refuses, and it is
/// absent only when EVERY public resolver said so. Anything else is unknown,
/// which refuses (fail closed). Pure.
pub fn public_verdict(local: Upstream, control_answered: bool, public: &[Upstream]) -> Upstream {
    if local != Upstream::Unknown || !control_answered {
        return local;
    }
    if public.contains(&Upstream::Resolves) {
        return Upstream::Resolves;
    }
    if !public.is_empty() && public.iter().all(|v| *v == Upstream::Absent) {
        return Upstream::Absent;
    }
    Upstream::Unknown
}

/// The host's own domains (search and, on Linux, every link's routing and
/// search domains), for refusing a mesh name that would capture one.
pub async fn host_domains_now() -> Vec<String> {
    host_domains(crate::mesh::IFNAME, &host_search_domains()).await
}

/// One query, to the first server that answers.
fn ask_upstream(name: &str, qtype: u16, servers: &[std::net::SocketAddr]) -> Option<dns::Response> {
    use std::net::{SocketAddr, UdpSocket};
    const QUERY_WAIT: Duration = Duration::from_millis(1200);
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).ok()?;
    let id = u16::from_be_bytes(id);
    let query = dns::build_query(id, &format!("{name}."), qtype).ok()?;
    for server in servers {
        let bind: SocketAddr = if server.is_ipv6() { "[::]:0".parse().ok()? } else { "0.0.0.0:0".parse().ok()? };
        let Ok(sock) = UdpSocket::bind(bind) else { continue };
        if sock.set_read_timeout(Some(QUERY_WAIT)).is_err() || sock.connect(*server).is_err() {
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

/// Point the OS at the responder for the mesh domain (routing only) and add
/// `b.<mesh>` as a search domain (which is what resolves a bare `dvps`).
/// `None` withdraws it.
#[cfg(target_os = "linux")]
async fn register(dev: &str, domains: &[String]) -> Result<Applied, String> {
    // systemd-resolved takes link changes from root, or from a caller polkit
    // allows: `tunlion up --install --system` installs the rule that lets the
    // service's user make exactly these calls. Without it the call is refused
    // and `status` says names work only through tunlion's own commands.
    //
    // systemd-resolved, per link: only queries under the mesh name (and bare
    // names, through the search domain) reach the responder. `default-route
    // false` goes FIRST, so the link is never a default DNS route in between;
    // a failure part way reverts the link. Without resolved nothing is
    // registered: rewriting resolv.conf would fight its owner (NetworkManager,
    // dhclient) and put every lookup through this responder.
    super::resolve1::apply(dev, super::resolve1::plan(dns::RESPONDER_V6, domains).as_ref())
        .await
        .map_err(|e| format!("{e}; names work through `tunlion shell` and the proxy, and `tunlion doctor` says how to get them system-wide"))?;
    Ok(Applied::all(domains))
}

/// macOS: the label and the local mesh name in one volatile dynamic-store
/// key (the label's `b.<label>` in a second, searched), through the network
/// helper when not root, which checks each domain. When the pair is refused
/// and the label alone is not, the label is registered and the local name's
/// refusal is reported, so the pair is not retried for ever.
#[cfg(target_os = "macos")]
async fn register(_dev: &str, domains: &[String]) -> Result<Applied, String> {
    let d: Vec<&str> = domains.iter().map(String::as_str).collect();
    match super::tun::set_mesh_dns_async(&d).await {
        Ok(()) => Ok(Applied::all(domains)),
        Err(e) if d.len() == 2 => match super::tun::set_mesh_dns_async(&d[..1]).await {
            Ok(()) => {
                let permanent = e
                    .downcast_ref::<super::tun::helper::Refused>()
                    .is_some_and(super::tun::helper::Refused::unknown_request);
                Ok(Applied { domains: domains[..1].to_vec(), refused: Some((domains[1].clone(), format!("{e:#}"), permanent)) })
            }
            Err(_) => Err(format!("{e:#}")),
        },
        Err(e) => Err(format!("{e:#}")),
    }
}

/// macOS, for `Drop` (no runtime to await on): the same withdrawal, blocking.
#[cfg(target_os = "macos")]
fn register_blocking(_dev: &str, domains: &[String]) -> Result<Applied, String> {
    let d: Vec<&str> = domains.iter().map(String::as_str).collect();
    super::tun::set_mesh_dns(&d).map(|()| Applied::all(domains)).map_err(|e| format!("{e:#}"))
}

/// Windows: an NRPT rule sends `<mesh>` and everything under it to the
/// responder, and `b.<mesh>` is our adapter's connection-specific suffix,
/// which the DNS client appends to a bare name. Needs administrator rights
/// (the tunlion service). The rule outlives the daemon, so a start removes a
/// crashed run's rule, and stop and `tunlion uninstall` remove it.
#[cfg(windows)]
async fn register(dev: &str, domains: &[String]) -> Result<Applied, String> {
    let (dev, domains) = (dev.to_string(), domains.to_vec());
    tokio::task::spawn_blocking(move || register_blocking(&dev, &domains))
        .await
        .map_err(|e| format!("the DNS client settings task: {e}"))?
}

#[cfg(windows)]
fn register_blocking(dev: &str, domains: &[String]) -> Result<Applied, String> {
    // The overlay service's adapter: the service sets (and, when the
    // session ends, removes) the rules.
    if super::tun::overlay_svc::attached() {
        let line = if domains.is_empty() { "dns clear".to_string() } else { format!("dns set {}", domains.join(" ")) };
        return super::tun::overlay_svc::request(&line).map(|()| Applied::all(domains)).map_err(|e| format!("{e:#}"));
    }
    let out = super::tun::windows::powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", &nrpt_script(dev, domains)])
        .output()
        .map_err(|e| format!("powershell: {e}"))?;
    if out.status.success() {
        return Ok(Applied::all(domains));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let first = err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("failed");
    Err(format!(
        "the DNS client settings need administrator rights ({}): {first}; names work through `tunlion shell` and the proxy meanwhile",
        crate::mesh::kernel_overlay_how(crate::mesh::OverlayPlatform::Windows)
    ))
}

/// Remove what a daemon registered that outlives it: the Windows NRPT rule,
/// and a root macOS daemon's dynamic-store keys. Called at a daemon's
/// graceful stop (which exits without dropping the endpoint) and by
/// `tunlion uninstall`. A Linux link's settings go with the link, and the
/// macOS helper removes its own keys when its session or it ends.
pub fn withdraw_os_names() -> Result<(), String> {
    // The overlay service removes its rules when the session ends.
    #[cfg(windows)]
    if super::tun::overlay_svc::attached() {
        return Ok(());
    }
    #[cfg(windows)]
    return register_blocking(crate::mesh::IFNAME, &[]).map(|_| ());
    #[cfg(target_os = "macos")]
    if unsafe { libc::geteuid() } == 0 {
        return super::tun::set_mesh_dns(&[]).map_err(|e| format!("{e:#}"));
    }
    #[cfg(not(windows))]
    Ok(())
}

/// The prefix of every NRPT rule comment tunlion writes.
pub const NRPT_COMMENT: &str = "tunlion";

/// The comment on the NRPT rules registered for adapter `dev`:
/// `tunlion:<dev>`. Each registrant (an elevated daemon, the overlay
/// service) finds, reads back and removes only its own rules, never another
/// adapter's. Pure.
pub fn nrpt_comment(dev: &str) -> String {
    format!("{NRPT_COMMENT}:{dev}")
}

/// Did tunlion write an NRPT rule with this comment (for any adapter, or
/// the bare prefix of builds before per-adapter comments)? Pure.
pub fn nrpt_comment_is_ours(comment: &str) -> bool {
    comment == NRPT_COMMENT || comment.strip_prefix(NRPT_COMMENT).is_some_and(|r| r.starts_with(':') && r.len() > 1)
}

/// The PowerShell that applies `domains` (or withdraws ours, empty): one
/// NRPT rule per domain, and `b.<first>` as the adapter's suffix. Every value
/// in it is a validated label or a constant. Pure.
pub fn nrpt_script(dev: &str, domains: &[String]) -> String {
    // The adapter name is part of the script (its rules' comment, its
    // suffix): only a name that is a DNS label reaches it.
    if !dns::label_ok(dev) {
        return format!("throw 'not an adapter name tunlion registers names for: {}'", dev.escape_default().to_string().replace('\'', ""));
    }
    let comment = nrpt_comment(dev);
    let remove = format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | ForEach-Object {{ Remove-DnsClientNrptRule -Name $_.Name -Force }}"
    );
    let suffix = |s: &str| {
        format!("Set-DnsClient -InterfaceAlias '{dev}' -ConnectionSpecificSuffix '{s}' -RegisterThisConnectionsAddress $false")
    };
    let valid = !domains.is_empty() && dns::label_ok(dev) && domains.iter().all(|m| dns::mesh_name_problem(m).is_none());
    match domains.first().filter(|_| valid) {
        Some(first) => format!(
            "$ErrorActionPreference = 'Stop'; {remove}; {}{}; Clear-DnsClientCache",
            domains
                .iter()
                .map(|m| format!(
                    "Add-DnsClientNrptRule -Namespace '.{m}' -NameServers '{}' -Comment '{comment}' | Out-Null; ",
                    dns::RESPONDER_V6
                ))
                .collect::<String>(),
            suffix(&dns::bare_domain(first))
        ),
        None => format!(
            "$ErrorActionPreference = 'Stop'; {remove}; \
             if (Get-NetAdapter -Name '{dev}' -ErrorAction SilentlyContinue) {{ {} }}; Clear-DnsClientCache",
            suffix("")
        ),
    }
}

#[cfg(target_os = "android")]
async fn register(_dev: &str, domains: &[String]) -> Result<Applied, String> {
    // The VpnService.Builder owns DNS server and search-domain registration on
    // Android; the zone is served through that interface and the plan exposes
    // the same responder and bare-name domain.
    Ok(Applied::all(domains))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "android")))]
async fn register(_dev: &str, _domains: &[String]) -> Result<Applied, String> {
    Err("not supported on this system yet; use `tunlion shell` or the proxy".into())
}

#[cfg(test)]
mod signed_label_tests {
    use super::*;

    fn entry(name: &str, key: &[u8; 32]) -> Entry {
        Entry { name: name.into(), v6: filament_overlay::addr_from_pubkey(key), v4: None }
    }

    #[test]
    fn the_owner_signed_name_is_the_dns_label() {
        let (dovm, other) = ([7u8; 32], [9u8; 32]);
        // The link proved nothing, so the entry carries the key name.
        let live = vec![entry("3d0d9df3f6e1f3ae884e", &dovm), entry("loose", &other)];
        let given: BTreeMap<[u8; 32], String> = [(dovm, "dovm".to_string())].into();
        let out = signed_labels(live.clone(), &given);
        assert_eq!(out[0].name, "dovm", "the signed name labels the device, not its key");
        assert_eq!(out[1].name, "loose", "a device no signed name covers keeps its proved name");
        // A rename is the next rebuild's input: the label follows it.
        let renamed: BTreeMap<[u8; 32], String> = [(dovm, "server".to_string())].into();
        assert_eq!(signed_labels(live, &renamed)[0].name, "server");
        // The bare and mesh forms both resolve it, and only it.
        let zone = Zone::new(Some("m1"), signed_labels(vec![entry("3d0d", &dovm)], &given), &Default::default());
        assert!(zone.resolve("dovm").is_some() && zone.resolve("dovm.m1").is_some());
        assert!(zone.resolve("3d0d").is_none());
    }
}

#[cfg(test)]
mod tests {

    /// The startup line says what `status` and `doctor` say: on a host whose
    /// lookups bypass systemd-resolved's search list (a resolv.conf that is not
    /// its stub file), bare names are not claimed.
    #[test]
    fn the_registration_line_claims_only_what_the_verdict_allows() {
        use crate::names_reach::Reach;
        let domains = vec!["lion".to_string()];
        let wide = registered_line(&domains, &[], None, Reach::SystemWide);
        assert_eq!(wide, "  device names: `<device>` and `<device>.lion` resolve on this host");
        let partial = registered_line(&domains, &[], None, Reach::Partial);
        assert!(!partial.contains("resolve on this host") && !partial.contains("`<device>` and"), "{partial}");
        assert!(partial.contains("bare names are not searched here") && partial.contains("`tunlion doctor`"), "{partial}");
        let skipped = registered_line(&domains, &["homelab"], None, Reach::Partial);
        assert!(!skipped.contains("`<device>` and"), "{skipped}");
    }
    use super::*;

    #[test]
    fn an_android_upstream_that_cannot_answer_a_single_label_serves_the_mesh_name() {
        assert_eq!(android_shadow_verdict(Upstream::Unknown), Upstream::Absent);
        assert_eq!(android_shadow_verdict(Upstream::Absent), Upstream::Absent);
        assert_eq!(android_shadow_verdict(Upstream::Resolves), Upstream::Resolves);
    }

    /// A rebuild that panics still releases the single-flight latch, so the
    /// next refresh rebuilds. Left set, names never re-registered for the
    /// life of the daemon.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rebuild_that_panics_releases_its_latch() {
        let access: Arc<dyn Fn() -> HostAccess + Send + Sync> = Arc::new(|| panic!("a rebuild that panics"));
        let svc = Arc::new(NameService::new(None, access, Arc::new(crate::host::NoLog), None));
        svc.rebuild_soon();
        for _ in 0..500 {
            if !svc.running.load(Ordering::Acquire) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the rebuild latch is still set after the rebuild ended");
    }

    #[test]
    fn newly_served_lists_only_names_added_since_the_last_announcement() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(newly_served(&set(&[]), &set(&["peer", "owner"])), vec!["owner", "peer"]);
        assert_eq!(newly_served(&set(&["owner", "peer"]), &set(&["peer", "owner"])), Vec::<String>::new());
        assert_eq!(newly_served(&set(&["owner"]), &set(&["peer", "owner"])), vec!["peer"]);
        assert_eq!(newly_served(&set(&["owner", "peer"]), &set(&["owner"])), Vec::<String>::new());
    }

    /// A served device name is announced once, after the zone has it, so a
    /// gate can wait for that event instead of guessing when the check settled.
    #[test]
    fn a_served_name_is_announced_once_after_it_is_live() {
        let log = Arc::new(crate::host::VecLog::new());
        let svc = Arc::new(NameService::new(
            Some("tunlion-test0".into()),
            Arc::new(|| HostAccess::default()),
            log.clone(),
            None,
        ));
        let now = now_secs();
        {
            let mut st = svc.state.lock().unwrap();
            st.entries = vec![entry("peer", 1)];
            st.checked.insert("peer".into(), (Upstream::Absent, now));
        }
        assert!(svc.rebuild_zone().is_some());
        assert!(svc.zone().resolve("peer").is_some(), "the event is only safe after the zone serves it");
        let lines: Vec<String> = log.take().into_iter().map(|(_, l)| l).collect();
        assert_eq!(lines.iter().filter(|l| l.contains("names: 'peer' served on this host")).count(), 1, "{lines:?}");
        assert!(svc.rebuild_zone().is_some());
        let lines: Vec<String> = log.take().into_iter().map(|(_, l)| l).collect();
        assert!(!lines.iter().any(|l| l.contains("names: 'peer' served on this host")), "said once: {lines:?}");
    }

    #[test]
    fn registration_follows_the_host_and_retries_with_backoff() {
        // Taken by a host domain: that one is not wanted; free: all of ours.
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(desired(&v(&["lab"]), &v(&["office.lab"])), v(&[]));
        assert_eq!(desired(&v(&["aerukz4jvp", "lab"]), &v(&["office.lab"])), v(&["aerukz4jvp"]));
        assert_eq!(desired(&v(&["aerukz4jvp", "lab"]), &[]), v(&["aerukz4jvp", "lab"]));
        assert_eq!(desired(&[], &[]), v(&[]));
        let want = v(&["lab"]);
        let mut reg = Reg::default();
        assert!(due(&reg, &want, 0), "never applied");
        reg.applied = Some(want.clone());
        assert!(!due(&reg, &want, 0), "applied and unchanged");
        // The host starts using the mesh name: withdrawn on the next rebuild.
        assert!(due(&reg, &vec![], 0));
        // A failure is retried after the backoff, not every rebuild.
        reg.failed = Some((100, 1));
        reg.failed_want = Some(want.clone());
        assert!(!due(&reg, &want, 100 + backoff(1) - 1));
        assert!(due(&reg, &want, 100 + backoff(1)));
        assert_eq!(backoff(0), 30);
        assert_eq!(backoff(9), 600);
    }

    /// The state files are owner-only whatever was there before: a world-
    /// readable leftover of the temporary file is narrowed, not inherited.
    /// (No umask change: that is process-wide and races parallel tests.)
    #[cfg(unix)]
    #[test]
    fn the_state_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("names-cache-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("names-checked.json");
        let known = known_path(&path);
        for p in [&path, &known] {
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, b"{}").unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o666)).unwrap();
        }
        let mut c = BTreeMap::new();
        c.insert("dvps".to_string(), (Upstream::Absent, 1));
        save_checked(&path, &c);
        let mut k = BTreeMap::new();
        k.insert([7u8; 32], entry("dvps", 7));
        save_known(&known, &k);
        for p in [&path, &known] {
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
        assert_eq!(load_checked(&path).get("dvps"), Some(&(Upstream::Absent, 1)));
        assert_eq!(load_known(&known), k);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn entry(name: &str, n: u16) -> Entry {
        Entry { name: name.into(), v6: std::net::Ipv6Addr::new(0xfdf1, 0x1af7, 0xc30d, 1, 0, 0, 0, n), v4: None }
    }

    /// Offline, a remembered device keeps its name while the local store
    /// lists it as a member; a live link always wins; a removed device is
    /// never served from memory.
    #[test]
    fn remembered_members_resolve_offline() {
        let mut known = BTreeMap::new();
        known.insert([1u8; 32], entry("dvps", 1));
        known.insert([2u8; 32], entry("gone", 2));
        let members: BTreeSet<[u8; 32]> = [[1u8; 32]].into_iter().collect();
        // No live links at all (the server unreachable after a restart).
        assert_eq!(merge_known(&[], &known, &members), vec![entry("dvps", 1)]);
        // Control: not a member, not served.
        assert_eq!(merge_known(&[], &known, &BTreeSet::new()), vec![]);
        // A live link for the same device under a new name wins outright.
        let live = vec![entry("dvps2", 1)];
        assert_eq!(merge_known(&live, &known, &members), live);
        // A live link for another device keeps the remembered one.
        let other = vec![entry("mac", 3)];
        assert_eq!(merge_known(&other, &known, &members), vec![entry("mac", 3), entry("dvps", 1)]);
        // A live device that took the remembered name (another key): the live
        // one keeps the name; the stale one never makes it ambiguous.
        let took = vec![entry("dvps", 9)];
        assert_eq!(merge_known(&took, &known, &members), took);
        // A live device on the remembered device's v4 (the /15 collides):
        // both stay named. Which of them answers `A` is `a_records`'s.
        let mut v4 = entry("other", 8);
        v4.v4 = Some(std::net::Ipv4Addr::new(198, 18, 0, 1));
        let mut k4 = BTreeMap::new();
        let mut kept = entry("dvps", 1);
        kept.v4 = Some(std::net::Ipv4Addr::new(198, 18, 0, 1));
        k4.insert([1u8; 32], kept.clone());
        assert_eq!(merge_known(&[v4.clone()], &k4, &members), vec![v4, kept]);
    }

    /// A key that derives another device's v4 address takes neither its
    /// name nor its `A` record: the names answer `AAAA` for both, and `A`
    /// only for an address one key claims and holds.
    #[test]
    fn a_shared_v4_address_answers_aaaa_only_and_drops_no_name() {
        use super::super::v4_owner::{decide, Claim, Rank};
        let (one, two, lone) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let shared = std::net::Ipv4Addr::new(198, 18, 0, 1);
        let alone = std::net::Ipv4Addr::new(198, 18, 0, 2);
        let e = |name: &str, k: &[u8; 32], a| Entry { name: name.into(), v6: filament_overlay::addr_from_pubkey(k), v4: Some(a) };
        let held = decide(&[
            (shared, Claim { key: one, rank: Rank::Outside, first: Some(0) }),
            (shared, Claim { key: two, rank: Rank::Outside, first: Some(1) }),
            (alone, Claim { key: lone, rank: Rank::Outside, first: Some(2) }),
        ]);
        let out = a_records(vec![e("mac", &one, shared), e("laptop", &two, shared), e("pi", &lone, alone)], &held);
        assert_eq!(out.iter().map(|e| (e.name.as_str(), e.v4)).collect::<Vec<_>>(), vec![("mac", None), ("laptop", None), ("pi", Some(alone))]);
        // An address a key never claimed here answers no A either.
        assert_eq!(a_records(vec![e("pi", &lone, shared)], &held)[0].v4, None);
        // The remembered device is still served beside the live one.
        let mut known = BTreeMap::new();
        known.insert(one, e("mac", &one, shared));
        let members: BTreeSet<[u8; 32]> = [one].into_iter().collect();
        let served = merge_known(&[e("laptop", &two, shared)], &known, &members);
        assert!(served.iter().any(|x| x.name == "mac"), "the remembered name stays: {served:?}");
    }

    /// The Rust functions agree with proofs/names_model.py on every case it
    /// generates (`python3 proofs/names_model.py --vectors`).
    #[test]
    fn merge_and_due_match_the_model() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../../proofs/names_vectors.json")).unwrap();
        let key = |k: &serde_json::Value| [k.as_str().unwrap()[1..].parse::<u8>().unwrap(); 32];
        let ent = |e: &serde_json::Value| entry(e[0].as_str().unwrap(), e[1].as_str().unwrap()[1..].parse().unwrap());
        let merges = v["merge_known"].as_array().unwrap();
        assert!(merges.len() > 100);
        for c in merges {
            let live: Vec<Entry> = c["live"].as_array().unwrap().iter().map(ent).collect();
            let known: BTreeMap<[u8; 32], Entry> =
                c["known"].as_object().unwrap().iter().map(|(k, e)| (key(&serde_json::json!(k)), ent(e))).collect();
            let members: BTreeSet<[u8; 32]> = c["members"].as_array().unwrap().iter().map(key).collect();
            let out: Vec<Entry> = c["out"].as_array().unwrap().iter().map(ent).collect();
            assert_eq!(merge_known(&live, &known, &members), out, "{c}");
        }
        let dues = v["due"].as_array().unwrap();
        assert!(dues.len() > 100);
        let opt = |x: &serde_json::Value| x.as_str().map(str::to_string).into_iter().collect::<Vec<String>>();
        for c in dues {
            let reg = Reg {
                applied: c["applied"].as_str().map(|a| vec![a.to_string()]),
                failed: c["failed"].as_array().map(|f| (f[0].as_u64().unwrap(), f[1].as_u64().unwrap() as u32)),
                failed_want: c["failed"].is_array().then(|| opt(&c["failed_want"])),
                said: None,
            };
            assert_eq!(due(&reg, &opt(&c["want"]), c["now"].as_u64().unwrap()), c["due"].as_bool().unwrap(), "{c}");
        }
    }

    /// A fake resolver on loopback: `answer(qname)` is `Some(true)` for a
    /// positive answer, `Some(false)` for NXDOMAIN, `None` to drop the query.
    fn fake_resolver(answer: fn(&str) -> Option<bool>) -> std::net::SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let q = &buf[..n];
                let Ok((labels, after)) = dns::read_name(q, 12) else { continue };
                let name = labels.iter().map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>().join(".");
                let Some(yes) = answer(&name) else { continue };
                let mut r = q[..after + 4].to_vec();
                r[2] = 0x81;
                r[3] = if yes { 0x80 } else { 0x83 };
                r[6..8].copy_from_slice(&[0, yes as u8]);
                r[8..12].copy_from_slice(&[0, 0, 0, 0]);
                if yes {
                    // One record of the asked type, empty rdata: a name pointer
                    // to the question, type, class IN, TTL 60, length 0.
                    r.extend_from_slice(&[0xC0, 0x0C, q[after], q[after + 1], 0, 1, 0, 0, 0, 60, 0, 0]);
                }
                let _ = sock.send_to(&r, from);
            }
        });
        addr
    }

    /// A home router that drops queries for unknown top-level domains but
    /// answers real ones: the public resolvers decide. A real TLD is still
    /// refused, and unreachable public resolvers refuse (fail closed).
    #[test]
    fn a_resolver_that_drops_unknown_names_falls_back_to_public_ones() {
        let router = fake_resolver(|n| match n {
            "com" | "dev" => Some(true),
            _ => None,
        });
        let public = fake_resolver(|n| Some(n == "com" || n == "dev"));
        let public2 = fake_resolver(|n| Some(n == "com" || n == "dev"));
        let silent = fake_resolver(|_| None);
        assert_eq!(public_domain_check_via("lion", &[router], &[public, public2]), Upstream::Absent);
        // Denied arm: a real public TLD, through the router and through the fallback.
        assert_eq!(public_domain_check_via("dev", &[router], &[public, public2]), Upstream::Resolves);
        assert_eq!(public_domain_check_via("dev", &[silent], &[public, public2]), Upstream::Unknown, "no control: offline");
        // Both public resolvers unreachable: refused, not allowed.
        assert_eq!(public_domain_check_via("lion", &[router], &[silent, silent]), Upstream::Unknown);
        // One of the two silent: not enough to call it absent.
        assert_eq!(public_domain_check_via("lion", &[router], &[public, silent]), Upstream::Unknown);
        // Control: a router that answers NXDOMAIN itself is believed directly.
        let honest = fake_resolver(|n| Some(n == "com"));
        assert_eq!(public_domain_check_via("lion", &[honest], &[silent]), Upstream::Absent);
    }

    #[test]
    fn the_public_verdict_needs_every_public_resolver() {
        use Upstream::*;
        assert_eq!(public_verdict(Absent, false, &[]), Absent);
        assert_eq!(public_verdict(Resolves, true, &[Absent, Absent]), Resolves);
        assert_eq!(public_verdict(Unknown, false, &[Absent, Absent]), Unknown);
        assert_eq!(public_verdict(Unknown, true, &[Absent, Absent]), Absent);
        assert_eq!(public_verdict(Unknown, true, &[Absent, Resolves]), Resolves);
        assert_eq!(public_verdict(Unknown, true, &[Absent, Unknown]), Unknown);
        assert_eq!(public_verdict(Unknown, true, &[]), Unknown);
    }

    /// The real rebuild, offline: a daemon restarted with no live link (no
    /// server, no peer) and its state files from an earlier run. The member
    /// it remembered keeps `<device>.<label>`, and its bare name from the
    /// settled verdict; a device the store no longer lists as a member is not
    /// served from memory (denied arm); and with no remembered file the same
    /// restart serves nothing (control: the names came from memory).
    #[test]
    fn a_restart_with_no_server_keeps_remembered_members() {
        use crate::access_store::PersistentAccessStore;
        use tunlion_objects::{CredKind, Credential, Object, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let dir = std::env::temp_dir().join(format!("names-offline-{}-{}", std::process::id(), now_secs()));
        let cfg = dir.join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let (sk, pk) = (phrase.signing_key(), phrase.signing_key().public_key());
        let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let (me, mem, gone) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let now = now_secs();
        let mut ps = PersistentAccessStore::open(&cfg).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        ps.insert_signed(&sign(Object::Genesis {
            cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None },
        }))
        .unwrap();
        ps.insert_signed(&sign(Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [me, mem, gone] {
            ps.insert_signed(&sign(Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.insert_signed(&sign(Object::Remove { device: gone })).unwrap();
        ps.record_heard(now).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        let label = crate::access_store::mesh_label_of(ps.store()).unwrap();
        let (store, local) = (ps.store_arc(), ps.local_state().clone());
        let access: Arc<dyn Fn() -> HostAccess + Send + Sync> = Arc::new(move || HostAccess {
            self_key: Some(me),
            store: Some(store.clone()),
            local: local.clone(),
            now_utc: now,
            ..HostAccess::default()
        });
        // What an earlier run left: both devices remembered, `memdev`
        // settled absent upstream.
        let cache = dir.join("names-checked.json");
        let mut known = BTreeMap::new();
        known.insert(mem, entry("memdev", 2));
        known.insert(gone, entry("gonedev", 3));
        save_known(&known_path(&cache), &known);
        let mut checked = BTreeMap::new();
        checked.insert("memdev".to_string(), (Upstream::Absent, now));
        checked.insert("gonedev".to_string(), (Upstream::Absent, now));
        save_checked(&cache, &checked);

        let svc = NameService::new(None, access.clone(), Arc::new(crate::host::NoLog), Some(cache.clone()));
        let _ = svc.rebuild_zone();
        let z = svc.zone();
        assert_eq!(z.mesh(), Some(label.as_str()));
        assert_eq!(z.resolve(&format!("memdev.{label}")).map(|e| e.v6), Some(entry("memdev", 2).v6));
        assert_eq!(z.resolve("memdev").map(|e| e.v6), Some(entry("memdev", 2).v6), "settled bare name");
        assert_eq!(z.resolve(&format!("gonedev.{label}")), None, "a removed device is not served from memory");
        assert_eq!(z.resolve("gonedev"), None);
        // `dial` agrees with what the zone serves.
        assert!(svc.with_known(vec![]).iter().any(|e| e.name == "memdev"));
        assert!(!svc.with_known(vec![]).iter().any(|e| e.name == "gonedev"));

        // Control: the same restart without the remembered file serves nothing.
        std::fs::remove_file(known_path(&cache)).unwrap();
        let bare = NameService::new(None, access, Arc::new(crate::host::NoLog), Some(cache));
        let _ = bare.rebuild_zone();
        assert_eq!(bare.zone().resolve(&format!("memdev.{label}")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A remembered file can only add overlay addresses and servable names.
    #[test]
    fn the_known_file_holds_only_overlay_entries() {
        let dir = std::env::temp_dir().join(format!("names-known-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("names-known.json");
        let good = hex::encode([1u8; 32]);
        let bad = hex::encode([2u8; 32]);
        let worse = hex::encode([3u8; 32]);
        std::fs::write(
            &path,
            format!(r#"{{"{good}":["dvps","fdf1:1af7:c30d:1::1",null],"{bad}":["x","2001:db8::1",null],"{worse}":["b","fdf1:1af7:c30d:1::3",null],"zz":["y","fdf1:1af7:c30d:1::4",null]}}"#),
        )
        .unwrap();
        let k = load_known(&path);
        assert_eq!(k.len(), 1, "{k:?}");
        assert_eq!(k.get(&[1u8; 32]), Some(&entry("dvps", 1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Withdrawing what was never applied costs no OS call where the settings
    /// live on our own link; elsewhere a withdraw always runs (crash cleanup).
    #[test]
    fn a_withdraw_runs_only_when_something_can_be_there() {
        let mut reg = Reg::default();
        assert!(!needs_call(&reg, &[], true));
        assert!(needs_call(&reg, &[], false));
        assert!(needs_call(&reg, &["lab".into()], true));
        reg.applied = Some(vec![]);
        assert!(!needs_call(&reg, &[], true));
        reg.applied = Some(vec!["lab".into()]);
        assert!(needs_call(&reg, &[], true));
    }

    /// A local name refused for a reason that may pass is retried under the
    /// backoff; an older helper's "unknown request" is recorded and left.
    #[test]
    fn a_partial_registration_records_what_went_in() {
        let want = vec!["aerukz4jvp".to_string(), "lion".to_string()];
        let all = Applied::all(&want);
        assert_eq!(record_partial(&want, &all), (want.clone(), false));
        let timeout = Applied { domains: want[..1].to_vec(), refused: Some(("lion".into(), "could not check that lion is not a public domain".into(), false)) };
        assert_eq!(record_partial(&want, &timeout), (want[..1].to_vec(), true));
        let old = Applied { domains: want[..1].to_vec(), refused: Some(("lion".into(), "refused".into(), true)) };
        assert_eq!(record_partial(&want, &old), (want.clone(), false));
        // Recorded as the label alone, the pair is due again after the backoff.
        let reg = Reg { applied: Some(want[..1].to_vec()), failed: Some((100, 1)), failed_want: Some(want.clone()), said: None };
        assert!(!due(&reg, &want, 100 + backoff(1) - 1));
        assert!(due(&reg, &want, 100 + backoff(1)));
    }

    /// A new mesh name during a failure streak is tried at once, not after
    /// the old name's backoff.
    #[test]
    fn a_new_name_skips_the_old_names_backoff() {
        let reg = Reg { failed: Some((100, 4)), failed_want: Some(vec!["lab".into()]), ..Reg::default() };
        assert!(!due(&reg, &vec!["lab".into()], 101));
        assert!(due(&reg, &vec!["den".into()], 101));
        assert!(due(&reg, &vec![], 101));
    }

    /// Windows: the rule and suffix name only the validated mesh and our
    /// adapter; withdrawing removes only rules carrying our comment.
    #[test]
    fn the_nrpt_script_names_only_ours() {
        let s = nrpt_script("tunlion0", &["aerukz4jvp".into(), "lion".into()]);
        assert!(s.contains("-Namespace '.aerukz4jvp' -NameServers 'fdf1:1af7:c30d::53' -Comment 'tunlion:tunlion0'"), "{s}");
        assert!(s.contains("-Namespace '.lion' -NameServers 'fdf1:1af7:c30d::53' -Comment 'tunlion:tunlion0'"), "{s}");
        assert!(s.contains("-InterfaceAlias 'tunlion0' -ConnectionSpecificSuffix 'b.aerukz4jvp'"), "{s}");
        // It removes this adapter's rules only, never another registrant's
        // (the overlay service's adapter, an elevated daemon's).
        assert!(s.contains("$_.Comment -eq 'tunlion:tunlion0'"), "{s}");
        assert!(!s.contains("-eq 'tunlion' "), "{s}");
        let svc = nrpt_script("tlsvc0", &[]);
        assert!(svc.contains("$_.Comment -eq 'tunlion:tlsvc0'") && !svc.contains("tunlion:tunlion0"), "{svc}");
        assert!(nrpt_script("x'; Remove-Item C:\\ -Recurse; '", &[]).starts_with("throw"), "a hostile adapter name never reaches a command");
        assert!(nrpt_comment_is_ours("tunlion") && nrpt_comment_is_ours("tunlion:tlsvc0"));
        assert!(!nrpt_comment_is_ours("tunlion:") && !nrpt_comment_is_ours("tunlionx") && !nrpt_comment_is_ours("corp"));
        let off = nrpt_script("tunlion0", &[]);
        assert!(off.contains("Remove-DnsClientNrptRule") && !off.contains("Add-DnsClientNrptRule"), "{off}");
        assert!(off.contains("-ConnectionSpecificSuffix ''"), "{off}");
        // An invalid name withdraws instead of reaching the script.
        for bad in ["x'; Remove-Item C:\\ -Recurse; '", "local", "a.b"] {
            assert!(!nrpt_script("tunlion0", &["lion".into(), bad.into()]).contains("Add-DnsClientNrptRule"), "{bad}");
        }
    }

    #[test]
    fn a_windows_lookup_settles_only_on_no_such_name() {
        assert_eq!(wsa_verdict(Some(11001)), Upstream::Absent);
        assert_eq!(wsa_verdict(Some(11004)), Upstream::Absent);
        assert_eq!(wsa_verdict(Some(11002)), Upstream::Unknown, "WSATRY_AGAIN");
        assert_eq!(wsa_verdict(None), Upstream::Unknown);
    }

    /// After a crash, our own `b.<mesh>` may still be on the search list: it
    /// never makes the mesh name look taken.
    #[test]
    fn our_own_stale_search_domain_never_counts() {
        let doms = vec!["b.lab".to_string(), "corp.example".to_string()];
        let mine = without_ours(doms.clone(), &["lab".to_string()]);
        assert_eq!(mine, vec!["corp.example".to_string()]);
        assert_eq!(dns::domain_taken("lab", &mine), None);
        assert_eq!(dns::domain_taken("lab", &doms), Some("b.lab"), "control: unfiltered, it would");
        // A real host domain under the mesh name still counts.
        let real = without_ours(vec!["office.lab".into()], &["lab".to_string()]);
        assert_eq!(dns::domain_taken("lab", &real), Some("office.lab"));
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    /// Linux readback: our link holds exactly the desired plan's domains and
    /// the responder, and nothing stale.
    #[test]
    fn resolved_readback_compares_the_plan_and_rejects_missing_or_stale() {
        let want = v(&["lab", "lion"]);
        let mut rows = vec![
            (7, "~lab".to_string(), true),
            (7, "lion".to_string(), true),
            (7, "b.lab".to_string(), false),
            (9, "other".to_string(), true),
        ];
        assert!(resolved_registration_matches(Some(7), &rows, true, &want));
        assert!(!resolved_registration_matches(Some(7), &rows, false, &want), "no responder on the link");
        rows.remove(2);
        assert!(!resolved_registration_matches(Some(7), &rows, true, &want), "bare search domain missing");
        rows.push((7, "b.lab".to_string(), true));
        assert!(!resolved_registration_matches(Some(7), &rows, true, &want), "routing-only flag wrong");
        rows[2].2 = false;
        rows.push((7, "stale".to_string(), true));
        assert!(!resolved_registration_matches(Some(7), &rows, true, &want), "stale own domain left");
        // Nothing wanted: the link must hold none of our settings.
        assert!(resolved_registration_matches(None, &rows, false, &[]));
        assert!(!resolved_registration_matches(Some(7), &rows, true, &[]));
        assert!(!resolved_registration_matches(Some(7), &[], true, &[]));
        assert!(!resolved_registration_matches(None, &rows, false, &want), "no link cannot carry the want");
    }

    /// macOS readback: the responder blocks hold the wanted apexes and the
    /// bare search domain, with no stale own domain behind.
    #[test]
    fn scutil_readback_requires_responder_domains_and_bare_search() {
        let want = v(&["lab", "lion"]);
        let scutil = "DNS configuration\n\nresolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 192.168.1.1\n\nresolver #2\n  domain   : lab\n  domain   : lion\n  nameserver[0] : fdf1:1af7:c30d::53\n\nresolver #3\n  search domain[0] : b.lab\n  nameserver[0] : fdf1:1af7:c30d::53\n";
        assert!(scutil_registration_matches(scutil, &want));
        let no_bare = scutil.replace("  search domain[0] : b.lab\n  nameserver[0] : fdf1:1af7:c30d::53\n", "");
        assert!(!scutil_registration_matches(&no_bare, &want), "bare search domain missing");
        let no_server = scutil.replace("fdf1:1af7:c30d::53", "10.0.0.1");
        assert!(!scutil_registration_matches(&no_server, &want), "responder missing");
        let stale = scutil.replace("domain   : lion\n", "domain   : lion\n  domain   : old\n");
        assert!(!scutil_registration_matches(&stale, &want), "stale own domain left");
        let foreign = "resolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 192.168.1.1\n";
        assert!(scutil_registration_matches(foreign, &[]));
        assert!(!scutil_registration_matches(scutil, &[]), "withdraw left our resolver behind");
    }

    /// Windows readback: our comment's NRPT rules match the wanted namespaces
    /// and responder, and the adapter carries the bare suffix.
    #[test]
    fn windows_readback_matches_our_nrpt_rules_and_adapter_suffix() {
        let want = v(&["lab", "lion"]);
        let rb = "rule|.lab|fdf1:1af7:c30d::53\r\nrule|.lion|fdf1:1af7:c30d::53\r\nsuffix|b.lab\r\n";
        assert!(windows_registration_matches(rb, &want));
        let missing = "rule|.lab|fdf1:1af7:c30d::53\r\nsuffix|b.lab\r\n";
        assert!(!windows_registration_matches(missing, &want), "one domain missing");
        let wrong_server = rb.replace("rule|.lion|fdf1:1af7:c30d::53", "rule|.lion|10.0.0.1");
        assert!(!windows_registration_matches(&wrong_server, &want), "wrong responder");
        let stale = format!("{rb}rule|.old|fdf1:1af7:c30d::53\r\n");
        assert!(!windows_registration_matches(&stale, &want), "stale own rule left");
        let wrong_suffix = rb.replace("suffix|b.lab", "suffix|b.lion");
        assert!(!windows_registration_matches(&wrong_suffix, &want), "bare suffix wrong");
        assert!(windows_registration_matches("suffix|\r\n", &[]));
        assert!(!windows_registration_matches(rb, &[]));
        let script = windows_registration_script("tunlion0");
        assert!(script.contains("Comment -eq 'tunlion:tunlion0'"), "{script}");
        assert!(script.contains("InterfaceAlias 'tunlion0'") && script.contains("ConnectionSpecificSuffix"), "{script}");
    }

    /// A permanent refusal is left out of the effective live check only, and
    /// the original recording contract is unchanged.
    #[test]
    fn a_permanent_refusal_is_only_left_out_of_the_live_check() {
        let want = v(&["lab", "lion"]);
        assert_eq!(live_want(&want, Some("lion")), v(&["lab"]));
        assert_eq!(live_want(&want, None), want);
        assert_eq!(live_want(&want, Some("other")), want);
        let old = Applied { domains: v(&["lab"]), refused: Some(("lion".into(), "unknown request".into(), true)) };
        assert_eq!(record_partial(&want, &old), (want.clone(), false));
    }

    /// A network outage fails every live lookup while the OS still holds the
    /// registration: the check reads only what the OS applied, so an outage
    /// is not a lost registration.
    #[test]
    fn an_outage_does_not_make_an_applied_registration_not_intact() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("names_svc.rs"));
        let start = src.find("async fn registration_intact").expect("the check");
        let body = &src[start..start + src[start..].find("\n    }\n").expect("its end")];
        assert_eq!(body.matches(".await").count(), 3, "{body}");
        assert!(body.contains("spawn_blocking(read_resolv_conf)"), "{body}");
        assert!(body.contains("host_domains(&dev, &search).await"), "{body}");
        assert!(body.ends_with("registration_readback(&dev, &want).await"), "{body}");
    }

    /// Another resolver that would answer for our names (a VPN's match
    /// domain equal to or under ours) reads back as not intact, from the OS
    /// state alone; a search domain of another network answers nothing of
    /// ours, nor does our bare domain echoed on the primary search list.
    #[test]
    fn a_foreign_resolver_matching_our_domain_reads_back_as_not_intact() {
        let want = v(&["lab", "lion"]);
        let ours = "resolver #1\n  search domain[0] : corp.example\n  search domain[1] : b.lab\n  nameserver[0] : 192.168.1.1\n\nresolver #2\n  domain   : lab\n  domain   : lion\n  nameserver[0] : fdf1:1af7:c30d::53\n\nresolver #3\n  search domain[0] : b.lab\n  nameserver[0] : fdf1:1af7:c30d::53\n";
        assert!(scutil_registration_matches(ours, &want));
        let vpn = |line: &str| format!("{ours}\nresolver #4\n  {line}\n  nameserver[0] : 10.8.0.1\n");
        assert!(!scutil_registration_matches(&vpn("domain   : lion"), &want), "same domain");
        assert!(!scutil_registration_matches(&vpn("domain   : corp.lab"), &want), "under ours");
        assert!(scutil_registration_matches(&vpn("search domain[0] : lion"), &want), "search only");
        assert!(scutil_registration_matches(&vpn("domain   : vpn.corp"), &want), "unrelated");
    }

    /// A live miss can ask the serialized owner to apply again, but never
    /// bypasses an active failure backoff.
    #[test]
    fn a_live_miss_reapplies_within_the_failure_backoff() {
        let want = v(&["lab"]);
        let mut reg = Reg { applied: Some(want.clone()), ..Reg::default() };
        assert!(!due_with_live(&reg, &want, 100, false));
        assert!(due_with_live(&reg, &want, 100, true), "live miss reapplies despite remembered applied");
        reg.failed = Some((100, 1));
        reg.failed_want = Some(want.clone());
        assert!(!due_with_live(&reg, &want, 100 + backoff(1) - 1, true), "backoff not bypassed");
        assert!(due_with_live(&reg, &want, 100 + backoff(1), true));
    }

    #[tokio::test]
    async fn no_os_registration_to_check_without_a_kernel_device() {
        let svc = NameService::new(
            None,
            Arc::new(|| HostAccess::default()),
            Arc::new(crate::host::NoLog),
            None,
        );
        assert!(svc.registration_intact().await.unwrap());
    }

    /// Repair runs through the existing single-flight rebuild owner and waits
    /// for it; an active failure backoff is left untouched.
    #[tokio::test(flavor = "multi_thread")]
    async fn repair_goes_through_the_serialized_owner_and_respects_backoff() {
        let svc = Arc::new(NameService::new(
            Some("tunlion-test0".into()),
            Arc::new(|| HostAccess::default()),
            Arc::new(crate::host::NoLog),
            None,
        ));
        let now = now_secs();
        {
            let mut st = svc.state.lock().unwrap();
            st.reg = Reg {
                applied: None,
                failed: Some((now, 3)),
                failed_want: Some(Vec::new()),
                said: None,
            };
        }
        svc.repair_registration("tunlion-test0").await.unwrap();
        let st = svc.state.lock().unwrap();
        assert_eq!(st.reg.failed, Some((now, 3)), "a live miss does not bypass the failure backoff");
        assert!(!st.reapply && !svc.running.load(Ordering::Acquire));
    }

    /// A replacement device name is what the rebuilder registers and reads
    /// back afterwards.
    #[tokio::test(flavor = "multi_thread")]
    async fn repair_points_the_rebuilder_at_the_replaced_device() {
        let svc = Arc::new(NameService::new(
            Some("tunlion-old0".into()),
            Arc::new(|| HostAccess::default()),
            Arc::new(crate::host::NoLog),
            None,
        ));
        svc.repair_registration("tunlion-new0").await.unwrap();
        assert_eq!(svc.dev().as_deref(), Some("tunlion-new0"));
        assert_eq!(svc.rebuild_zone().unwrap().dev, "tunlion-new0");
    }

    /// Session replacement resets the refused domain remembered for the live
    /// check, so the new helper is asked for it again.
    #[tokio::test(flavor = "multi_thread")]
    async fn repair_resets_the_permanent_refusal_on_a_new_device() {
        let svc = Arc::new(NameService::new(
            Some("tunlion-old0".into()),
            Arc::new(|| HostAccess::default()),
            Arc::new(crate::host::NoLog),
            None,
        ));
        svc.state.lock().unwrap().refused = Some("lion".into());
        svc.repair_registration("tunlion-new0").await.unwrap();
        assert_eq!(svc.state.lock().unwrap().refused, None);
    }

    /// Concurrent repairs share the single serialized owner and all wake.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_repairs_all_settle() {
        let svc = Arc::new(NameService::new(
            Some("tunlion-test0".into()),
            Arc::new(|| HostAccess::default()),
            Arc::new(crate::host::NoLog),
            None,
        ));
        let (a, b) = tokio::join!(
            svc.repair_registration("tunlion-test0"),
            svc.repair_registration("tunlion-test0")
        );
        assert!(a.is_ok() && b.is_ok());
        assert!(!svc.running.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod served_from_memory_tests {
    use super::*;
    use crate::access_store::Standing;

    /// A removed or frozen device serves no remembered mesh names.
    #[test]
    fn a_device_out_of_the_mesh_serves_no_remembered_names() {
        let members: BTreeSet<[u8; 32]> = [[1u8; 32]].into();
        assert_eq!(names_served_from_memory(Some(Standing::InMesh), members.clone()), members);
        assert_eq!(names_served_from_memory(None, members.clone()), members);
        assert!(names_served_from_memory(Some(Standing::Removed), members.clone()).is_empty());
        assert!(names_served_from_memory(Some(Standing::Frozen), members).is_empty());
    }

    /// A removed or frozen device answers for no name, a live link's
    /// included: the link outliving the removal is not membership.
    #[test]
    fn a_removed_device_serves_no_name_not_even_a_live_links() {
        let live = vec![Entry { name: "dev-a".into(), v6: "fdf1::1".parse().unwrap(), v4: None }];
        let known = BTreeMap::new();
        let members: BTreeSet<[u8; 32]> = BTreeSet::new();
        assert!(served_entries(Some(Standing::Removed), &live, &known, &members).is_empty());
        assert!(served_entries(Some(Standing::Frozen), &live, &known, &members).is_empty());
        assert_eq!(served_entries(Some(Standing::InMesh), &live, &known, &members), live);
        assert_eq!(served_entries(None, &live, &known, &members), live);
    }
}
