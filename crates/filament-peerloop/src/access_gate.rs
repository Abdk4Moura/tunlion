//! Every daemon access decision: shell, exec, folders (mount, and a sync that
//! may delete), files (file offers, a sync that only writes) and forwards. One question to the engine (`tunlion_access::Engine`) over the
//! verified objects this device holds (docs/design/access.md sections 3, 17
//! and 18). Nothing else allows: no capability file, no grant set, no pair
//! secret, no launch flag and no user id.
//!
//! The peer is named only by the device key its link authenticated. A link
//! that carries a user id but no authenticated device key is asked about as
//! nobody, and nobody is granted anything.

use std::collections::BTreeMap;
use std::net::IpAddr;

use tunlion_access::{Ask, Engine, Interfaces, Ports, Prefix, Reason, Service, Verb};
use tunlion_objects::{DeviceKey, Store};

use crate::access_store::{self, LocalState, PersistentAccessStore, SharedAccessStore};
use crate::conn::{Conn, Link};
use crate::host::HostServices;

/// The engine's answer for one ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    pub reason: Reason,
    /// When an allow by grant or by exception ends (UTC seconds); `None` for
    /// a refusal, an allow with no end, and an allow that rests on neither.
    pub until: Option<u64>,
    /// For a refusal for want of a grant: how the grant that allowed it
    /// ended (at its own end, or by its owner's revoke), so the refusal says
    /// it ended rather than that there never was any. `None` otherwise.
    pub ended: Option<GrantEnded>,
    /// With `ended`: the verb of the grant that ended, when the ask rested on
    /// a verb's grant other than its own (a forward to a loopback port nothing
    /// published rides the shell grant). The refusal names that grant, so its
    /// remedy is that grant's. `None` otherwise.
    pub ended_on: Option<tunlion_access::Verb>,
    /// For a refusal by a never: that never's name, so the refusal can link
    /// to the rule (`error.rule`). `None` otherwise.
    pub rule: Option<tunlion_objects::Hash>,
}

/// How the grant a refusal wanted ended: the engine's answer
/// (`Engine::ended_at`, `Engine::ended_by_revoke`), said by
/// [`crate::refusal::access_ended_sentence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantEnded {
    /// It reached its own end at this time (UTC seconds).
    At(u64),
    /// Its owner ended it ("End now", `grants end-rule`) before its end.
    ByOwner,
    /// Both: a grant reached its end and another was ended by its owner.
    /// A revoke carries no time, so which came last is not known here, and
    /// the refusal says only that the access ended.
    Ended,
}

impl GrantEnded {
    /// THE reading of the engine's two answers: the latest own end among the
    /// lapsed grants (`Engine::ended_at`) and whether its owner ended a grant
    /// that would still allow (`Engine::ended_by_revoke`). Pure.
    pub fn of(lapsed: Option<u64>, revoked: bool) -> Option<GrantEnded> {
        match (lapsed, revoked) {
            (Some(at), false) => Some(GrantEnded::At(at)),
            (None, true) => Some(GrantEnded::ByOwner),
            (Some(_), true) => Some(GrantEnded::Ended),
            (None, false) => None,
        }
    }
}

impl Verdict {
    pub fn refused(reason: Reason) -> Self {
        Verdict { allowed: false, reason, until: None, ended: None, ended_on: None, rule: None }
    }

    /// The refusal as one plain sentence for the initiator. Pure.
    pub fn text(&self, what: &str) -> String {
        let why = match self.reason {
            Reason::Grant | Reason::Lan | Reason::Exception => return format!("{what} allowed"),
            Reason::Freeze => "this device or yours is frozen or removed",
            Reason::Cascade => "the grant or introduction it rested on has ended",
            Reason::NoChain => "this device does not know yours",
            Reason::FailClosed => "this device has not heard from its mesh recently",
            Reason::Outsider => "outside devices route nothing",
            Reason::NoGrant => "no grant allows it",
            Reason::Expose => "that port is not shared",
            Reason::Never => "switched off on this device",
            Reason::OwnerShell => "this is a primary device, and it opens a shell only to a device granted one on it",
            Reason::Lockdown => "this device is in lockdown",
            Reason::Busy => crate::refusal::BUSY_REASON,
        };
        format!("{what} refused: {why}")
    }
}

/// What a daemon path asks, in the engine's words.
pub fn use_ask(verb: Verb) -> Ask {
    Ask::Use(verb)
}

/// A forward to `port` on this device. Pure.
pub fn connect_ask(port: u16) -> Ask {
    Ask::Connect(Service::Port(port))
}

/// This host's own addresses: nothing is ever routed to them (design rule 6),
/// so a Route ask needs them as an input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnAddrs {
    /// Every address on an interface of this host.
    pub addrs: Vec<IpAddr>,
    /// The IPv4 subnets they sit on (their broadcasts are never routed).
    pub subnets: Vec<Prefix>,
    /// False when this host's addresses could not be enumerated: a Route ask
    /// is then refused, since it could name one of them.
    pub known: bool,
    /// The ports this host's overlay address relays to a local target
    /// ([`relayed_ports`]).
    pub relayed: Vec<u16>,
}

/// The ports this daemon's overlay address relays to a local target (the
/// `expose` listeners), and a counter that moves whenever they change.
static RELAYED: std::sync::RwLock<Vec<u16>> = std::sync::RwLock::new(Vec::new());
static RELAYED_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Record the ports the overlay address relays to a local target. A relay
/// hands its connection to localhost, so a connection to such a port is
/// asked as a localhost port (rule 6), never by the LAN rule. The caller sets
/// a port BEFORE its listener binds and clears it only AFTER the listener is
/// gone, so no connection is ever asked the LAN question for it.
pub fn set_relayed_ports(mut ports: Vec<u16>) {
    ports.sort_unstable();
    ports.dedup();
    let mut cur = RELAYED.write().unwrap_or_else(|p| p.into_inner());
    if *cur != ports {
        *cur = ports;
        RELAYED_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// This device's lockdown (`tunlion set lockdown`). The settings file is the
/// one source: every process that serves anything names it once
/// ([`set_lockdown_file`]), and [`lockdown`] reads it again whenever it
/// changes (checked at most once a second, by its modification time and
/// length), so a daemon, a foreground `pair` serving a temporary shell or any
/// other serving process sees a change without being told. A generation
/// counter moves with every change, so the L3 gate and every live session's
/// next recheck ask again. Nothing received over the network writes it.
#[derive(Debug, Default)]
struct LockState {
    file: Option<std::path::PathBuf>,
    checked: Option<std::time::Instant>,
    stamp: Option<(Option<(Option<std::time::SystemTime>, u64)>, bool)>,
    on: bool,
    generation: u64,
    /// The owner approved turning lockdown off: the next read that finds it
    /// off may clear it, once.
    approved_off: bool,
    /// An ignored "off" was already logged for the current stamp.
    logged_ignored: bool,
}

impl LockState {
    fn put(&mut self, on: bool) {
        if self.on != on {
            self.on = on;
            self.generation += 1;
            if on {
                // Wake every served session's recheck: it asks again now,
                // not at its next tick.
                signal_lockdown();
            }
        }
    }

    fn refresh(&mut self, force: bool) {
        let Some(file) = self.file.clone() else { return };
        let now = std::time::Instant::now();
        if !force && self.checked.is_some_and(|t| now.duration_since(t) < std::time::Duration::from_secs(1)) {
            return;
        }
        self.checked = Some(now);
        let latch = latch_path_for(&file);
        let stamp = (
            std::fs::metadata(&file).ok().map(|m| (m.modified().ok(), m.len())),
            latch.exists(),
        );
        if !force && Some(stamp) == self.stamp {
            return;
        }
        self.stamp = Some(stamp);
        // On: the settings file says so, or the latch turning it on left is
        // still there. Turning it on takes nothing; turning it off takes the
        // owner's approval (`approve_lockdown_off`), so a process that only
        // edits the file (or removes the latch) changes nothing.
        let want = read_lockdown_file(&file).0 || stamp.1;
        if want {
            // Lockdown (re)applied: an approval that raced it is spent, so a
            // later edit to off cannot use it.
            self.approved_off = false;
            self.logged_ignored = false;
            self.put(true);
        } else if self.on {
            if self.approved_off {
                self.approved_off = false;
                self.put(false);
            } else if !self.logged_ignored {
                self.logged_ignored = true;
                filament_transport::hooks::say(
                    "lockdown stays on: the settings say off, but turning it off needs the owner's approval at this device",
                );
            }
        }
    }
}

/// The latch next to the settings file: present while lockdown is on, removed
/// only with the owner's approval. A process restarted while it is there
/// starts in lockdown, whatever the settings file says.
pub fn latch_path_for(file: &std::path::Path) -> std::path::PathBuf {
    file.with_file_name("lockdown.latch")
}

/// This device's lockdown journal next to the settings file: one line per
/// change, "on <time>" or "off <time>" (off only after the owner's approval).
pub fn journal_path_for(file: &std::path::Path) -> std::path::PathBuf {
    file.with_file_name("lockdown.journal")
}

fn journal(file: &std::path::Path, word: &str) {
    use std::io::Write;
    let path = journal_path_for(file);
    // Bounded: a journal past 64 KiB starts again.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 64 * 1024) {
        let _ = std::fs::write(&path, "");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{word} {now}");
    }
}

/// Record that lockdown went on for the settings `file`: the latch, and an
/// "on" in the journal. For a process that turns it on without the daemon.
pub fn record_lockdown_on(file: &std::path::Path) {
    let _ = std::fs::write(latch_path_for(file), b"lockdown\n");
    journal(file, "on");
}

/// The last change the journal records ("on" or "off"), if any.
pub fn journal_last(file: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(journal_path_for(file)).ok()?;
    text.lines().rev().find_map(|l| l.split_whitespace().next().map(str::to_string))
}

#[cfg(not(test))]
static LOCK: std::sync::Mutex<LockState> = std::sync::Mutex::new(LockState {
    file: None,
    checked: None,
    stamp: None,
    on: false,
    generation: 0,
    approved_off: false,
    logged_ignored: false,
});
// Unit tests run side by side in one process: each test thread keeps its own.
#[cfg(test)]
thread_local! {
    static LOCK_T: std::cell::RefCell<LockState> = std::cell::RefCell::new(LockState::default());
}

fn with_lock<R>(f: impl FnOnce(&mut LockState) -> R) -> R {
    #[cfg(not(test))]
    return f(&mut LOCK.lock().unwrap_or_else(|p| p.into_inner()));
    #[cfg(test)]
    return LOCK_T.with(|c| f(&mut c.borrow_mut()));
}

/// Counts every time this device goes into lockdown. A served session holds a
/// receiver from its start, so a lockdown that begins while it is busy in
/// another branch is still seen at its next wait: a watch keeps the change,
/// where a bare notify would be lost.
#[cfg(not(test))]
fn lockdown_watch() -> &'static tokio::sync::watch::Sender<u64> {
    static W: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> = std::sync::OnceLock::new();
    W.get_or_init(|| tokio::sync::watch::channel(0).0)
}

// Unit tests run side by side in one process, and each test thread keeps its
// own lockdown state (LOCK_T). The wake-up has to be per thread too: with one
// shared watch, a test that turns lockdown on ended every live mount, shell and
// session of the tests running beside it, which then closed without a reply.
#[cfg(test)]
thread_local! {
    static WATCH_T: tokio::sync::watch::Sender<u64> = tokio::sync::watch::channel(0).0;
}

fn signal_lockdown() {
    #[cfg(not(test))]
    lockdown_watch().send_modify(|n| *n += 1);
    #[cfg(test)]
    WATCH_T.with(|w| w.send_modify(|n| *n += 1));
}

fn subscribe_lockdown() -> tokio::sync::watch::Receiver<u64> {
    #[cfg(not(test))]
    return lockdown_watch().subscribe();
    #[cfg(test)]
    return WATCH_T.with(|w| w.subscribe());
}

static SERVED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Held by every served session for its whole life (shells attached or
/// detached, exec, forwarded streams, mounts, temporary access): it counts the
/// session, so turning lockdown on can wait until none is left, and it wakes
/// the session's recheck the moment lockdown begins.
pub struct ServedSession {
    lockdown: tokio::sync::watch::Receiver<u64>,
}

impl ServedSession {
    pub fn begin() -> Self {
        SERVED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ServedSession { lockdown: subscribe_lockdown() }
    }

    /// Resolves once lockdown has begun since this session last asked (or
    /// since it began). Never lost: a lockdown that began while the session
    /// was busy elsewhere resolves this at once.
    pub async fn lockdown_began(&mut self) {
        if self.lockdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Wait for `tick` or for lockdown, whichever comes first.
    pub async fn tick_or_lockdown(&mut self, tick: &mut tokio::time::Interval) {
        tokio::select! {
            _ = tick.tick() => {}
            _ = self.lockdown_began() => {}
        }
    }
}

impl Drop for ServedSession {
    fn drop(&mut self) {
        SERVED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many served sessions are open now.
pub fn served_sessions() -> usize {
    SERVED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Go into lockdown NOW, on the value the caller was sent (not a re-read of
/// the file): every served session is woken to end itself, and this waits,
/// up to `bound`, until none is left. Returns how many were still open when it
/// gave up (0: all ended).
pub async fn lock_down_now(bound: std::time::Duration) -> usize {
    set_lockdown(true);
    signal_lockdown();
    let until = std::time::Instant::now() + bound;
    while served_sessions() > 0 && std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    served_sessions()
}

/// The lockdown a settings file holds, and what is wrong with it when it
/// cannot be trusted: unreadable, or a `lockdown` line with a value other than
/// `on` or `off`. Either way the answer is off (the default), and `status`
/// says why. A missing file is the default, with nothing wrong. Pure but for
/// the read.
pub fn read_lockdown_file(file: &std::path::Path) -> (bool, Option<String>) {
    let text = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (false, None),
        Err(e) => return (false, Some(format!("the settings file could not be read ({e})"))),
    };
    let Ok(text) = String::from_utf8(text) else {
        return (false, Some("the settings file is not text".into()));
    };
    let value = text.lines().find_map(|l| {
        let (k, v) = l.split_once(char::is_whitespace)?;
        (k == "lockdown").then(|| v.trim().to_string())
    });
    match value.as_deref() {
        None | Some("off") => (false, None),
        Some("on") => (true, None),
        Some(other) => (false, Some(format!("its lockdown value '{other}' is neither on nor off"))),
    }
}

/// Name the settings file this process takes its lockdown from, and read it
/// now.
pub fn set_lockdown_file(file: std::path::PathBuf) {
    // Hardening against a restart: a latch and a settings line both gone while
    // the journal's last word is still "on" (no approval followed) put the
    // latch back. A process running as the user can still remove all three;
    // that limit is documented.
    if !read_lockdown_file(&file).0
        && !latch_path_for(&file).exists()
        && journal_last(&file).as_deref() == Some("on")
    {
        let _ = std::fs::write(latch_path_for(&file), b"lockdown\n");
    }
    with_lock(|l| {
        l.file = Some(file);
        l.refresh(true);
    });
}

/// Read the settings file again now (a `tunlion set lockdown` the daemon was
/// told about).
pub fn refresh_lockdown() {
    with_lock(|l| l.refresh(true));
}

/// Record this device's lockdown directly, for a process with no settings
/// file and for tests. Turning it on also writes the latch next to a named
/// settings file.
pub fn set_lockdown(on: bool) {
    with_lock(|l| {
        if on {
            // An approval that raced this is spent.
            l.approved_off = false;
            if let Some(file) = &l.file {
                let _ = std::fs::write(latch_path_for(file), b"lockdown\n");
                if !l.on {
                    journal(file, "on");
                }
            }
        }
        l.put(on)
    });
}

/// Clear lockdown after the owner's approval was verified (the caller checked
/// a person's signature over a fresh challenge, and already wrote "off" to
/// the settings file): the latch goes, and the next read clears it.
pub fn approve_lockdown_off() {
    with_lock(|l| {
        if let Some(file) = &l.file {
            let _ = std::fs::remove_file(latch_path_for(file));
            journal(file, "off");
        }
        l.approved_off = true;
        l.refresh(true);
        if l.file.is_none() {
            l.approved_off = false;
            l.put(false);
        }
    });
}

/// A challenge: its nonce, when it was issued, the link it is bound to (None:
/// this device's own), whose quota it counts against (the sibling's proven
/// device key, `lockdown_remote::requester`), and how long it lives.
type Challenge = ([u8; 32], std::time::Instant, Option<String>, Option<String>, std::time::Duration);

/// The challenges this process issued for turning lockdown off.
static CHALLENGES: std::sync::Mutex<Vec<Challenge>> = std::sync::Mutex::new(Vec::new());

/// How long a challenge stays usable.
const CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// At most this many challenges are pending at once, half of them kept for
/// this device's own use, and at most two for any one sibling: no sibling can
/// fill the table and block an unlock here or from another device.
const MAX_CHALLENGES: usize = 64;
const MAX_REMOTE: usize = MAX_CHALLENGES / 2;
const MAX_PER_SIBLING: usize = 2;

/// A fresh challenge for turning lockdown off at this device: single-use, for
/// two minutes. A pending one is never evicted; a full share is refused
/// (`None`) until one is used or expires.
pub fn new_lockdown_challenge() -> Option<[u8; 32]> {
    issue_challenge(&mut CHALLENGES.lock().unwrap_or_else(|p| p.into_inner()), None, CHALLENGE_TTL)
}

/// [`new_lockdown_challenge`] for an approval asked of the owner's phone: it
/// lives as long as the ask (owner decision D4), still single-use and from
/// this device's own share.
pub fn new_lockdown_challenge_for_ask() -> Option<[u8; 32]> {
    let ttl = std::time::Duration::from_secs(tunlion_access::owner_ask::ASK_TTL as u64);
    issue_challenge(&mut CHALLENGES.lock().unwrap_or_else(|p| p.into_inner()), None, ttl)
}

/// [`new_lockdown_challenge`] for the sibling on link `pid`: only that link
/// can spend it, and it counts against `requester`'s quota (its proven
/// device key: `lockdown_remote::requester`), so a sibling with several
/// links counts once.
pub fn new_lockdown_challenge_for(pid: &str, requester: &str) -> Option<[u8; 32]> {
    issue_challenge(&mut CHALLENGES.lock().unwrap_or_else(|p| p.into_inner()), Some((pid, requester)), CHALLENGE_TTL)
}

/// Issue a challenge for this device (None) or a sibling (its link, its
/// quota key), living `ttl`.
fn issue_challenge(c: &mut Vec<Challenge>, sibling: Option<(&str, &str)>, ttl: std::time::Duration) -> Option<[u8; 32]> {
    use ring::rand::SecureRandom;
    c.retain(|(_, at, _, _, life)| at.elapsed() < *life);
    let local = c.iter().filter(|(_, _, link, _, _)| link.is_none()).count();
    let remote = c.len() - local;
    let allowed = match sibling {
        None => local < MAX_CHALLENGES - MAX_REMOTE,
        Some((_, quota)) => {
            remote < MAX_REMOTE
                && c.iter().filter(|(_, _, _, q, _)| q.as_deref() == Some(quota)).count() < MAX_PER_SIBLING
        }
    };
    if !allowed {
        return None;
    }
    let mut nonce = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut nonce).ok()?;
    c.push((
        nonce,
        std::time::Instant::now(),
        sibling.map(|(link, _)| link.to_string()),
        sibling.map(|(_, quota)| quota.to_string()),
        ttl,
    ));
    Some(nonce)
}

/// Whether `nonce` is a challenge this process issued to `requester` (`None`:
/// a process on this device; `Some(pid)`: the sibling on that link), still
/// fresh and unused. It uses nothing up: a caller checks an approval with it
/// first and takes the challenge only once the approval holds, so a bad
/// approval cannot spend the owner's challenge.
pub fn lockdown_challenge_pending(nonce: &[u8; 32], requester: Option<&str>) -> bool {
    let c = CHALLENGES.lock().unwrap_or_else(|p| p.into_inner());
    find_challenge(&c, nonce, requester).is_some()
}

/// Use up `nonce`: true only for a challenge this process issued to
/// `requester`, still fresh and never used before. A replayed approval finds
/// it gone, and one sent by another requester than the one it was issued to
/// finds nothing. Call it after the approval verified.
pub fn take_lockdown_challenge(nonce: &[u8; 32], requester: Option<&str>) -> bool {
    let mut c = CHALLENGES.lock().unwrap_or_else(|p| p.into_inner());
    match find_challenge(&c, nonce, requester) {
        Some(i) => {
            c.remove(i);
            true
        }
        None => false,
    }
}

fn find_challenge(c: &[Challenge], nonce: &[u8; 32], requester: Option<&str>) -> Option<usize> {
    c.iter()
        .position(|(n, at, link, _, life)| n == nonce && at.elapsed() < *life && link.as_deref() == requester)
}

/// What an owner credential signs to turn lockdown off on `device`: the
/// purpose, the challenge and the device, so a signature is good for one
/// device, once.
pub fn lockdown_off_message(nonce: &[u8; 32], device: &[u8; 32]) -> Vec<u8> {
    let mut m = b"tunlion lockdown-off v1\0".to_vec();
    m.extend_from_slice(nonce);
    m.extend_from_slice(device);
    m
}

/// Whether this device is in lockdown now.
pub fn lockdown() -> bool {
    with_lock(|l| {
        l.refresh(false);
        l.on
    })
}

/// Whether lockdown refuses `verb` now: every verb but files, and a port
/// (`None`). The one rule for "lockdown refuses this"; the engine applies the
/// same rule through `apply_lockdown`, and the places that cannot ask the
/// engine (a live sync, a request being filed, temporary access before a
/// store exists) ask here. A guard fails on a hand-written check.
pub fn lockdown_refuses(verb: Option<tunlion_access::Verb>) -> bool {
    lockdown() && verb != Some(tunlion_access::Verb::Files)
}

/// What becomes of a file offer the engine refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Refuse it, without asking anyone.
    Decline,
    /// Take it exactly when the person consented (`-y`, a code, a pair).
    OnConsent,
}

/// The one rule for a person's consent over an engine refusal of a file offer.
/// A daemon has nobody to ask; a frozen or removed device is never asked about;
/// and this device's own `never files` switch is not something a consent flag
/// lifts (the person switched it off here, for every sender). Every other
/// refusal (no grant, an outsider, a mesh not heard from) is a sender nobody
/// has said yes to, and the person present may. Pure.
pub fn offer_after_refusal(reason: tunlion_access::Reason, daemon: bool, consent: bool) -> Offer {
    use tunlion_access::Reason;
    let _ = consent;
    if daemon || matches!(reason, Reason::Freeze | Reason::Never) {
        Offer::Decline
    } else {
        Offer::OnConsent
    }
}

/// Moves whenever this device's lockdown changes.
pub fn lockdown_generation() -> u64 {
    with_lock(|l| {
        l.refresh(false);
        l.generation
    })
}

/// Put this device's lockdown into the engine's local settings for `me`.
pub fn apply_lockdown(local: &mut BTreeMap<tunlion_access::Id, tunlion_access::Local>, me: &str) {
    if lockdown() {
        local.entry(me.to_string()).or_default().lockdown = true;
    }
}

/// The ports [`set_relayed_ports`] last recorded.
pub fn relayed_ports() -> Vec<u16> {
    RELAYED.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Moves whenever [`set_relayed_ports`] changes the set.
pub fn relayed_generation() -> u64 {
    RELAYED_GEN.load(std::sync::atomic::Ordering::SeqCst)
}

impl OwnAddrs {
    /// The live enumeration. Unknown where the platform cannot enumerate.
    pub fn live() -> OwnAddrs {
        let ifaces = filament_transport::lan::interfaces();
        let mut own = OwnAddrs { known: cfg!(unix), relayed: relayed_ports(), ..OwnAddrs::default() };
        for a in ifaces.iter().flat_map(|i| i.addrs.iter()) {
            own.addrs.push(a.ip);
            if a.ip.is_ipv4() {
                if let Some(n) = Prefix::new(a.ip, a.prefix) {
                    own.subnets.push(n);
                }
            }
        }
        own
    }

    /// Is `ip` (already canonical) one of this host's addresses?
    pub fn owns(&self, ip: IpAddr) -> bool {
        self.addrs.iter().any(|a| a.to_canonical() == ip)
    }

    /// Does a dial to `ip:port` (canonical, one of ours) reach localhost? It
    /// does for a port our overlay address relays there (`expose`).
    pub fn relays(&self, ip: IpAddr, port: u16) -> bool {
        self.relayed.contains(&port) && overlay_prefixes().iter().any(|p| p.contains(ip))
    }
}

/// tunlion's overlay ranges, which are never routed.
fn overlay_prefixes() -> Vec<Prefix> {
    filament_transport::direct::OVERLAY_PREFIXES.iter().filter_map(|c| c.parse().ok()).collect()
}

/// The time the engine decides at, or `None` when neither a trusted clock nor
/// a trusted floor from the store is available. With no time, nothing
/// time-bound can be judged (every end would look in the future), so every
/// adapter refuses: [`decide_in`] and the L3 gate's view use this one rule.
pub fn engine_now(clock_now: u64, store: &Store, self_key: Option<&DeviceKey>, local: &LocalState) -> Option<u64> {
    let now = access_store::effective_now(clock_now, store, self_key, local);
    (now != 0).then_some(now)
}

/// One live service: its device, name and port, and whether its device is
/// one of the owner's own (only those serve a bare name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveService {
    pub device: DeviceKey,
    pub name: String,
    pub port: u16,
    pub owners: bool,
}

/// Every live service in a verified store, as the engine decides it
/// ([`Engine::services`]), with whether its device is owner-enrolled. The
/// names zone, the front door and every listing read this; none picks
/// publishes itself. Pure. Empty with no trusted time.
pub fn services_in(store: &Store, local: &LocalState, self_key: &DeviceKey, clock_now: u64) -> Vec<LiveService> {
    let Some(now) = engine_now(clock_now, store, Some(self_key), local) else { return Vec::new() };
    let b = access_store::bridge_store(store, Some(self_key), local, BTreeMap::new(), BTreeMap::new(), overlay_prefixes(), now);
    let engine = b.engine(now);
    engine
        .services()
        .iter()
        .filter_map(|(d, n, p)| {
            Some(LiveService { device: access_store::parse_device_id(d)?, name: n.clone(), port: *p, owners: engine.owner_enrolled(d) })
        })
        .collect()
}

/// Decide from a verified store snapshot, knowing no address of this host:
/// a Route ask is refused. Pure: no I/O, no clock read.
pub fn decide_in(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    peer: &DeviceKey,
    ask: &Ask,
    clock_now: u64,
) -> Verdict {
    decide_in_at(store, local, self_key, peer, ask, clock_now, &OwnAddrs::default())
}

/// Decide from a verified store snapshot. Pure: no I/O, no clock read.
///
/// This device's own ports are reported as `Any`: whether something listens
/// is the host network stack's answer when the stream opens. `own` is this
/// host's addresses, which a Route ask never reaches.
pub fn decide_in_at(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    peer: &DeviceKey,
    ask: &Ask,
    clock_now: u64,
    own: &OwnAddrs,
) -> Verdict {
    // A Route ask that cannot reach this host needs no engine, but a store
    // with no time still refuses it as fail-closed first.
    if matches!(ask, Ask::Route(_)) && !own.known {
        return match engine_now(clock_now, store, Some(self_key), local) {
            None => Verdict::refused(Reason::FailClosed),
            Some(_) => Verdict::refused(Reason::NoGrant),
        };
    }
    with_decider(store, local, self_key, clock_now, own, |decide| decide(peer, ask))
}

/// [`decide_in_at`] for many asks from one snapshot: the engine is built once
/// and `f` asks it as often as it likes. Building it is the costly part (it
/// walks every object in the store), so a view that decides for every device
/// it lists asks here rather than building one engine per answer. Each answer
/// is the one [`decide_in_at`] gives for the same peer and ask. Pure.
pub fn with_decider<R>(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    clock_now: u64,
    own: &OwnAddrs,
    f: impl FnOnce(&dyn Fn(&DeviceKey, &Ask) -> Verdict) -> R,
) -> R {
    let Some(now) = engine_now(clock_now, store, Some(self_key), local) else {
        return f(&|_, _| Verdict::refused(Reason::FailClosed));
    };
    let me = access_store::device_id(self_key);
    let listening = BTreeMap::from([(me.clone(), Ports::Any)]);
    let interfaces =
        BTreeMap::from([(me.clone(), Interfaces { addrs: own.addrs.clone(), subnets: own.subnets.clone() })]);
    let mut b = access_store::bridge_store(
        store,
        Some(self_key),
        local,
        listening,
        interfaces,
        overlay_prefixes(),
        now,
    );
    apply_lockdown(&mut b.local, &me);
    let engine = b.engine(now);
    f(&|peer: &DeviceKey, ask: &Ask| {
        if matches!(ask, Ask::Route(_)) && !own.known {
            return Verdict::refused(Reason::NoGrant);
        }
        let them = access_store::device_id(peer);
        let (allowed, reason) = engine.decide(&me, &them, ask);
        // Only an allow can end, and only a refusal for want of a grant can
        // have ended: neither query runs for the other answer.
        let until = allowed
            .then(|| engine.grant_until(&me, &them, ask))
            .flatten()
            .filter(|t| *t != tunlion_access::FOREVER)
            .map(|t| t.max(0) as u64);
        // An owner device with no shell grant is refused as `OwnerShell`: a
        // grant it held that ended is an end for it too.
        let ended = (!allowed && matches!(reason, Reason::NoGrant | Reason::OwnerShell))
            .then(|| {
                GrantEnded::of(engine.ended_at(&me, &them, ask).map(|t| t.max(0) as u64), engine.ended_by_revoke(&me, &them, ask))
            })
            .flatten();
        let ended_on = ended.and_then(|_| match engine.basis(&me, &them, ask) {
            Ask::Use(verb) if Ask::Use(verb) != *ask => Some(verb),
            _ => None,
        });
        let rule = match (allowed, reason, ask) {
            (false, Reason::Never, Ask::Use(verb)) => {
                engine.never_rules(&me, &them, *verb).find_map(|n| crate::rules_view::name_of_never(store, n))
            }
            _ => None,
        };
        Verdict { allowed, reason, until, ended, ended_on, rule }
    })
}

/// The device key this link authenticated, or `None`.
///
/// Authenticated means the identity resolved, and either the key was proven
/// by possession on this link, or it was inferred from the local record for
/// the name the link's pair proof verified (`verified_name`) on a trusted
/// link. Without such an identity, the key a verified overlay announce proved
/// on this link (`Link::announced_device_pub`, signed over this link's channel
/// binding) is the key: that is how a device met on an access channel, never
/// paired here (a key-joined runner), is known. A user id is never a device
/// key and never stands in for one: it is not even an input here.
pub fn peer_device_key(link: &Link) -> Option<DeviceKey> {
    use filament_cap::capability::BindingStrength;
    // An identity proof counts only on the link it was made on: one whose
    // binding is no longer this link's is at most an inference (from the pair
    // record, on a trusted link). An admission that is not an identity proof
    // (a verified fleet hello, an enrolment) records no binding; an adoption
    // onto another transport starts it over.
    let proven = link.identity_binding == BindingStrength::Proven;
    let holds = proven && (link.identity_proven_fps.is_none() || crate::conn::proof_holds(link));
    let identity = authenticated_key(
        link.identity_state == filament_cap::capability::IdentityState::Resolved,
        bound(
            holds,
            link.identity_binding == BindingStrength::Inferred || (proven && !holds),
            link.verified_name.is_some(),
            link.trusted,
        ),
        link.identity_device_pub,
    );
    let announced = announced_for_name(link.verified_name.as_deref(), link.announced_device_pub);
    identity_or_announced(identity, link.identity_device_pub, announced)
}

/// The announced key a decision may fall back on: only on a link that proved
/// no record name, or whose proved name is that key's own key name. A link
/// that proved a record's name is decided by the key the record holds and
/// nothing else, so an announce never stands in for it. Pure.
pub fn announced_for_name(verified_name: Option<&str>, announced: Option<DeviceKey>) -> Option<DeviceKey> {
    announced.filter(|a| verified_name.is_none_or(|n| crate::device_ref::DeviceRef::matches_key(n, a)))
}

/// Every device key a link names: its identity key, resolved or not, and the
/// key its overlay announce proved. For teardown sweeps only (a cut or a
/// lapsed membership closes a link that names the key in any way); a
/// decision uses [`peer_device_key`].
pub fn link_named_keys(link: &Link) -> impl Iterator<Item = DeviceKey> {
    link.identity_device_pub.into_iter().chain(link.announced_device_pub.filter(|a| link.identity_device_pub != Some(*a)))
}

/// The rule behind the announce fallback in [`peer_device_key`]: the
/// authenticated identity when there is one; else the announced key, but only
/// when the link carries no other device key at all (an unresolved identity
/// that names a different key is a conflict, and a conflict is no key). Pure.
pub fn identity_or_announced(
    identity: Option<DeviceKey>,
    claimed: Option<DeviceKey>,
    announced: Option<DeviceKey>,
) -> Option<DeviceKey> {
    match (identity, claimed, announced) {
        (Some(k), _, _) => Some(k),
        (None, None, a) => a,
        (None, Some(c), Some(a)) if c == a => Some(a),
        _ => None,
    }
}

/// The binding rule behind [`peer_device_key`]: proven by possession, or
/// inferred from a pair-proof-verified name on a trusted link. Pure.
pub fn bound(proven: bool, inferred: bool, verified_name: bool, trusted: bool) -> bool {
    proven || (inferred && verified_name && trusted)
}

/// The pure rule behind [`peer_device_key`].
pub fn authenticated_key(resolved: bool, bound: bool, device: Option<DeviceKey>) -> Option<DeviceKey> {
    if resolved && bound { device } else { None }
}

/// `cidr` as the network it names (host bits cleared), or `None`. The one
/// reading of a CIDR for both the route grant check below and the subnet
/// route decision (`mesh::route::decide_route`), so it is built whether or
/// not the `mesh` feature is: an access decision must not change with it.
pub fn parse_prefix(cidr: &str) -> Option<Prefix> {
    let norm = filament_cap::capability::normalize_cidr(cidr).ok()?;
    norm.parse().ok()
}

/// The exit rule ([`Prefix::is_exit`]) on a prefix written as text: what the
/// daemon's and the CLI's JSON carry as `exit` beside each prefix, so no
/// client decides it from the string. Not a prefix: not an exit.
pub fn is_exit_cidr(cidr: &str) -> bool {
    parse_prefix(cidr).is_some_and(|p| p.is_exit())
}

/// The prefixes live owner grants name this device the router for
/// ([`tunlion_access::Engine::route_prefixes_on`]): what it may serve, with
/// its own networks deciding the rest (`mesh::route::served_prefixes`).
/// Pure over a store snapshot.
pub fn routes_on_in(store: &Store, local: &LocalState, self_key: &DeviceKey, clock_now: u64) -> Vec<tunlion_access::Prefix> {
    let Some(now) = engine_now(clock_now, store, Some(self_key), local) else { return Vec::new() };
    let b = access_store::bridge_store(store, Some(self_key), local, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    b.engine(now).route_prefixes_on(&access_store::device_id(self_key))
}

/// May this device route all of `cidr` through `via`, the device that
/// advertised it? A route grant on `via` from this device must contain it.
/// Pure over a store snapshot.
pub fn route_rank_in(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    via: &DeviceKey,
    cidr: &str,
    clock_now: u64,
) -> u8 {
    let Some(prefix) = parse_prefix(cidr) else { return 0 };
    let Some(now) = engine_now(clock_now, store, Some(self_key), local) else { return 0 };
    let b = access_store::bridge_store(store, Some(self_key), local, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = b.engine(now);
    engine.route_prefix_rank(&access_store::device_id(via), &access_store::device_id(self_key), prefix)
}

/// What the overlay gives a peer that announces itself: the one answer to "is
/// this peer one of ours, and of which kind".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayAdmission {
    /// Not a member of this mesh (or this device is itself cut): no route.
    NotMember,
    /// A member that joined with a group key and nothing more: it is one of
    /// the mesh, its announce is no refusal, but it gets no overlay route (a
    /// temporary runner must not reach the owner's devices by address).
    MemberNoRoute,
    /// One of the owner's devices: an overlay route.
    Route,
}

/// [`OverlayAdmission`] of `peer`, by the engine's kind of membership. Pure
/// over a store snapshot.
pub fn peer_overlay_in(store: &Store, local: &LocalState, self_key: &DeviceKey, peer: &DeviceKey, clock_now: u64) -> OverlayAdmission {
    // A device the owner removed or froze is itself outside the mesh: it has
    // no members to route to, whoever it still holds a link to.
    if access_store::standing_of(store, Some(self_key), local, self_key, clock_now).is_cut() {
        return OverlayAdmission::NotMember;
    }
    use access_store::GossipPeerScope::{OwnerEnrolled, Outsider};
    let scope = |who: &DeviceKey| access_store::classify_peer_scope(store, Some(self_key), local, who, clock_now);
    match (scope(peer), scope(self_key)) {
        (Outsider(_), _) => OverlayAdmission::NotMember,
        // A route needs an owner's device on BOTH ends: a device that is
        // itself only key-joined holds none, whoever it is linked to.
        (OwnerEnrolled, OwnerEnrolled) => OverlayAdmission::Route,
        _ => OverlayAdmission::MemberNoRoute,
    }
}

/// [`peer_overlay_in`] against the store this device holds. No store, no
/// device key or an unreadable store: not a member. `Err(StoreBusy)` when the
/// store was not free: that is no answer.
pub fn peer_overlay(host: &dyn HostServices, cache: &SharedAccessStore, peer: Option<DeviceKey>) -> std::result::Result<OverlayAdmission, StoreBusy> {
    let (Some(peer), Some(self_key)) = (peer, host.device_pubkey_bytes()) else { return Ok(OverlayAdmission::NotMember) };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Ok(OverlayAdmission::NotMember);
    }
    let now = host.now_secs();
    if let Some(snap) = cache.decision_snapshot(&dir) {
        return Ok(peer_overlay_in(&snap.store, &snap.local, &self_key, &peer, now));
    }
    match cache.with_store_within(&dir, access_store::DECISION_WAIT, |ps| {
        Ok(peer_overlay_in(ps.store(), ps.local_state(), &self_key, &peer, now))
    }) {
        Ok(m) => Ok(m),
        Err(e) if access_store::is_busy(&e) => Err(StoreBusy),
        Err(_) => Ok(OverlayAdmission::NotMember),
    }
}

/// [`route_rank_in`] for every prefix a peer advertises, in ONE wait for the
/// store (at most `DECISION_WAIT`), so an announce of N prefixes never holds
/// the caller N times over. `Err(StoreBusy)` when the store was not free:
/// that is no answer, and the caller keeps the routes it has installed (an
/// empty list would withdraw them, an exit route included). An unreadable
/// store grants nothing.
pub fn route_ranks_via(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    via: Option<DeviceKey>,
    cidrs: &[String],
) -> std::result::Result<Vec<u8>, StoreBusy> {
    let none = || vec![0; cidrs.len()];
    let (Some(via), Some(self_key)) = (via, host.device_pubkey_bytes()) else { return Ok(none()) };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Ok(none());
    }
    let now = host.now_secs();
    if let Some(snap) = cache.decision_snapshot(&dir) {
        return Ok(cidrs
            .iter()
            .map(|c| route_rank_in(&snap.store, &snap.local, &self_key, &via, c, now))
            .collect());
    }
    match cache.with_store_within(&dir, access_store::DECISION_WAIT, |ps| {
        Ok(cidrs.iter().map(|c| route_rank_in(ps.store(), ps.local_state(), &self_key, &via, c, now)).collect())
    }) {
        Ok(granted) => Ok(granted),
        Err(e) if access_store::is_busy(&e) => Err(StoreBusy),
        Err(_) => Ok(none()),
    }
}

/// Ask the store this device holds. No store, no device key, a store that
/// cannot be read, or no trusted time: refused.
///
/// Decisions read the lane-published snapshot; a cold handle opens the
/// store once and publishes. An unreadable store refuses. An ADMISSION
/// additionally refuses while the store lock is held (its outcome is not
/// in any snapshot yet) instead of answering from the last revision.
pub fn decide_for(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
    ask: &Ask,
) -> Verdict {
    // A busy store is refused as busy, in its own words: it says nothing about
    // the peer, and "does not know yours" sent the owner after a sound enrolment.
    decide_or_busy(host, cache, peer, ask, true).unwrap_or(Verdict::refused(Reason::Busy))
}

/// What the owner's grants say about the accounts `peer` may log in as for a
/// shell here (see `tunlion_access::Engine::shell_cover`), read from the same
/// snapshot a decision is. An unreadable store or no store covers nothing: the
/// default account only, and the shell gate has already decided whether there
/// is a shell at all.
pub fn shell_cover_for(host: &dyn HostServices, cache: &SharedAccessStore, peer: Option<DeviceKey>) -> tunlion_access::ShellCover {
    let none = tunlion_access::ShellCover { accounts: Vec::new(), owner_device: false };
    let (Some(peer), Some(self_key)) = (peer, host.device_pubkey_bytes()) else { return none };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return none;
    }
    let now = host.now_secs();
    // The same store the admission decided over (see `decide_or_busy`).
    if let Some(ps) = crate::recv::store::loop_facts::decision_store(&dir) {
        return shell_cover_in_at(ps.store(), ps.local_state(), &self_key, &peer, now);
    }
    match cache.decision_snapshot(&dir) {
        Some(snap) => shell_cover_in_at(&snap.store, &snap.local, &self_key, &peer, now),
        None => cache
            .with_store_within(&dir, access_store::DECISION_WAIT, |ps| {
                Ok(shell_cover_in_at(ps.store(), ps.local_state(), &self_key, &peer, now))
            })
            .unwrap_or(none),
    }
}

/// [`shell_cover_for`] over a held store. Pure.
pub fn shell_cover_in_at(store: &Store, local: &LocalState, self_key: &DeviceKey, peer: &DeviceKey, clock_now: u64) -> tunlion_access::ShellCover {
    let none = tunlion_access::ShellCover { accounts: Vec::new(), owner_device: false };
    let Some(now) = engine_now(clock_now, store, Some(self_key), local) else { return none };
    let me = access_store::device_id(self_key);
    let mut b = access_store::bridge_store(
        store,
        Some(self_key),
        local,
        BTreeMap::from([(me.clone(), Ports::Any)]),
        BTreeMap::from([(me.clone(), Interfaces { addrs: Vec::new(), subnets: Vec::new() })]),
        overlay_prefixes(),
        now,
    );
    apply_lockdown(&mut b.local, &me);
    b.engine(now).shell_cover(&me, &access_store::device_id(peer))
}

/// A RECHECK of something already admitted, against the published
/// snapshot: a cut is seen by the rechecks after the lane publishes it.
/// Every answer, a refusal included, is `decide_for`'s.
pub fn decide_for_recheck(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
    ask: &Ask,
) -> Option<Verdict> {
    decide_or_busy(host, cache, peer, ask, false).ok()
}

/// `Err(Busy)` when the store was not free within `DECISION_WAIT`: on the
/// cold path for a recheck, and on either path for an admission while a
/// writer holds the lock (the bounded wait below decides it or refuses).
fn decide_or_busy(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
    ask: &Ask,
    admission: bool,
) -> std::result::Result<Verdict, StoreBusy> {
    decide_over(host, cache, peer, ask, admission, |v| v, |store, local, self_key, peer, now, own| {
        decide_in_at(store, local, self_key, peer, ask, now, own)
    })
}

/// A shell-class admission: the decision, and the accounts it covers when it
/// allows, from one store snapshot and one translation of it for the engine
/// ([`decide_with_cover_in_at`]). Deciding and then asking
/// [`shell_cover_for`] translated the store twice on the daemon's loop for
/// every open. A busy store is refused as busy, as [`decide_for`] refuses it.
pub fn shell_decision_for(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
) -> (Verdict, tunlion_access::ShellCover) {
    let none = || tunlion_access::ShellCover { accounts: Vec::new(), owner_device: false };
    decide_over(host, cache, peer, &use_ask(Verb::Shell), true, |v| (v, none()), |store, local, self_key, peer, now, _| {
        decide_with_cover_in_at(store, local, self_key, peer, now)
    })
    .unwrap_or_else(|StoreBusy| (Verdict::refused(Reason::Busy), none()))
}

/// [`shell_decision_for`] over a held store. Pure.
pub fn decide_with_cover_in_at(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    peer: &DeviceKey,
    clock_now: u64,
) -> (Verdict, tunlion_access::ShellCover) {
    access_store::with_bridge_memo(|| {
        let verdict = decide_in_at(store, local, self_key, peer, &use_ask(Verb::Shell), clock_now, &OwnAddrs::default());
        let cover = if verdict.allowed {
            shell_cover_in_at(store, local, self_key, peer, clock_now)
        } else {
            tunlion_access::ShellCover { accounts: Vec::new(), owner_device: false }
        };
        (verdict, cover)
    })
}

/// The one way a daemon picks the store an access question is answered over
/// (see the comments in the body), and the refusals made before any store is
/// read; `decide` answers over the store picked, `refused` maps a refusal
/// made before it.
#[allow(clippy::type_complexity)]
fn decide_over<R>(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
    ask: &Ask,
    admission: bool,
    refused: impl Fn(Verdict) -> R,
    decide: impl FnOnce(&Store, &LocalState, &DeviceKey, &DeviceKey, u64, &OwnAddrs) -> R,
) -> std::result::Result<R, StoreBusy> {
    #[cfg(test)]
    DECISIONS.with(|n| n.set(n.get() + 1));
    let Some(peer) = peer else { return Ok(refused(Verdict::refused(Reason::NoChain))) };
    if locally_refused(host, &peer) {
        return Ok(refused(Verdict::refused(Reason::Freeze)));
    }
    let Some(self_key) = host.device_pubkey_bytes() else { return Ok(refused(Verdict::refused(Reason::NoChain))) };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Ok(refused(Verdict::refused(Reason::NoChain)));
    }
    let now = host.now_secs();
    // Only a Route ask needs this host's addresses; enumerate them live.
    let own = if matches!(ask, Ask::Route(_)) { OwnAddrs::live() } else { OwnAddrs::default() };
    // Snapshot first: the lane-published revision needs no lock at all.
    // Except an admission while a writer holds the lock: its outcome is
    // not in the snapshot yet, so the bounded wait below decides or
    // refuses busy instead of admitting on the last revision. No
    // snapshot (or a stale one) means this handle has not published
    // yet: open and reload here, which publishes for the next caller. In
    // the daemon that cold path is unreachable after startup.
    // On the daemon, on any task, the decision is made over its loop's
    // facts: the store as the shared reader holds it, refreshed every pass a
    // write finished and every `FACTS_EVERY`, and before any access change
    // made by another process is acknowledged (`access-sync`, which every
    // command that changed the store sends before it returns). One way to
    // decide, and it never waits on the store's lock or on a write queued
    // behind it.
    // Except an admission while ANOTHER process holds the store's lock: it
    // may be writing a revoke or a freeze the daemon has not been told of
    // (the access-sync it sends comes after the write). Refused at once,
    // as busy: fail closed, bounded, and it never waits for the lock.
    if admission && access_store::held_by_another_process(&dir) {
        return Err(StoreBusy);
    }
    if let Some(ps) = crate::recv::store::loop_facts::decision_store(&dir) {
        return Ok(decide(ps.store(), ps.local_state(), &self_key, &peer, now, &own));
    }
    let snap = if admission && !cache.lock_free(&dir) {
        None
    } else {
        cache.decision_snapshot(&dir)
    };
    if let Some(snap) = snap {
        return Ok(decide(&snap.store, &snap.local, &self_key, &peer, now, &own));
    }
    let mut decide = Some(decide);
    let mut answer = None;
    match cache.with_store_within(&dir, access_store::DECISION_WAIT, |ps| {
        if let Some(decide) = decide.take() {
            answer = Some(decide(ps.store(), ps.local_state(), &self_key, &peer, now, &own));
        }
        Ok(())
    }) {
        Ok(()) => Ok(answer.unwrap_or_else(|| refused(Verdict::refused(Reason::NoChain)))),
        Err(e) if access_store::is_busy(&e) => Err(StoreBusy),
        Err(_) => Ok(refused(Verdict::refused(Reason::NoChain))),
    }
}

#[cfg(test)]
thread_local! {
    static DECISIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many access decisions the calling thread made.
#[cfg(test)]
pub(crate) fn decisions_in_thread() -> u64 {
    DECISIONS.with(|n| n.get())
}

/// The access store was not free within `DECISION_WAIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreBusy;

/// The engine verb an approved request names, in the request queue's words
/// (`transfer`, `mount`, `shell`). Pure.
pub fn verb_of_request(capability: &str) -> Option<Verb> {
    match capability {
        "transfer" | "files" => Some(Verb::Files),
        "mount" | "folders" => Some(Verb::Folders),
        "shell" => Some(Verb::Shell),
        _ => None,
    }
}

/// What `subject` holds here for `verb` right now: `None` when nothing allows
/// it, `Some(None)` when it has no end, `Some(Some(t))` until `t`.
pub fn held_until(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    subject: DeviceKey,
    verb: Verb,
) -> Option<Option<u64>> {
    let v = decide_for(host, cache, Some(subject), &use_ask(verb));
    v.allowed.then_some(v.until)
}

fn object_verb(verb: Verb) -> tunlion_objects::Verb {
    match verb {
        Verb::Files => tunlion_objects::Verb::Files,
        Verb::Folders => tunlion_objects::Verb::Folders,
        Verb::Shell => tunlion_objects::Verb::Shell,
    }
}

/// The grant on `self_key` to `subject` for `verb`, as this device writes it.
fn here_grant(self_key: DeviceKey, subject: DeviceKey, verb: Verb, until: Option<u64>) -> tunlion_objects::Grant {
    tunlion_objects::Grant { accounts: None,
        intro: None,
        from: tunlion_objects::Grantee::Device(subject),
        verb: tunlion_objects::GrantVerb::Use(object_verb(verb)),
        target: tunlion_objects::Target::Device(self_key),
        until,
    }
}

fn sign_device(
    object: tunlion_objects::Object,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
) -> Result<tunlion_objects::Signed, String> {
    let mut err = None;
    let signed = tunlion_objects::Signed::sign(object, tunlion_objects::PublicKey::ed25519(self_key), |m| match sign(m) {
        Ok(sig) => sig.to_vec(),
        Err(e) => {
            err = Some(e);
            Vec::new()
        }
    });
    match err {
        Some(e) => Err(format!("device signing failed: {e}")),
        None => Ok(signed),
    }
}

/// [`held_until`] for a process that is not the daemon: opens the store in
/// `config_dir` directly.
pub fn held_until_in_dir(
    config_dir: &std::path::Path,
    self_key: DeviceKey,
    subject: DeviceKey,
    verb: Verb,
    clock_now: u64,
) -> Option<Option<u64>> {
    if !PersistentAccessStore::has_files(config_dir) {
        return None;
    }
    let ps = PersistentAccessStore::open_shared(config_dir).ok()?;
    held_until_in(&ps, self_key, subject, verb, clock_now)
}

/// [`held_until_in_dir`] from a store already open: what `subject` holds on
/// this device for `verb` now, as the engine answers it (the earliest end
/// applies). `None` when nothing allows it, `Some(None)` with no end. Pure
/// over the opened store.
pub fn held_until_in(ps: &PersistentAccessStore, self_key: DeviceKey, subject: DeviceKey, verb: Verb, clock_now: u64) -> Option<Option<u64>> {
    let v = decide_in(ps.store(), ps.local_state(), &self_key, &subject, &use_ask(verb), clock_now);
    v.allowed.then_some(v.until)
}

/// [`held_until_in_dir`] for many `(subject, verb)` pairs from one opened
/// store: one engine answers them all, in order. A listing that asks for
/// every device it shows opened and verified the whole store, and built the
/// engine, once per answer. Pure over the opened store.
pub fn held_until_many(
    ps: &PersistentAccessStore,
    self_key: DeviceKey,
    queries: &[(DeviceKey, Verb)],
    clock_now: u64,
) -> Vec<Option<Option<u64>>> {
    with_decider(ps.store(), ps.local_state(), &self_key, clock_now, &OwnAddrs::default(), |decide| {
        queries
            .iter()
            .map(|(subject, verb)| {
                let v = decide(subject, &use_ask(*verb));
                v.allowed.then_some(v.until)
            })
            .collect()
    })
}

/// Does the store in `config_dir` hold any grant of a shell that could name
/// this device (on it, on a group, or on everything)? Not a decision: a hint
/// for setting up what a shell needs (the ssh CA trust) before the first one
/// is asked for. Each open is still decided by the engine.
pub fn may_serve_shells(config_dir: &std::path::Path, self_key: DeviceKey) -> bool {
    if !PersistentAccessStore::has_files(config_dir) {
        return false;
    }
    let Ok(ps) = PersistentAccessStore::open_shared(config_dir) else { return false };
    // An owner grant arrives inside a confirmed batch; look in those too.
    fn shell_grant_here(o: &tunlion_objects::Object, self_key: &DeviceKey) -> bool {
        match o {
            tunlion_objects::Object::Grant(g) => {
                g.verb == tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell)
                    && match &g.target {
                        tunlion_objects::Target::Device(d) => d == self_key,
                        _ => true,
                    }
            }
            tunlion_objects::Object::Batch { items } => {
                items.iter().any(|i| shell_grant_here(&i.object, self_key))
            }
            _ => false,
        }
    }
    let any = ps.store().iter().any(|(_, s)| shell_grant_here(&s.object, &self_key));
    any
}

/// The introduction a grant to `subject` is made under: this device's own
/// live pair of `subject` that its latest pairing wrote (`local`), else the
/// live one that ends last (its hash and end, `None` for "until revoked").
/// `None` when this device holds no live pair of it. Pure over its inputs.
pub fn live_pair_of(
    store: &tunlion_objects::Store,
    local: &LocalState,
    self_key: DeviceKey,
    subject: DeviceKey,
    now: u64,
) -> Option<(tunlion_objects::Hash, Option<u64>)> {
    let me = tunlion_objects::PublicKey::ed25519(self_key);
    let live: Vec<(tunlion_objects::Hash, Option<u64>)> = store
        .of_kind(tunlion_objects::Kind::Pair)
        .filter_map(|(h, s)| match &s.object {
            tunlion_objects::Object::Pair { subject: sub, until, .. }
                if s.signer == me && *sub == subject && until.map_or(true, |u| u > now) =>
            {
                Some((*h, *until))
            }
            _ => None,
        })
        .collect();
    let current = local
        .current_pairs
        .get(&access_store::device_id(&subject))
        .and_then(|h| access_store::parse_hash_id(h));
    if let Some(c) = current {
        if let Some(found) = live.iter().find(|(h, _)| *h == c) {
            return Some(*found);
        }
    }
    live.into_iter().max_by_key(|(h, until)| (until.unwrap_or(u64::MAX), *h))
}

/// Sign, with this device's key, a grant on this device to `subject` for
/// `verb` until `until`, and record it. Device layer (design section 3, rule
/// 2): a device grants only on its own side. A grant to a member of the mesh
/// rests on its enrolment. One to any other device this one paired is made
/// under that pair (the live one that ends last) and ends no later than it;
/// one to a device neither paired here nor a member is refused (it would
/// allow nothing).
pub fn grant_here_in(
    ps: &mut PersistentAccessStore,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
    subject: DeviceKey,
    verb: Verb,
    until: Option<u64>,
    now: u64,
) -> Result<(), String> {
    let mut grant = here_grant(self_key, subject, verb, until);
    // A member of the mesh is reached through its enrolment: its grant rests
    // on that, whatever pairing it also has. Anyone else, through this
    // device's live pairing of it, and no longer than that pairing.
    if !access_store::member_keys(ps.store(), Some(&self_key), ps.local_state(), now).contains(&subject) {
        let Some((pair, pair_until)) = live_pair_of(ps.store(), ps.local_state(), self_key, subject, now) else {
            // Neither a member nor paired here (live): a grant would rest on
            // nothing and allow nothing. Say so instead.
            return Err("that device is not paired with this one any more and is not a member of its mesh; pair it again first (`tunlion add`)".into());
        };
        grant.intro = Some(pair);
        grant.until = match (until, pair_until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    let signed = sign_device(tunlion_objects::Object::Grant(grant), self_key, sign)?;
    ps.insert_signed(&signed).map(|_| ()).map_err(|e| e.to_string())
}

/// What [`introduce_as`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Introduced {
    /// A new `Pair` (its hash), with the grants asked for under it.
    New(tunlion_objects::Hash),
    /// This device already holds a live pairing of that key: it is kept as it
    /// is, with its grants, and nothing is written. A remember or a join is not
    /// pairing again, so it never narrows (or widens) what a pairing allows.
    Kept(tunlion_objects::Hash),
}

/// An introduction at an invitation join (both sides) or a remembered code
/// transfer (both sides): [`introduce_in`] on the store in `config_dir`,
/// signed with this device's key `key` (which must already exist: a missing
/// key is never created here), unless the key is already paired here
/// ([`Introduced::Kept`]).
pub fn introduce_as(
    config_dir: &std::path::Path,
    key: &crate::recv::store::OverlayKey,
    subject: DeviceKey,
    until: u64,
    verbs: &[Verb],
) -> Result<Introduced, String> {
    if !key.path().exists() {
        return Err("this device has no device key yet".into());
    }
    let kp = key.keypair().map_err(|e| e.to_string())?;
    let me: DeviceKey = ring::signature::KeyPair::public_key(&kp).as_ref().try_into().map_err(|_| "bad key".to_string())?;
    let mut ps = PersistentAccessStore::open(config_dir).map_err(|e| e.to_string())?;
    let now = access_store::now_utc_secs();
    if let Some((pair, _)) = live_pair_of(ps.store(), ps.local_state(), me, subject, now) {
        return Ok(Introduced::Kept(pair));
    }
    let sign = |m: &[u8]| -> Result<[u8; 64], String> {
        kp.sign(m).as_ref().try_into().map_err(|_| "bad signature length".to_string())
    };
    introduce_in(&mut ps, me, &sign, subject, until, verbs).map(|(pair, _)| Introduced::New(pair))
}

/// Introduce `subject` to this device (a pairing by code): sign a `Pair`
/// until `until` and, made under it, a grant on this device for each of
/// `verbs`, ending with it. A new introduction starts with only these: a
/// grant made under an earlier pair of the same key is not carried over (the
/// engine never counts it under this one), and is revoked here even while that
/// earlier pair is live. Returns the pair's hash and
/// each grant's, so they can be named (a revoke names a grant's hash).
pub fn introduce_in(
    ps: &mut PersistentAccessStore,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
    subject: DeviceKey,
    until: u64,
    verbs: &[Verb],
) -> Result<(tunlion_objects::Hash, Vec<(Verb, tunlion_objects::Hash)>), String> {
    if subject == self_key {
        return Err("a device does not pair itself".into());
    }
    let pair = sign_device(
        tunlion_objects::Object::Pair { subject, until: Some(until), introduced_by: None },
        self_key,
        sign,
    )?;
    let hash = pair.hash();
    // What an earlier pairing of the same key granted ends now: a new
    // introduction starts with only what it grants, even while the earlier
    // one is live (fail closed).
    let me = tunlion_objects::PublicKey::ed25519(self_key);
    let earlier: std::collections::BTreeSet<tunlion_objects::Hash> = ps
        .store()
        .of_kind(tunlion_objects::Kind::Pair)
        .filter(|(h, s)| {
            **h != hash
                && s.signer == me
                && matches!(&s.object, tunlion_objects::Object::Pair { subject: sub, .. } if *sub == subject)
        })
        .map(|(h, _)| *h)
        .collect();
    let superseded: Vec<tunlion_objects::Hash> = ps
        .store()
        .of_kind(tunlion_objects::Kind::Grant)
        .filter(|(_, s)| {
            s.signer == me
                && matches!(&s.object, tunlion_objects::Object::Grant(g) if g.intro.is_some_and(|i| earlier.contains(&i)))
        })
        .map(|(h, _)| *h)
        .collect();
    ps.insert_signed(&pair).map_err(|e| e.to_string())?;
    // An approval for this key is made under this pairing from now on.
    let (sub_id, pair_id) = (access_store::device_id(&subject), access_store::hash_id(&hash));
    ps.update_local_settings(|l| {
        l.current_pairs.insert(sub_id, pair_id);
    })
    .map_err(|e| e.to_string())?;
    for grant in superseded {
        let revoke = sign_device(tunlion_objects::Object::Revoke { grant }, self_key, sign)?;
        ps.insert_signed(&revoke).map_err(|e| e.to_string())?;
    }
    let mut grants = Vec::with_capacity(verbs.len());
    for verb in verbs {
        let mut grant = here_grant(self_key, subject, *verb, Some(until));
        grant.intro = Some(hash);
        let signed = sign_device(tunlion_objects::Object::Grant(grant), self_key, sign)?;
        ps.insert_signed(&signed).map_err(|e| e.to_string())?;
        grants.push((*verb, signed.hash()));
    }
    Ok((hash, grants))
}

/// Revoke every grant this device signed on itself to `subject` for `verb`.
/// Returns how many were revoked. Grants signed with owner proof are not this
/// device's to revoke here; its never switch is the local "no".
pub fn revoke_here_in(
    ps: &mut PersistentAccessStore,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
    subject: DeviceKey,
    verb: Verb,
) -> Result<usize, String> {
    let me = tunlion_objects::PublicKey::ed25519(self_key);
    let want = here_grant(self_key, subject, verb, None);
    let targets: Vec<tunlion_objects::Hash> = ps
        .store()
        .iter()
        .filter_map(|(h, s)| match &s.object {
            tunlion_objects::Object::Grant(g)
                if s.signer == me && g.from == want.from && g.verb == want.verb && g.target == want.target =>
            {
                Some(*h)
            }
            _ => None,
        })
        .collect();
    let mut revoked = 0;
    for grant in targets {
        let signed = sign_device(tunlion_objects::Object::Revoke { grant }, self_key, sign)?;
        if let tunlion_objects::Inserted::New(_) = ps.insert_signed(&signed).map_err(|e| e.to_string())? {
            revoked += 1;
        }
    }
    Ok(revoked)
}

/// [`grant_here_in`] against the store this daemon holds.
pub fn grant_here(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    subject: DeviceKey,
    verb: Verb,
    until: Option<u64>,
) -> Result<(), String> {
    let self_key = host.device_pubkey_bytes().ok_or("this device has no device key")?;
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Err("this device holds no access store (run `tunlion setup`, or join a mesh)".into());
    }
    let sign = |m: &[u8]| host.device_sign_bytes(m);
    let now = host.now_secs();
    cache
        .with_store_within(&dir, access_store::DECISION_WAIT, |ps| grant_here_in(ps, self_key, &sign, subject, verb, until, now).map_err(anyhow::Error::msg))
        .map_err(|e| e.to_string())
}

/// The decision for the peer on link `pid`.
pub fn decide_link(conn: &Conn, pid: &str, ask: &Ask) -> Verdict {
    let peer = conn.authenticated_device_key(pid);
    decide_for(conn.host.as_ref(), conn.access_cache(), peer, ask)
}

/// This device's own local refusals that are not signed objects: a key it
/// forgot or revoked in place (`devices forget`, the key block). They only
/// refuse; they never allow. Checked before the engine.
fn locally_refused(host: &dyn HostServices, peer: &DeviceKey) -> bool {
    host.cert_revoked_for(Some(peer))
}

/// A mesh whose store lives on disk in a fresh config directory, for tests
/// that drive the daemon's real decision path.
#[cfg(test)]
pub(crate) mod test_store {
    use super::*;
    use std::path::PathBuf;
    use tunlion_objects::{owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, Signed, Target};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    pub(crate) struct TestMesh {
        pub(crate) phrase: RecoveryPhrase,
        pub(crate) dir: PathBuf,
        /// This device.
        pub(crate) me: DeviceKey,
    }

    impl TestMesh {
        /// `me` and every one of `members` enrolled with owner proof, and this
        /// device heard from its mesh just now.
        pub(crate) fn new(me: DeviceKey, members: &[DeviceKey]) -> TestMesh {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("tunlion-test-mesh-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let m = TestMesh { phrase: RecoveryPhrase::generate().unwrap(), dir, me };
            PersistentAccessStore::open(&m.dir)
                .unwrap()
                .set_root(owner_fingerprint(&m.phrase.signing_key().public_key()))
                .unwrap();
            let cred = Credential {
                kind: CredKind::Phrase,
                key: m.phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            };
            m.owner(Object::Genesis { cred });
            m.owner(Object::Mesh { window: 24 * 3600, until: None });
            m.owner(Object::Enrol { device: me, until: None, name: None });
            for d in members {
                m.owner(Object::Enrol { device: *d, until: None, name: None });
            }
            PersistentAccessStore::open(&m.dir)
                .unwrap()
                .update_local_settings(|l| l.last_heard = access_store::now_utc_secs())
                .unwrap();
            m
        }

        /// Sign `o` with the phrase and record it; returns its hash.
        pub(crate) fn owner(&self, o: Object) -> tunlion_objects::Hash {
            let sk = self.phrase.signing_key();
            let signed = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec());
            PersistentAccessStore::open(&self.dir).unwrap().insert_signed(&signed).unwrap();
            signed.hash()
        }

        /// An owner-signed grant on this device to `subject` for `verb`.
        pub(crate) fn grant(&self, subject: DeviceKey, verb: tunlion_objects::Verb) -> tunlion_objects::Hash {
            self.grant_as(subject, verb, None)
        }

        /// A shell grant that names accounts.
        pub(crate) fn grant_as(&self, subject: DeviceKey, verb: tunlion_objects::Verb, accounts: Option<tunlion_objects::Accounts>) -> tunlion_objects::Hash {
            self.owner(Object::Grant(Grant { accounts,
                intro: None,
                from: Grantee::Device(subject),
                verb: GrantVerb::Use(verb),
                target: Target::Device(self.me),
                until: None,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{
        owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, PublicKey, Signed, Target,
        Verb as ObjVerb,
    };
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    use tunlion_owner_proof::OwnerVerifier;

    /// A link met on an access channel (no pair, no certificate) is known by
    /// the key its overlay announce proved; an identity, when there is one,
    /// wins, and a link whose unresolved identity names another key has none.
    #[test]
    fn an_announced_key_stands_in_only_for_a_missing_identity() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(identity_or_announced(None, None, Some(a)), Some(a));
        assert_eq!(identity_or_announced(Some(b), Some(b), Some(a)), Some(b));
        assert_eq!(identity_or_announced(None, Some(b), Some(a)), None);
        assert_eq!(identity_or_announced(None, Some(a), Some(a)), Some(a));
        assert_eq!(identity_or_announced(None, None, None), None);
    }

    /// A teardown sweep sees every key a link names; a decision only the one
    /// it authenticated. A conflict is no key for a decision, and both keys
    /// for a sweep.
    #[test]
    fn a_sweep_sees_every_key_a_link_names_and_a_decision_only_the_proved_one() {
        use crate::shell_gate::link_fixture::link;
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut l = link(host, Some(a), None);
        l.identity_state = filament_cap::capability::IdentityState::Pending;
        l.identity_binding = filament_cap::capability::BindingStrength::None;
        l.verified_name = None;
        l.announced_device_pub = Some(b);
        assert_eq!(peer_device_key(&l), None, "an unresolved identity naming another key: no key");
        assert_eq!(link_named_keys(&l).collect::<Vec<_>>(), vec![a, b]);
        l.identity_device_pub = None;
        assert_eq!(peer_device_key(&l), Some(b));
        assert_eq!(link_named_keys(&l).collect::<Vec<_>>(), vec![b]);
        l.identity_device_pub = Some(b);
        assert_eq!(link_named_keys(&l).collect::<Vec<_>>(), vec![b], "one key named twice is one key");
    }

    /// A link that proved a record's name is decided by that record's key: an
    /// announce on it never stands in, while a link that proved no name, or
    /// the announced key's own key name, falls back on the announce.
    #[test]
    fn an_announce_never_stands_in_on_a_link_that_proved_a_record_name() {
        let b = [2u8; 32];
        let kn = crate::device_ref::DeviceRef::for_key(&b, None).key_name;
        assert_eq!(announced_for_name(None, Some(b)), Some(b));
        assert_eq!(announced_for_name(Some(&kn), Some(b)), Some(b));
        assert_eq!(announced_for_name(Some(&hex::encode(b)), Some(b)), Some(b));
        assert_eq!(announced_for_name(Some("laptop"), Some(b)), None);
        assert_eq!(announced_for_name(Some(&crate::device_ref::DeviceRef::for_key(&[1u8; 32], None).key_name), Some(b)), None);
        use crate::shell_gate::link_fixture::link;
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let mut l = link(host, None, None);
        l.identity_state = filament_cap::capability::IdentityState::Pending;
        l.identity_binding = filament_cap::capability::BindingStrength::None;
        l.announced_device_pub = Some(b);
        l.verified_name = Some("laptop".into());
        assert_eq!(peer_device_key(&l), None, "a record-named link with no identity has no key");
        l.verified_name = None;
        assert_eq!(peer_device_key(&l), Some(b));
    }

    struct Mesh {
        phrase: RecoveryPhrase,
        store: Store,
        me: DeviceKey,
        peer: DeviceKey,
    }

    fn key() -> DeviceKey {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        kp.public_key().as_ref().try_into().unwrap()
    }

    impl Mesh {
        fn new() -> Self {
            let phrase = RecoveryPhrase::generate().unwrap();
            let root = owner_fingerprint(&phrase.signing_key().public_key());
            let mut m = Mesh { store: Store::new(root), phrase, me: key(), peer: key() };
            let cred = Credential {
                kind: CredKind::Phrase,
                key: m.phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            };
            m.owner(Object::Genesis { cred });
            m.owner(Object::Mesh { window: 24 * 3600, until: None });
            m.owner(Object::Enrol { device: m.me, until: None, name: None });
            m.owner(Object::Enrol { device: m.peer, until: None, name: None });
            m
        }
        fn owner(&mut self, o: Object) {
            let sk = self.phrase.signing_key();
            let raw = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec()).encode();
            self.store.insert(&raw, &OwnerVerifier::tunlion()).unwrap();
        }
        fn grant(&mut self, verb: GrantVerb) {
            self.owner(Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Device(self.peer),
                verb,
                target: Target::Device(self.me),
                until: None,
            }));
        }
        fn ask(&self, ask: &Ask) -> Verdict {
            let local = LocalState { last_heard: now(), ..LocalState::default() };
            decide_in(&self.store, &local, &self.me, &self.peer, ask, now())
        }
    }

    fn now() -> u64 {
        access_store::now_utc_secs()
    }

    /// Questions about an unchanged store, one after another and not inside
    /// one listing (a daemon's gossip messages, admissions and listings),
    /// translate it once; a new object, a moved local state or another
    /// second translates it again and answers from what changed.
    /// What a test running beside this one does: another thread translates
    /// stores of its own, more of them than the process holds.
    fn others_translate_their_stores() {
        std::thread::spawn(|| {
            let other = Mesh::new();
            let local = LocalState { last_heard: now(), ..LocalState::default() };
            for second in 0..16 {
                let _ = decide_in(&other.store, &local, &other.me, &other.peer, &use_ask(Verb::Shell), now() + second);
            }
        })
        .join()
        .expect("the other thread translated");
    }

    #[test]
    fn an_unchanged_store_is_translated_once_across_questions() {
        access_store::with_own_translations(an_unchanged_store_is_translated_once);
    }

    fn an_unchanged_store_is_translated_once() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let local = LocalState { last_heard: now(), ..LocalState::default() };
        let at = now();
        let ask = |m: &Mesh, local: &LocalState, at: u64| decide_in(&m.store, local, &m.me, &m.peer, &use_ask(Verb::Shell), at);
        let before = access_store::bridges_in_process();
        assert!(ask(&m, &local, at).allowed);
        // The tests of this binary run in parallel, one thread each, and
        // translate stores of their own: what they translate must not take
        // this store's translation away (the flake "left: 2, right: 1").
        others_translate_their_stores();
        assert!(ask(&m, &local, at).allowed);
        let scope = access_store::classify_peer_scope(&m.store, Some(&m.me), &local, &m.peer, at);
        assert_eq!(scope, access_store::GossipPeerScope::OwnerEnrolled);
        assert_eq!(access_store::bridges_in_process() - before, 1, "three questions about one store translated it more than once");
        // Something the answers are drawn from changed: translated again.
        m.owner(Object::Freeze { device: m.peer });
        assert!(!ask(&m, &local, at).allowed, "the freeze is seen");
        let moved = LocalState { last_heard: at + 1, ..local.clone() };
        let _ = ask(&m, &moved, at);
        let _ = ask(&m, &local, at + 1);
        assert_eq!(access_store::bridges_in_process() - before, 4, "each change translates once");
    }

    /// A held translation answers exactly as a fresh one, for every
    /// question, before and after every kind of change: a grant revoked, a
    /// device frozen, a never (signed, and this device's own), a group made
    /// and a device tagged into a granted group, a departure (signed, heard
    /// stamps, this device leaving), and the clock crossing a grant's end.
    /// Randomized stores and change orders; each question is asked twice
    /// over the held translations (the second reads a held one, which unit
    /// tests also check against a fresh one on every use) and once with
    /// none held.
    #[test]
    fn a_held_translation_answers_as_a_fresh_one_across_every_kind_of_change() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                self.0 >> 33
            }
            fn below(&mut self, n: u64) -> u64 {
                self.next() % n
            }
        }
        let sign = |m: &mut Mesh, o: Object| -> tunlion_objects::Hash {
            let sk = m.phrase.signing_key();
            let signed = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec());
            let h = signed.hash();
            m.store.insert(&signed.encode(), &OwnerVerifier::tunlion()).unwrap();
            h
        };
        let t0 = now();
        let mut asked = 0usize;
        for seed in 0..24u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5eed);
            let mut m = Mesh::new();
            let me = m.me;
            let others: Vec<DeviceKey> = (0..2).map(|_| key()).collect();
            for d in &others {
                sign(&mut m, Object::Enrol { device: *d, until: None, name: None });
            }
            // Facts the translation itself judges at its time (not only the
            // engine asked of it): a named device whose enrolment ends as the
            // clock crosses, and a mesh whose own end may be crossed.
            let ending = key();
            sign(&mut m, Object::Enrol { device: ending, until: Some(t0 + 1), name: Some(format!("ending-{seed}")) });
            if rng.below(2) == 0 {
                sign(&mut m, Object::Mesh { window: 24 * 3600, until: Some(t0 + 1) });
            }
            let mut subjects = vec![m.peer, ending];
            subjects.extend(others.iter().copied());
            let verbs = [ObjVerb::Shell, ObjVerb::Files, ObjVerb::Folders];
            let mut grants = Vec::new();
            for _ in 0..(2 + rng.below(4)) {
                let from = subjects[rng.below(subjects.len() as u64) as usize];
                let verb = verbs[rng.below(3) as usize];
                // Some end one or two seconds from now: the clock crosses them.
                let until = match rng.below(3) {
                    0 => None,
                    1 => Some(t0 + 1),
                    _ => Some(t0 + 2 + rng.below(3)),
                };
                grants.push(sign(&mut m, Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(from), verb: GrantVerb::Use(verb), target: Target::Device(me), until })));
            }
            let mut local = LocalState { last_heard: t0, ..LocalState::default() };
            let mut at = t0;
            let check = |m: &Mesh, local: &LocalState, at: u64, asked: &mut usize| {
                for subject in &subjects {
                    for verb in [Verb::Shell, Verb::Files, Verb::Folders] {
                        let ask = use_ask(verb);
                        let held = decide_in(&m.store, local, &m.me, subject, &ask, at);
                        let again = decide_in(&m.store, local, &m.me, subject, &ask, at);
                        let fresh = access_store::without_held_translations(|| decide_in(&m.store, local, &m.me, subject, &ask, at));
                        assert_eq!(held, fresh, "seed {seed}: a held answer differs from a fresh one");
                        assert_eq!(again, fresh, "seed {seed}: a held answer differs from a fresh one");
                        *asked += 1;
                    }
                    let cover = shell_cover_in_at(&m.store, local, &m.me, subject, at);
                    let fresh = access_store::without_held_translations(|| shell_cover_in_at(&m.store, local, &m.me, subject, at));
                    assert_eq!(cover, fresh, "seed {seed}: a held cover differs from a fresh one");
                    let scope = access_store::classify_peer_scope(&m.store, Some(&m.me), local, subject, at);
                    let fresh = access_store::without_held_translations(|| access_store::classify_peer_scope(&m.store, Some(&m.me), local, subject, at));
                    assert_eq!(scope, fresh, "seed {seed}: a held scope differs from a fresh one");
                }
            };
            check(&m, &local, at, &mut asked);
            let mut kinds: Vec<u8> = (0..8).collect();
            for i in (1..kinds.len()).rev() {
                kinds.swap(i, rng.below(i as u64 + 1) as usize);
            }
            for kind in kinds {
                let subject = subjects[rng.below(subjects.len() as u64) as usize];
                match kind {
                    0 => {
                        let g = grants[rng.below(grants.len() as u64) as usize];
                        sign(&mut m, Object::Revoke { grant: g });
                    }
                    1 => {
                        sign(&mut m, Object::Freeze { device: subject });
                    }
                    2 => {
                        sign(&mut m, Object::Never { who: Grantee::Device(subject), verb: ObjVerb::Files, on: Target::Device(me) });
                    }
                    3 => {
                        local.never.insert("shell".into());
                    }
                    4 => {
                        let group = tunlion_objects::test_group(&format!("g{seed}"));
                        sign(&mut m, Object::GroupMake { group, name: format!("g{seed}") });
                        sign(&mut m, Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Group(group), verb: GrantVerb::Use(ObjVerb::Folders), target: Target::Device(me), until: None }));
                        sign(&mut m, Object::Tag { device: subject, group, nonce: [seed as u8; 16] });
                    }
                    5 => {
                        sign(&mut m, Object::Left { device: subject, at });
                        local.seen.insert(access_store::device_id(&subject), at);
                    }
                    6 => {
                        local.departed_at = Some(at);
                    }
                    _ => {
                        // The clock crosses a grant's end: asked in the same
                        // second again, then in the next.
                        check(&m, &local, at, &mut asked);
                        at += 1;
                    }
                }
                check(&m, &local, at, &mut asked);
            }
        }
        assert!(asked > 1000, "{asked} questions");
    }

    #[test]
    fn a_held_grant_allows_only_its_verb() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        assert_eq!(m.ask(&use_ask(Verb::Shell)), Verdict { allowed: true, reason: Reason::Grant, until: None, ended: None, ended_on: None, rule: None });
        assert!(!m.ask(&use_ask(Verb::Folders)).allowed);
        assert!(!m.ask(&use_ask(Verb::Files)).allowed);
    }

    #[test]
    fn no_grant_refuses_every_daemon_verb() {
        let m = Mesh::new();
        for v in [Verb::Shell, Verb::Folders, Verb::Files] {
            assert_eq!(m.ask(&use_ask(v)), Verdict::refused(Reason::NoGrant), "{v:?}");
        }
        // Inside the mesh a forward reaches a listening port (LAN rule)
        // unless this device is explicit-only, which owner devices default to.
        assert!(m.ask(&connect_ask(22)).allowed);
        // ...but never a port on localhost (rule 6): that needs a published
        // service and a grant.
        assert_eq!(m.ask(&Ask::Connect(Service::Loopback(22))), Verdict::refused(Reason::Expose));
    }

    /// What an own device says of its lockdown is information only: it
    /// changes no decision here, about it or anyone else.
    #[test]
    fn a_siblings_claimed_lockdown_changes_no_decision() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let before = [m.ask(&use_ask(Verb::Shell)), m.ask(&connect_ask(22))];
        crate::lockdown_remote::note_state("ag-peer", &crate::device_ref::DeviceRef::for_key(&m.peer, None).key_name, true);
        crate::lockdown_remote::note_state("ag-me", &crate::device_ref::DeviceRef::for_key(&m.me, None).key_name, true);
        assert_eq!([m.ask(&use_ask(Verb::Shell)), m.ask(&connect_ask(22))], before);
    }

    /// The wake-up is per test thread like the state: a lockdown another test
    /// turns on must not end this test's live sessions (it closed live mounts
    /// without a reply, so a parallel mount test saw its channel end).
    #[tokio::test]
    async fn a_lockdown_on_another_test_thread_does_not_wake_this_threads_session() {
        let mut served = ServedSession::begin();
        std::thread::spawn(|| {
            set_lockdown(true);
            set_lockdown(false);
        })
        .join()
        .unwrap();
        let woke = tokio::time::timeout(std::time::Duration::from_millis(100), served.lockdown_began()).await;
        assert!(woke.is_err(), "another thread's lockdown ended this session");
        set_lockdown(true);
        let own = tokio::time::timeout(std::time::Duration::from_secs(5), served.lockdown_began()).await;
        set_lockdown(false);
        assert!(own.is_ok(), "this thread's own lockdown must still end its sessions");
    }

    /// Lockdown wins over every grant on this device but files, and leaves
    /// what this device asks of others alone. Per test thread (see LOCKDOWN_T).
    #[test]
    fn lockdown_refuses_everything_but_files() {
        let mut m = Mesh::new();
        for v in [ObjVerb::Shell, ObjVerb::Folders, ObjVerb::Files] {
            m.grant(GrantVerb::Use(v));
        }
        assert!(m.ask(&use_ask(Verb::Shell)).allowed && m.ask(&connect_ask(22)).allowed);
        set_lockdown(true);
        let gen = lockdown_generation();
        let got: Vec<Verdict> =
            [use_ask(Verb::Shell), use_ask(Verb::Folders), connect_ask(22), use_ask(Verb::Files)].iter().map(|a| m.ask(a)).collect();
        set_lockdown(false);
        assert_ne!(gen, lockdown_generation(), "turning it off moves the generation");
        for v in &got[..3] {
            assert_eq!(*v, Verdict::refused(Reason::Lockdown));
        }
        assert!(got[3].allowed, "files still allowed: {:?}", got[3]);
        assert_eq!(Verdict::refused(Reason::Lockdown).text("shell"), "shell refused: this device is in lockdown");
        assert!(m.ask(&use_ask(Verb::Shell)).allowed, "lockdown off: the grant counts again");
    }

    /// Lockdown off takes the owner's approval: a settings-file edit to off
    /// (or removing the latch) is ignored; after the approval it clears. A
    /// challenge is good once (a replayed approval finds it gone) and only
    /// if this process issued it.
    #[test]
    fn lockdown_off_takes_an_approval_and_a_challenge_is_single_use() {
        let dir = std::env::temp_dir().join(format!("ld-approve-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let config = dir.join("config");
        std::fs::write(&config, "lockdown on\n").unwrap();
        set_lockdown_file(config.clone());
        set_lockdown(true);
        assert!(latch_path_for(&config).exists(), "turning it on leaves the latch");
        std::fs::write(&config, "lockdown off\n").unwrap();
        let _ = std::fs::remove_file(latch_path_for(&config));
        refresh_lockdown();
        let after_edit = lockdown();
        approve_lockdown_off();
        let after_approval = lockdown();
        let nonce = new_lockdown_challenge().expect("a challenge");
        let first = take_lockdown_challenge(&nonce, None);
        let replay = take_lockdown_challenge(&nonce, None);
        let foreign = take_lockdown_challenge(&[7; 32], None);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(after_edit, "a file edit and a removed latch leave lockdown on");
        assert!(!after_approval, "the approval clears it");
        assert!(first && !replay && !foreign, "single use, and only what this process issued");
        assert_ne!(lockdown_off_message(&nonce, &[1; 32]), lockdown_off_message(&nonce, &[2; 32]));
    }

    /// A challenge is usable only by the requester it was issued to (the link
    /// that asked, or this device), and checking it uses nothing up.
    #[test]
    fn a_challenge_is_bound_to_its_requester() {
        let nonce = new_lockdown_challenge_for("link-a", "link-a").expect("a challenge");
        assert!(lockdown_challenge_pending(&nonce, Some("link-a")));
        assert!(lockdown_challenge_pending(&nonce, Some("link-a")), "a check spends nothing");
        assert!(!lockdown_challenge_pending(&nonce, Some("link-b")));
        assert!(!lockdown_challenge_pending(&nonce, None));
        assert!(!take_lockdown_challenge(&nonce, Some("link-b")), "another link cannot use it");
        assert!(!take_lockdown_challenge(&nonce, None), "nor this device");
        assert!(take_lockdown_challenge(&nonce, Some("link-a")));
        assert!(!take_lockdown_challenge(&nonce, Some("link-a")), "single use");
        let local = new_lockdown_challenge().expect("a challenge");
        assert!(!take_lockdown_challenge(&local, Some("link-a")), "a sibling cannot use this device's own");
        assert!(take_lockdown_challenge(&local, None));
    }

    /// A signature for lockdown off is never a signature on an object, and
    /// back: the two signed messages start with different domains, neither a
    /// prefix of the other, so no bytes are both. An ask for the owner's
    /// phone can carry either (ASK-BIND), so the phone's one key signs both.
    #[test]
    fn the_lockdown_and_object_domains_never_collide() {
        use tunlion_objects::{AskPayload, OBJECT_DOMAIN};
        let lock = lockdown_off_message(&[0; 32], &[0; 32]);
        let purpose = &lock[..lock.len() - 64];
        let n = purpose.len().min(OBJECT_DOMAIN.len());
        assert_ne!(purpose[..n], OBJECT_DOMAIN[..n], "the domains differ within the shorter one");
        let ask = Object::OwnerAsk {
            at: 1,
            nonce: [0; 16],
            ask: AskPayload::LockdownOff { challenge: [0; 32], device: [0; 32] },
        };
        let signed = Signed::sign(ask, PublicKey::ed25519([0; 32]), |_| vec![]);
        let bytes = signed.signing_bytes();
        assert!(bytes.starts_with(OBJECT_DOMAIN) && !bytes.starts_with(purpose));
        assert!(lock.starts_with(purpose) && !lock.starts_with(OBJECT_DOMAIN));
    }

    /// An approval that races `set lockdown on` is spent when lockdown is
    /// (re)applied: a later edit to off does not use it.
    #[test]
    fn an_approval_racing_lockdown_on_is_spent() {
        let dir = std::env::temp_dir().join(format!("ld-race-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let config = dir.join("config");
        std::fs::write(&config, "lockdown on\n").unwrap();
        set_lockdown_file(config.clone());
        set_lockdown(true);
        // The approval lands while the file still says on (the race): the
        // read that follows reapplies lockdown and spends the approval.
        approve_lockdown_off();
        let still_on = lockdown();
        std::fs::write(&config, "lockdown off\n").unwrap();
        let _ = std::fs::remove_file(latch_path_for(&config));
        refresh_lockdown();
        let after_edit = lockdown();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(still_on, "the file still said on");
        assert!(after_edit, "a later edit to off finds no approval left");
    }

    /// Pending challenges are never evicted. A sibling gets at most two at
    /// once; siblings together at most half the table; this device keeps the
    /// other half, so no sibling can block an unlock here or elsewhere.
    #[test]
    fn a_burst_of_challenges_never_evicts_a_pending_one() {
        let mut table = Vec::new();
        let first = issue_challenge(&mut table, None, CHALLENGE_TTL).expect("a local challenge");
        assert!(issue_challenge(&mut table, Some(("sib", "sib")), CHALLENGE_TTL).is_some());
        assert!(issue_challenge(&mut table, Some(("sib", "sib")), CHALLENGE_TTL).is_some());
        assert!(issue_challenge(&mut table, Some(("sib", "sib")), CHALLENGE_TTL).is_none(), "two per sibling");
        let mut siblings = 2;
        let mut n = 0;
        while issue_challenge(&mut table, Some((&format!("other-{n}"), &format!("other-{n}"))), CHALLENGE_TTL).is_some() {
            siblings += 1;
            n += 1;
        }
        assert_eq!(siblings, MAX_REMOTE, "siblings share half the table");
        assert!(issue_challenge(&mut table, None, CHALLENGE_TTL).is_some(), "this device still gets its own");
        let mut local = 2;
        while issue_challenge(&mut table, None, CHALLENGE_TTL).is_some() {
            local += 1;
        }
        assert_eq!(local, MAX_CHALLENGES - MAX_REMOTE);
        assert!(table.iter().any(|(c, ..)| *c == first), "the owner's pending challenge survived the burst");
    }

    /// A challenge for an ask of the owner's phone lives as long as the ask
    /// (D4), and is still single-use.
    #[test]
    fn a_challenge_for_a_phone_ask_lives_as_long_as_the_ask() {
        let mut table: Vec<Challenge> = Vec::new();
        let ask = std::time::Duration::from_secs(tunlion_access::owner_ask::ASK_TTL as u64);
        let n = issue_challenge(&mut table, None, ask).expect("a challenge");
        let old = std::time::Instant::now() - std::time::Duration::from_secs(300);
        table[0].1 = old;
        issue_challenge(&mut table, None, CHALLENGE_TTL).expect("another");
        assert!(table.iter().any(|(c, ..)| *c == n), "five minutes on, the ask's challenge is still pending");
        table.push(([9; 32], old, None, None, CHALLENGE_TTL));
        issue_challenge(&mut table, None, CHALLENGE_TTL);
        assert!(!table.iter().any(|(c, ..)| *c == [9; 32]), "a plain challenge is gone after two minutes");
    }

    /// A restart after the latch and the settings line were both removed, with
    /// the journal's last word "on" (no approval followed), starts in
    /// lockdown again; after an approved off it does not.
    #[test]
    fn a_restart_with_the_latch_and_file_gone_relatches_from_the_journal() {
        let dir = std::env::temp_dir().join(format!("ld-journal-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let config = dir.join("config");
        std::fs::write(&config, "lockdown off\n").unwrap();
        std::fs::write(journal_path_for(&config), "on 1\n").unwrap();
        set_lockdown_file(config.clone());
        let relatched = latch_path_for(&config).exists() && lockdown();
        approve_lockdown_off();
        set_lockdown_file(config.clone());
        let after_off = lockdown();
        let last = journal_last(&config);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(relatched, "the journal's last 'on' puts the latch back");
        assert!(!after_off, "an approved off is not undone");
        assert_eq!(last.as_deref(), Some("off"));
    }

    /// A lockdown that begins while a served session is busy in another
    /// branch (not waiting on its recheck) is still seen at its next wait: the
    /// watch keeps the change, where a bare notify would have been lost.
    #[tokio::test]
    async fn a_session_busy_elsewhere_still_sees_lockdown_begin() {
        let mut session = ServedSession::begin();
        // Busy elsewhere: nobody is waiting while lockdown begins and ends.
        set_lockdown(true);
        set_lockdown(false);
        tokio::time::timeout(std::time::Duration::from_millis(200), session.lockdown_began())
            .await
            .expect("the session saw the lockdown that began while it was busy");
    }

    #[test]
    fn a_freeze_refuses_even_with_a_grant() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        m.grant(GrantVerb::Use(ObjVerb::Files));
        let peer = m.peer;
        m.owner(Object::Freeze { device: peer });
        assert_eq!(m.ask(&use_ask(Verb::Shell)), Verdict::refused(Reason::Freeze));
        assert_eq!(m.ask(&use_ask(Verb::Files)), Verdict::refused(Reason::Freeze));
        assert_eq!(m.ask(&connect_ask(22)), Verdict::refused(Reason::Freeze));
    }

    #[test]
    fn a_bounded_grant_reports_its_end() {
        let mut m = Mesh::new();
        let end = now() + 3600;
        let (peer, me) = (m.peer, m.me);
        m.owner(Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device(peer),
            verb: GrantVerb::Use(ObjVerb::Shell),
            target: Target::Device(me),
            until: Some(end),
        }));
        let v = m.ask(&use_ask(Verb::Shell));
        assert!(v.allowed);
        assert_eq!(v.until, Some(end));
    }

    #[test]
    fn a_route_is_installed_only_inside_a_route_grant() {
        let mut m = Mesh::new();
        let (me, peer) = (m.me, m.peer);
        let local = LocalState { last_heard: now(), ..LocalState::default() };
        // `me` installs routes `peer` advertises.
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()), 0, "no grant, no route");
        m.owner(Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device(me),
            verb: GrantVerb::Route(tunlion_objects::Prefix::new("10.0.0.0".parse().unwrap(), 8).unwrap()),
            target: Target::Device(peer),
            until: None,
        }));
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()), 3, "the phrase signed it");
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, " 10.66.0.9/24", now()), 3, "host bits are masked");
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, "0.0.0.0/0", now()), 0, "never wider than the grant");
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, "192.168.1.0/24", now()), 0);
        assert_eq!(route_rank_in(&m.store, &local, &peer, &me, "10.66.0.0/24", now()), 0, "one direction per grant");
        m.owner(Object::Freeze { device: peer });
        assert_eq!(route_rank_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()), 0, "a frozen router carries nothing");
    }

    #[test]
    fn a_local_never_switch_wins_over_a_grant() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let local = LocalState { last_heard: now(), never: ["shell".to_string()].into(), ..LocalState::default() };
        let v = decide_in(&m.store, &local, &m.me, &m.peer, &use_ask(Verb::Shell), now());
        assert_eq!(v, Verdict::refused(Reason::Never));
    }

    #[test]
    fn a_user_id_alone_is_never_authority() {
        // Whatever user id a link carries, without an authenticated device key
        // there is nobody to ask about.
        assert_eq!(authenticated_key(true, true, None), None);
        assert_eq!(authenticated_key(false, true, Some([7; 32])), None);
        assert_eq!(authenticated_key(true, false, Some([7; 32])), None);
        assert_eq!(authenticated_key(true, true, Some([7; 32])), Some([7; 32]));
        let host = crate::host::NoHost;
        let cache = SharedAccessStore::new();
        for v in [Verb::Shell, Verb::Folders, Verb::Files] {
            assert_eq!(decide_for(&host, &cache, None, &use_ask(v)), Verdict::refused(Reason::NoChain));
        }
        // A key that the store does not know is refused too, even with a grant
        // to someone else.
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let local = LocalState { last_heard: now(), ..LocalState::default() };
        let stranger = key();
        assert!(!decide_in(&m.store, &local, &m.me, &stranger, &use_ask(Verb::Shell), now()).allowed);
    }

    #[test]
    fn with_no_trusted_time_nothing_is_allowed() {
        // No RTC (clock 0) and nothing in the store to floor it: a bounded
        // grant would look live forever, so the decision fails closed.
        let mut m = Mesh::new();
        let (peer, me) = (m.peer, m.me);
        m.owner(Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device(peer),
            verb: GrantVerb::Use(ObjVerb::Shell),
            target: Target::Device(me),
            until: Some(now() + 3600),
        }));
        let local = LocalState::default();
        assert_eq!(engine_now(0, &m.store, Some(&me), &local), None);
        assert_eq!(
            decide_in(&m.store, &local, &me, &peer, &use_ask(Verb::Shell), 0),
            Verdict::refused(Reason::FailClosed)
        );
        assert_eq!(route_rank_in(&m.store, &local, &peer, &me, "10.0.0.0/8", 0), 0);
        // The same ask with a trusted clock is allowed.
        assert!(decide_in(&m.store, &local, &me, &peer, &use_ask(Verb::Shell), now()).allowed);
    }

    #[test]
    fn an_exception_reports_its_end() {
        // A passkey exception allows through a never switch, for an hour; a
        // time-bound credential must not outlive it.
        let mut m = Mesh::new();
        let (peer, me) = (m.peer, m.me);
        let end = now() + 3600;
        m.owner(Object::Never { who: tunlion_objects::Grantee::All, verb: ObjVerb::Shell, on: tunlion_objects::Target::Device(me) });
        m.owner(Object::Exception { device: me, subject: peer, verb: ObjVerb::Shell, until: Some(end) });
        assert_eq!(m.ask(&use_ask(Verb::Shell)), Verdict { allowed: true, reason: Reason::Exception, until: Some(end), ended: None, ended_on: None, rule: None });
    }

    #[test]
    fn a_forward_to_this_host_is_never_a_route() {
        // A route grant for everything, v4 and v6, and this host explicit-only:
        // a forward to the unspecified address, a v4-mapped loopback or this
        // host's own LAN address is a connect here (refused: nothing is
        // exposed), never a route.
        let mut m = Mesh::new();
        let (peer, me) = (m.peer, m.me);
        for (a, l) in [("0.0.0.0", 0), ("::", 0)] {
            m.owner(Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Device(peer),
                verb: GrantVerb::Route(tunlion_objects::Prefix::new(a.parse().unwrap(), l).unwrap()),
                target: Target::Device(me),
                until: None,
            }));
        }
        let own = OwnAddrs {
            addrs: vec!["192.168.1.9".parse().unwrap()],
            subnets: vec!["192.168.1.0/24".parse().unwrap()],
            known: true,
            relayed: Vec::new(),
        };
        let local = LocalState { last_heard: now(), explicit_only: Some(true), ..LocalState::default() };
        let decide = |host: &str| {
            let ask = crate::l2::forward::forward_ask(host, 22, &own).unwrap();
            (ask.clone(), decide_in_at(&m.store, &local, &me, &peer, &ask, now(), &own))
        };
        for host in ["0.0.0.0", "::", "::ffff:127.0.0.1", "127.0.0.1"] {
            let (ask, v) = decide(host);
            assert_eq!(ask, Ask::Connect(Service::Loopback(22)), "{host}");
            assert_eq!(v, Verdict::refused(Reason::Expose), "{host}");
        }
        let (ask, v) = decide("192.168.1.9");
        assert_eq!(ask, connect_ask(22));
        assert_eq!(v, Verdict::refused(Reason::Expose));
        // The grant itself works for what it names.
        let (ask, v) = decide("8.8.8.8");
        assert_eq!(ask, Ask::Route("8.8.8.8".parse().unwrap()));
        assert!(v.allowed && v.reason == Reason::Grant);
        // Asked as a Route directly, this host's addresses, the unspecified
        // addresses, the overlay and subnet broadcasts are still never routed.
        for a in ["0.0.0.0", "::", "192.168.1.9", "192.168.1.255", "198.18.0.5"] {
            let v = decide_in_at(&m.store, &local, &me, &peer, &Ask::Route(a.parse().unwrap()), now(), &own);
            assert!(!v.allowed, "{a}");
        }
        // With this host's addresses unknown, a Route ask is refused.
        let v = decide_in(&m.store, &local, &me, &peer, &Ask::Route("8.8.8.8".parse().unwrap()), now());
        assert!(!v.allowed);
    }

    #[test]
    fn a_key_is_bound_by_possession_or_a_verified_name_on_a_trusted_link() {
        // (proven, inferred, verified_name, trusted)
        assert!(bound(true, false, false, false), "possession proves it");
        assert!(bound(false, true, true, true), "the verified name's record on a trusted link");
        assert!(!bound(false, true, false, true), "trusted alone does not bind an inferred key");
        assert!(!bound(false, true, true, false), "an untrusted link does not bind it");
        assert!(!bound(false, false, true, true), "no binding at all");
    }

    /// A store whose lock is held elsewhere: an admission refuses within
    /// `DECISION_WAIT`, never waiting for the lock; a recheck of something
    /// already admitted gets no answer (`None`), so a live session is not
    /// ended by a lock held for a moment.
    #[test]
    fn a_busy_store_refuses_an_admission_fast_and_gives_a_recheck_no_answer() {
        let dir = std::env::temp_dir().join(format!("tl-busy-decide-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("access")).unwrap();
        std::fs::write(dir.join("access").join("active"), b"1").unwrap();
        let host = crate::shell_gate::link_fixture::StoreHost { dir: dir.clone(), me: [9; 32] };
        let cache = SharedAccessStore::new();
        let held = access_store::AccessLock::acquire(&dir.join("access").join("access.lock")).unwrap();
        let at = std::time::Instant::now();
        let v = decide_for(&host, &cache, Some([1; 32]), &use_ask(Verb::Shell));
        assert!(!v.allowed, "a busy store refuses an admission");
        assert!(at.elapsed() < access_store::DECISION_WAIT + std::time::Duration::from_secs(1), "{:?}", at.elapsed());
        assert_eq!(decide_for_recheck(&host, &cache, Some([1; 32]), &use_ask(Verb::Shell)), None, "a recheck gets no answer");
        drop(held);
        assert!(decide_for_recheck(&host, &cache, Some([1; 32]), &use_ask(Verb::Shell)).is_some(), "an answer once the lock is free");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On the daemon's loop an admission decides over the loop's facts and
    /// never waits for the store: a write holding the store's lock (the
    /// history record of an exec it admitted, a liveness stamp) does not make
    /// the next exec-open wait. It waited up to `DECISION_WAIT`, which was
    /// every outlier of a warm exec on a busy disk.
    #[tokio::test]
    async fn an_admission_on_the_loop_does_not_wait_for_the_store() {
        use super::test_store::TestMesh;
        const ME: [u8; 32] = [0x41; 32];
        const PEER: [u8; 32] = [0x42; 32];
        let m = TestMesh::new(ME, &[PEER]);
        m.grant(PEER, tunlion_objects::Verb::Shell);
        let host = crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME };
        let cache = SharedAccessStore::new();
        let facts = crate::recv::store::loop_facts::LoopFacts::new();
        facts.want_store(&m.dir);
        facts.refresh();
        let held = access_store::AccessLock::acquire(&m.dir.join("access").join("access.lock")).unwrap();
        let (v, took) = crate::recv::store::loop_facts::scope(facts.clone(), async {
            let at = std::time::Instant::now();
            let v = decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell));
            (v, at.elapsed())
        })
        .await;
        drop(held);
        assert!(v.allowed, "admitted over the loop's facts");
        assert!(took < std::time::Duration::from_millis(100), "the admission waited {took:?} for the store");
    }

    /// A write the daemon makes through its cache (an approval's grant,
    /// signed on the loop) is decided over by the next admission or approval.
    /// The loop's facts held the store as of their last refresh, so an
    /// approval just after another read no grant at all: approving 30m under a
    /// 1d end signed a new 30m grant instead of saying nothing changed.
    #[tokio::test]
    async fn a_write_through_the_cache_is_decided_over_at_once() {
        use super::test_store::TestMesh;
        const ME: [u8; 32] = [0x45; 32];
        const PEER: [u8; 32] = [0x46; 32];
        let m = TestMesh::new(ME, &[PEER]);
        let host = crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME };
        let cache = SharedAccessStore::new();
        let facts = crate::recv::store::loop_facts::LoopFacts::new();
        facts.serve_decisions(&m.dir);
        facts.refresh();
        let sk = m.phrase.signing_key();
        let grant = Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device(PEER),
            verb: GrantVerb::Use(ObjVerb::Shell),
            target: Target::Device(ME),
            until: None,
        });
        let signed = Signed::sign(grant, sk.public_key(), |b| sk.sign(b).to_vec());
        let (before, after) = crate::recv::store::loop_facts::scope(facts.clone(), async {
            let before = decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell)).allowed;
            cache
                .with_store_within(&m.dir, access_store::DECISION_WAIT, |ps| {
                    ps.insert_signed(&signed).map(|_| ()).map_err(|e| anyhow::anyhow!(e.to_string()))
                })
                .unwrap();
            (before, decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell)).allowed)
        })
        .await;
        assert!(!before, "no grant yet");
        assert!(after, "the grant written through the cache was not decided over");
    }

    /// While ANOTHER process holds the store's lock it may be writing a
    /// change (a revoke, a freeze) the daemon has not been told of yet: an
    /// admission then refuses at once rather than admit on the facts from
    /// before it. Fail closed, bounded, and it never waits for the lock. (The
    /// daemon's own writes hold the lock too, and do not stop admissions:
    /// `an_admission_on_the_loop_does_not_wait_for_the_store`.)
    #[cfg(unix)]
    #[tokio::test]
    async fn an_admission_while_another_process_holds_the_lock_refuses_at_once() {
        use super::test_store::TestMesh;
        use std::io::BufRead;
        const ME: [u8; 32] = [0x47; 32];
        const PEER: [u8; 32] = [0x48; 32];
        let m = TestMesh::new(ME, &[PEER]);
        m.grant(PEER, tunlion_objects::Verb::Shell);
        let host = crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME };
        let cache = SharedAccessStore::new();
        let facts = crate::recv::store::loop_facts::LoopFacts::new();
        facts.serve_decisions(&m.dir);
        facts.refresh();
        let lock = m.dir.join("access").join("access.lock");
        // One process holds the lock and is the one killed (flock(1) would
        // leave its command holding the inherited descriptor).
        let mut holder = crate::process::command("sh")
            .arg("-c")
            .arg("exec 9>\"$0\"; flock 9; echo held; exec sleep 60")
            .arg(&lock)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sh and flock(1)");
        let mut line = String::new();
        std::io::BufReader::new(holder.stdout.take().unwrap()).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "held");
        let (v, took) = crate::recv::store::loop_facts::scope(facts.clone(), async {
            let at = std::time::Instant::now();
            let v = decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell));
            (v, at.elapsed())
        })
        .await;
        let _ = holder.kill();
        let _ = holder.wait();
        assert!(!v.allowed, "admitted while another process held the store's lock");
        assert!(took < std::time::Duration::from_millis(500), "the refusal waited {took:?}");
        let v = crate::recv::store::loop_facts::scope(facts.clone(), async {
            decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell))
        })
        .await;
        assert!(v.allowed, "admitted again once the lock is free");
    }

    /// An admission made off the loop on the daemon (the exec-open and
    /// pty-open of a warm link are decided on their own tasks) decides over
    /// the same facts and does not wait for the store either. It waited up
    /// to `DECISION_WAIT` behind the history record of the exec before it.
    #[tokio::test]
    async fn an_admission_off_the_loop_on_the_daemon_does_not_wait_for_the_store() {
        use super::test_store::TestMesh;
        const ME: [u8; 32] = [0x43; 32];
        const PEER: [u8; 32] = [0x44; 32];
        let m = TestMesh::new(ME, &[PEER]);
        m.grant(PEER, tunlion_objects::Verb::Shell);
        let host = crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME };
        let cache = SharedAccessStore::new();
        let facts = crate::recv::store::loop_facts::LoopFacts::new();
        facts.serve_decisions(&m.dir);
        facts.refresh();
        let held = access_store::AccessLock::acquire(&m.dir.join("access").join("access.lock")).unwrap();
        let at = std::time::Instant::now();
        let v = tokio::task::spawn_blocking(move || decide_for(&host, &cache, Some(PEER), &use_ask(Verb::Shell)))
            .await
            .unwrap();
        let took = at.elapsed();
        drop(held);
        assert!(v.allowed, "admitted over the daemon's facts");
        assert!(took < std::time::Duration::from_millis(100), "the admission waited {took:?} for the store");
    }

    /// Time alone changes a standing only where an enrolment ends:
    /// `standings_until` says the earliest such end among the keys asked
    /// about, and at that moment the key is no longer in the mesh.
    #[test]
    fn standings_hold_until_the_earliest_enrolment_end() {
        use super::test_store::TestMesh;
        use crate::access_store::{standings_until, PersistentAccessStore, Standing};
        const ME: [u8; 32] = [0x45; 32];
        const FOREVER_M: [u8; 32] = [0x46; 32];
        const BOUNDED: [u8; 32] = [0x47; 32];
        const STRANGER: [u8; 32] = [0x48; 32];
        let m = TestMesh::new(ME, &[FOREVER_M]);
        let now = access_store::now_utc_secs();
        m.owner(tunlion_objects::Object::Enrol { device: BOUNDED, until: Some(now + 3600), name: None });
        let ps = PersistentAccessStore::open(&m.dir).unwrap();
        let keys = [ME, FOREVER_M, BOUNDED, STRANGER];
        let (at_now, until) = standings_until(ps.store(), Some(&ME), ps.local_state(), &keys, now);
        assert_eq!(at_now, vec![Standing::InMesh, Standing::InMesh, Standing::InMesh, Standing::Outside]);
        assert_eq!(until, Some(now + 3600), "the bounded enrolment's end");
        let (after, until) = standings_until(ps.store(), Some(&ME), ps.local_state(), &keys, now + 3600);
        assert_eq!(after[2], Standing::Outside, "lapsed at its end");
        assert_eq!(until, None, "nothing left that ends");
        let (unbounded, until) = standings_until(ps.store(), Some(&ME), ps.local_state(), &keys[..2], now);
        assert_eq!(unbounded, vec![Standing::InMesh, Standing::InMesh]);
        assert_eq!(until, None);
    }

    #[test]
    fn no_store_refuses() {
        // A host with no access store (NoHost has no config dir) refuses a
        // well-formed key.
        let host = crate::host::NoHost;
        let cache = SharedAccessStore::new();
        assert!(!decide_for(&host, &cache, Some([1; 32]), &use_ask(Verb::Files)).allowed);
    }
}

#[cfg(test)]
mod may_serve_shells_tests {
    use super::test_store::TestMesh;
    use super::may_serve_shells;
    use tunlion_objects::{BatchItem, Grant, GrantVerb, Grantee, Object, Target, Verb};

    const ME: [u8; 32] = [0x31; 32];
    const PEER: [u8; 32] = [0x32; 32];

    fn shell_grant() -> Object {
        Object::Grant(Grant { accounts: None,
            intro: None,
            from: Grantee::Device(PEER),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(ME),
            until: None,
        })
    }

    /// `pending confirm` records owner grants inside a batch; a shell grant
    /// there arms the ssh CA at `up` like a standalone one.
    #[test]
    fn a_shell_grant_inside_a_confirmed_batch_counts() {
        let mesh = TestMesh::new(ME, &[PEER]);
        assert!(!may_serve_shells(&mesh.dir, ME), "no shell grant yet");
        mesh.owner(Object::Batch { items: vec![BatchItem { queued_by: ME, object: shell_grant() }] });
        assert!(may_serve_shells(&mesh.dir, ME));
        assert!(!may_serve_shells(&mesh.dir, PEER), "a grant on ME names no other device");
    }

    #[test]
    fn a_standalone_shell_grant_counts() {
        let mesh = TestMesh::new(ME, &[PEER]);
        mesh.owner(shell_grant());
        assert!(may_serve_shells(&mesh.dir, ME));
    }
}

/// A device paired by code (a browser, or any outsider): the `Pair` and the
/// grants made under it decide, and a grant belongs to the introduction it
/// was made under.
#[cfg(test)]
mod introduction_tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{Grant, GrantVerb, Grantee, Object, Target, Verb as ObjVerb};

    struct Device {
        dir: std::path::PathBuf,
        kp: Ed25519KeyPair,
        me: DeviceKey,
    }

    fn keypair() -> (Ed25519KeyPair, DeviceKey) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    impl Device {
        /// A device in no mesh, with no access store yet.
        fn new() -> Device {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("tunlion-intro-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (kp, me) = keypair();
            Device { dir, kp, me }
        }
        fn sign(&self) -> impl Fn(&[u8]) -> Result<[u8; 64], String> + '_ {
            |m: &[u8]| Ok(self.kp.sign(m).as_ref().try_into().unwrap())
        }
        fn store(&self) -> PersistentAccessStore {
            PersistentAccessStore::open(&self.dir).unwrap()
        }
        fn introduce(&self, subject: DeviceKey, until: u64, verbs: &[Verb]) -> tunlion_objects::Hash {
            introduce_in(&mut self.store(), self.me, &self.sign(), subject, until, verbs).unwrap().0
        }
        /// A grant this device signs by hand (an older build, or a bug), made
        /// under `intro` with its own `until`.
        fn grant_under(&self, subject: DeviceKey, verb: ObjVerb, intro: Option<tunlion_objects::Hash>, until: Option<u64>) {
            let g = Object::Grant(Grant { accounts: None,
                from: Grantee::Device(subject),
                verb: GrantVerb::Use(verb),
                target: Target::Device(self.me),
                until,
                intro,
            });
            let signed = sign_device(g, self.me, &self.sign()).unwrap();
            self.store().insert_signed(&signed).unwrap();
        }
        fn ask(&self, subject: &DeviceKey, verb: Verb, at: u64) -> Verdict {
            let ps = self.store();
            decide_in(ps.store(), ps.local_state(), &self.me, subject, &use_ask(verb), at)
        }
    }

    fn now() -> u64 {
        access_store::now_utc_secs()
    }

    #[test]
    fn a_pairing_by_code_allows_what_it_granted_until_the_pair_ends() {
        let d = Device::new();
        let (_, browser) = keypair();
        let t = now();
        d.introduce(browser, t + 3600, &[Verb::Files, Verb::Shell]);
        let shell = d.ask(&browser, Verb::Shell, t);
        assert!(shell.allowed, "{shell:?}");
        assert_eq!(shell.until, Some(t + 3600), "the grant ends with its pair");
        assert!(d.ask(&browser, Verb::Files, t).allowed);
        assert_eq!(d.ask(&browser, Verb::Folders, t).reason, Reason::NoGrant, "only what was granted");
        let after = d.ask(&browser, Verb::Shell, t + 3601);
        assert!(!after.allowed, "the pair ended: {after:?}");
    }

    #[test]
    fn a_new_introduction_starts_with_nothing_and_revives_no_older_grant() {
        let d = Device::new();
        let (_, browser) = keypair();
        let t = now();
        let first = d.introduce(browser, t + 3600, &[Verb::Files]);
        // A shell grant made under the first pair that outlives it.
        d.grant_under(browser, ObjVerb::Shell, Some(first), None);
        assert!(d.ask(&browser, Verb::Shell, t).allowed);
        // The same key paired again, for files only, after the first pair ended.
        let later = t + 4000;
        d.introduce(browser, later + 3600, &[Verb::Files]);
        assert!(d.ask(&browser, Verb::Files, later).allowed, "the new pair's own grant");
        let shell = d.ask(&browser, Verb::Shell, later);
        assert!(!shell.allowed, "the old shell grant came back with the new pair: {shell:?}");
        // A grant made under no pair is not made under the new one either.
        d.grant_under(browser, ObjVerb::Folders, None, None);
        assert!(!d.ask(&browser, Verb::Folders, later).allowed, "an outsider's grant under no introduction");
    }

    #[test]
    fn pairing_a_live_key_again_keeps_only_the_new_grants() {
        let d = Device::new();
        let (_, browser) = keypair();
        let t = now();
        d.introduce(browser, t + 3600, &[Verb::Files, Verb::Shell]);
        assert!(d.ask(&browser, Verb::Shell, t).allowed);
        // Paired again an hour early, for files only, while the first lives.
        d.introduce(browser, t + 7200, &[Verb::Files]);
        let shell = d.ask(&browser, Verb::Shell, t);
        assert!(!shell.allowed, "the earlier pairing's shell outlived the new pairing: {shell:?}");
        let files = d.ask(&browser, Verb::Files, t);
        assert!(files.allowed && files.until == Some(t + 7200), "the new pairing's own grant: {files:?}");
    }

    #[test]
    fn an_approval_after_pairing_again_rests_on_the_new_pairing() {
        let d = Device::new();
        let (_, browser) = keypair();
        let t = now();
        d.introduce(browser, t + 30 * 86_400, &[Verb::Shell]);
        d.introduce(browser, t + 3600, &[Verb::Files]);
        grant_here_in(&mut d.store(), d.me, &d.sign(), browser, Verb::Folders, None, t).unwrap();
        let v = d.ask(&browser, Verb::Folders, t);
        assert!(v.allowed, "{v:?}");
        assert_eq!(v.until, Some(t + 3600), "not the older, longer pairing: {v:?}");
    }

    #[test]
    fn a_grant_to_an_outsider_with_no_live_pair_is_refused() {
        let d = Device::new();
        let (_, stranger) = keypair();
        let t = now();
        let err = grant_here_in(&mut d.store(), d.me, &d.sign(), stranger, Verb::Shell, None, t).unwrap_err();
        assert!(err.contains("pair"), "{err}");
        assert!(!d.ask(&stranger, Verb::Shell, t).allowed);
    }

    #[test]
    fn a_new_key_starts_with_nothing() {
        // Site data cleared: the browser makes a new key and pairs again.
        let d = Device::new();
        let (_, old) = keypair();
        let (_, new) = keypair();
        let t = now();
        d.introduce(old, t + 3600, &[Verb::Files, Verb::Shell]);
        assert_eq!(d.ask(&new, Verb::Shell, t).reason, Reason::NoChain, "never introduced");
        d.introduce(new, t + 3600, &[]);
        assert_eq!(d.ask(&new, Verb::Shell, t).reason, Reason::NoGrant, "a pair with no grant grants nothing");
        assert!(d.ask(&old, Verb::Shell, t).allowed, "the old key's own pair is its own");
    }

    #[test]
    fn a_grant_to_a_paired_device_is_made_under_its_pair() {
        let d = Device::new();
        let (_, browser) = keypair();
        let t = now();
        d.introduce(browser, t + 3600, &[]);
        grant_here_in(&mut d.store(), d.me, &d.sign(), browser, Verb::Folders, None, t).unwrap();
        let v = d.ask(&browser, Verb::Folders, t);
        assert!(v.allowed, "{v:?}");
        assert_eq!(v.until, Some(t + 3600), "an approval never outlives the pair it was made under");
        assert!(!d.ask(&browser, Verb::Folders, t + 3601).allowed);
        assert!(introduce_in(&mut d.store(), d.me, &d.sign(), d.me, t + 1, &[Verb::Shell]).is_err(), "no self pair");
    }

    /// Consent lifts a refusal for want of a grant, never this device's own
    /// `never files`, a freeze, or a daemon with nobody to ask.
    #[test]
    fn consent_lifts_a_missing_grant_and_nothing_the_person_switched_off() {
        use tunlion_access::Reason::*;
        for r in [NoGrant, NoChain, Outsider, FailClosed, Cascade] {
            assert_eq!(offer_after_refusal(r, false, true), Offer::OnConsent, "{r:?}");
        }
        for r in [Freeze, Never] {
            assert_eq!(offer_after_refusal(r, false, true), Offer::Decline, "{r:?}");
        }
        assert_eq!(offer_after_refusal(NoGrant, true, true), Offer::Decline, "a daemon asks nobody");
    }
}

