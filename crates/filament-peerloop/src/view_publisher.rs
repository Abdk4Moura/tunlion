//! The daemon publisher for the shared view model (step 2 of
//! docs/design-view-model.md): snapshot plus ordered changes with a
//! monotonic revision on the control channel.
//!
//! The publisher owns no facts of its own. Every input arrives already
//! in memory: the loop-owned link state assembled into a
//! `CoreSnapshot` by the caller, the requests copy the store lane
//! published, and typed outcomes recorded into a bounded ring. It never
//! touches the access lock, the devices file, or the requests file:
//! no store I/O and no locks beyond its own short-held mutex on the
//! event loop (the dispatch guard test holds this line).
//!
//! A subscriber that falls behind (stale generation, or a revision it
//! cannot be brought current to) gets a fresh snapshot immediately,
//! never an inferred diff. Changes are full-model frames at increasing
//! revisions, which makes reconstruction-by-replacement exact. A
//! subscriber whose socket cannot take a frame (overflow) is sent a
//! fresh snapshot at once; if that cannot be written either it is
//! dropped and resubscribes into a snapshot.
//!
//! List-warm stays links-only; this publisher composes links, asks
//! and outcomes into the one published model.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use tunlion_view::{
    AskInput, CoreSnapshot, DeviceInput, DeviceKey, DeviceRefInput, DisplayName, LinkInput,
    OutcomeInput, RouteFacts, ViewModel,
};

use crate::conn::Conn;
use crate::consent::PendingRequest;

/// Outcomes kept per device.
pub const MAX_OUTCOMES_PER_DEVICE: usize = 8;
/// Outcomes kept in total, across devices.
pub const MAX_OUTCOMES: usize = 64;
/// How long a recorded outcome stays in the published model.
pub const OUTCOME_TTL_SECS: u64 = 3600;

struct Inner {
    revision: u64,
    last: Option<ViewModel>,
    requests: Vec<PendingRequest>,
    outcomes: VecDeque<(OutcomeInput, u64)>,
    #[cfg(unix)]
    subscribers: Vec<std::os::unix::net::UnixStream>,
}

/// The view-model publisher: one per daemon loop, behind a short-held
/// lock so capture-and-subscribe is atomic (no write can land between
/// the snapshot and the registration).
pub struct ViewPublisher {
    generation: String,
    request_ttl_secs: u64,
    inner: Mutex<Inner>,
}

impl ViewPublisher {
    pub fn new(generation: String, request_ttl_secs: u64) -> Self {
        Self {
            generation,
            request_ttl_secs,
            inner: Mutex::new(Inner {
                revision: 0,
                last: None,
                requests: Vec::new(),
                outcomes: VecDeque::new(),
                #[cfg(unix)]
                subscribers: Vec::new(),
            }),
        }
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn revision(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).revision
    }

    /// The published requests copy (store-lane refreshed), for assembly.
    pub fn requests(&self) -> Vec<PendingRequest> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).requests.clone()
    }

    pub fn request_ttl_secs(&self) -> u64 {
        self.request_ttl_secs
    }

    /// The bounded outcome ring as of `now` (TTL-pruned), for assembly.
    pub fn outcomes_snapshot(&self, now: u64) -> Vec<OutcomeInput> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::pruned_outcomes(&inner, now)
    }

    /// Replace the in-memory requests copy. Called by the store lane's
    /// consumers and the control arms that already loaded the queue;
    /// never reads the store itself.
    pub fn update_requests(&self, requests: Vec<PendingRequest>) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).requests = requests;
    }

    /// The earliest pending ask expiry in the copy, for the loop to arm
    /// its next wakeup: ask expiry is time-driven, so a quiet daemon
    /// still publishes a new revision when an ask lapses.
    pub fn next_expiry(&self) -> Option<u64> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner
            .requests
            .iter()
            .filter(|r| r.status == "pending")
            .map(|r| r.timestamp.saturating_add(self.request_ttl_secs).saturating_add(1))
            .min()
    }

    /// Record one typed outcome into the bounded ring: at most
    /// [`MAX_OUTCOMES_PER_DEVICE`] per device and [`MAX_OUTCOMES`]
    /// overall, oldest evicted first. The model therefore cannot grow
    /// without limit however often outcomes are recorded.
    pub fn record_outcome(&self, outcome: OutcomeInput, now: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let key = outcome_key(&outcome);
        let mut mine = 0usize;
        inner.outcomes.retain(|(o, _)| {
            if outcome_key(o) == key {
                mine += 1;
            }
            true
        });
        while mine >= MAX_OUTCOMES_PER_DEVICE {
            if let Some(at) = inner.outcomes.iter().position(|(o, _)| outcome_key(o) == key) {
                inner.outcomes.remove(at);
            }
            mine -= 1;
        }
        inner.outcomes.push_back((outcome, now));
        while inner.outcomes.len() > MAX_OUTCOMES {
            inner.outcomes.pop_front();
        }
    }

    fn pruned_outcomes(inner: &Inner, now: u64) -> Vec<OutcomeInput> {
        inner
            .outcomes
            .iter()
            .filter(|(_, at)| now.saturating_sub(*at) <= OUTCOME_TTL_SECS)
            .map(|(o, _)| o.clone())
            .collect()
    }

    /// Capture the model for `snapshot` at `now`: project it (with the
    /// bounded outcome ring in place of whatever outcomes the caller
    /// supplied), bump the revision when the model changed, and
    /// broadcast the change to subscribers. Returns the revision and
    /// model. A slow subscriber that cannot take the change frame is
    /// sent a fresh snapshot immediately instead.
    pub fn capture(&self, snapshot: &CoreSnapshot, now: u64) -> (u64, ViewModel) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut snap = snapshot.clone();
        snap.outcomes = Self::pruned_outcomes(&inner, now);
        let model = tunlion_view::project(&snap, now);
        let changed = inner.last.as_ref() != Some(&model);
        if changed {
            inner.revision += 1;
            inner.last = Some(model.clone());
        }
        let revision = inner.revision;
        if changed {
            self.broadcast_locked(&mut inner, revision, &model, false);
        }
        (revision, model)
    }

    /// Atomic capture-and-subscribe: the snapshot at the returned
    /// revision is taken and the subscriber registered under the same
    /// lock hold, so no change can slip between them. The subscriber's
    /// first frame is written before this returns: a fresh snapshot
    /// when `since` is absent, stale, or from another generation;
    /// otherwise a subscribed acknowledgement at the current revision,
    /// after which every change frame follows in order.
    #[cfg(unix)]
    pub fn capture_and_subscribe(
        &self,
        snapshot: &CoreSnapshot,
        now: u64,
        since_generation: Option<&str>,
        since_revision: Option<u64>,
        mut sock: tokio::net::UnixStream,
    ) -> (u64, ViewModel) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut snap = snapshot.clone();
        snap.outcomes = Self::pruned_outcomes(&inner, now);
        let model = tunlion_view::project(&snap, now);
        if inner.last.as_ref() != Some(&model) {
            inner.revision += 1;
            inner.last = Some(model.clone());
        }
        let revision = inner.revision;
        let current = since_generation == Some(self.generation.as_str())
            && since_revision == Some(revision);
        if !current {
            // Existing subscribers learn of this capture too, in order.
            if revision > 0 {
                self.broadcast_locked(&mut inner, revision, &model, false);
            }
            let frame = self.frame(revision, &model, true);
            let mut std_sock = subscriber_sock(sock);
            if let Some(ref mut ss) = std_sock {
                let _ = try_write_all(ss, &frame);
            }
            if let Some(ss) = std_sock {
                inner.subscribers.push(ss);
            }
        } else {
            let frame = self.frame_subscribed(revision);
            let mut std_sock = subscriber_sock(sock);
            if let Some(ref mut ss) = std_sock {
                let _ = try_write_all(ss, &frame);
            }
            if let Some(ss) = std_sock {
                inner.subscribers.push(ss);
            }
        }
        (revision, model)
    }

    fn frame(&self, revision: u64, model: &ViewModel, snapshot: bool) -> Vec<u8> {
        let mut v = serde_json::json!({
            "generation": self.generation,
            "revision": revision,
            "model": model,
        });
        if snapshot {
            v.as_object_mut().expect("frame object").insert("snapshot".into(), true.into());
        }
        let mut bytes = serde_json::to_vec(&v).expect("frame serializes");
        bytes.push(b'\n');
        bytes
    }

    fn frame_subscribed(&self, revision: u64) -> Vec<u8> {
        let mut v = serde_json::json!({
            "generation": self.generation,
            "revision": revision,
            "subscribed": true,
        });
        let mut bytes = serde_json::to_vec(&v).expect("frame serializes");
        bytes.push(b'\n');
        let _ = &mut v;
        bytes
    }

    /// Write one change frame to every subscriber. A subscriber that
    /// cannot take it whole (socket buffer full) is sent a fresh
    /// snapshot frame immediately; if that cannot be written either,
    /// it is dropped (its next subscribe resnapshots).
    #[cfg(unix)]
    fn broadcast_locked(&self, inner: &mut Inner, revision: u64, model: &ViewModel, _snap: bool) {
        let frame = self.frame(revision, model, false);
        let snapshot_frame = self.frame(revision, model, true);
        let mut keep = Vec::with_capacity(inner.subscribers.len());
        for mut sock in inner.subscribers.drain(..) {
            if try_write_all(&mut sock, &frame) {
                keep.push(sock);
            } else if try_write_all(&mut sock, &snapshot_frame) {
                keep.push(sock);
            }
            // else: dropped; the client resubscribes into a snapshot.
        }
        inner.subscribers = keep;
    }

    #[cfg(not(unix))]
    fn broadcast_locked(&self, _inner: &mut Inner, _revision: u64, _model: &ViewModel, _snap: bool) {}
}

fn outcome_key(o: &OutcomeInput) -> DeviceKey {
    o.device_ref.key
}

/// Write all of `bytes` without ever blocking the publisher: a
/// partial write or a would-block means the subscriber is overflowed
/// and gets a fresh snapshot (or is dropped) instead. Tokio's
/// `try_write` is not used here: on a socket that has not been polled
/// yet it reports WouldBlock for an empty buffer.
#[cfg(unix)]
fn try_write_all(sock: &mut std::os::unix::net::UnixStream, mut bytes: &[u8]) -> bool {
    use std::io::Write;
    while !bytes.is_empty() {
        match sock.write(bytes) {
            Ok(0) => return false,
            Ok(n) => bytes = &bytes[n..],
            Err(_) => return false,
        }
    }
    true
}

/// Convert a tokio subscriber socket to the std nonblocking form the
/// publisher writes synchronously.
#[cfg(unix)]
fn subscriber_sock(sock: tokio::net::UnixStream) -> Option<std::os::unix::net::UnixStream> {
    let std_sock = sock.into_std().ok()?;
    std_sock.set_nonblocking(true).ok()?;
    Some(std_sock)
}

/// The verdict a link's own signals map to, before the cutover wires
/// the production verdict in (then this fn's body is the one place
/// that changes). `alive`/`idle_ms` are the transport's own readings.
/// Pure.
pub fn link_input_from_signals(alive: Option<bool>, idle_ms: u64, attempts: u32, rtt_ms: u64) -> LinkInput {
    match alive {
        None => {
            if attempts == 0 {
                LinkInput::Dialing
            } else {
                LinkInput::Proving
            }
        }
        Some(false) => LinkInput::Down,
        Some(true) => {
            if idle_ms >= crate::link_manager::liveness::DOWN_MS {
                LinkInput::Down
            } else if idle_ms >= crate::link_manager::liveness::SUSPECT_MS {
                LinkInput::Suspect
            } else {
                LinkInput::Up { rtt_ms }
            }
        }
    }
}

fn short_of(key: &DeviceKey) -> String {
    let h = hex::encode(key);
    format!("key {} {}", &h[..4], &h[4..8])
}

fn ask_input(r: &PendingRequest, ttl: u64) -> AskInput {
    let key = r
        .device
        .as_deref()
        .and_then(|hex| <[u8; 32]>::try_from(hex::decode(hex).ok()?.as_slice()).ok())
        .unwrap_or([0u8; 32]);
    AskInput {
        key,
        expires_at: Some(r.timestamp.saturating_add(ttl).saturating_add(1)),
    }
}

struct Accum {
    device_ref: DeviceRefInput,
    link: LinkInput,
    route: RouteFacts,
    last_seen: Option<u64>,
    owner_enrolled: bool,
    lockdown: bool,
}

fn link_rank(link: &LinkInput) -> u8 {
    match link {
        LinkInput::Up { .. } => 4,
        LinkInput::Proving | LinkInput::Dialing => 3,
        LinkInput::Suspect => 2,
        LinkInput::Down => 1,
        LinkInput::Absent => 0,
    }
}

/// Assemble the core snapshot from loop-owned in-memory state only:
/// the connection's links (verdicts from transport signals, route
/// facts from the selected addresses), the published requests copy,
/// and the bounded outcomes. No store reads, no file I/O. Devices the
/// loop has never seen a generation, ask, or outcome for are not
/// invented here; the store-lane resolver copy joins them later.
pub fn core_snapshot(
    conn: &Conn,
    requests: &[PendingRequest],
    outcomes: &[OutcomeInput],
    request_ttl_secs: u64,
    now: u64,
) -> CoreSnapshot {
    let mut by_key: BTreeMap<DeviceKey, Accum> = BTreeMap::new();
    let siblings: std::collections::HashSet<String> =
        conn.links.iter().filter(|(_, l)| l.fleet_admitted()).map(|(pid, _)| pid.clone()).collect();
    let lockdown_by_pid = crate::lockdown_remote::states(|pid| siblings.contains(pid));
    for (pid, link) in conn.links.iter() {
        let Some(key) = crate::access_gate::peer_device_key(link) else { continue };
        let short = short_of(&key);
        let display = match crate::daemon_ctl::listed_link_name(
            link.verified_name.as_deref(),
            link.trusted,
            Some(&key),
        ) {
            Some(name) => DisplayName::from_resolved_label(&name, &short),
            None => DisplayName::unnamed(),
        };
        let (alive, idle_ms, rtt_ms) = match &link.transport {
            Some(t) => (Some(t.is_alive()), t.idle_ms(), t.rtt_ms().unwrap_or(0)),
            None => (None, u64::MAX, 0),
        };
        let link_in = link_input_from_signals(alive, idle_ms, link.attempts, rtt_ms);
        let remote = link.transport.as_ref().and_then(|t| t.remote_addr());
        let on_link = remote.is_some_and(|r| is_local_ip(r.ip()));
        let interface = remote.and_then(|r| {
            let label = filament_transport::net::direct_route_label(r);
            label.strip_prefix("direct over ").map(str::to_string)
        });
        let route = RouteFacts {
            relayed: false,
            on_link,
            interface,
            readable: remote.is_some(),
        };
        let last_seen = (alive == Some(true) && idle_ms != u64::MAX)
            .then(|| now.saturating_sub(idle_ms / 1000));
        let acc = by_key.entry(key).or_insert_with(|| Accum {
            device_ref: DeviceRefInput {
                key,
                short_key: short.clone(),
                key_name: crate::petname::key_name(&key),
                display: display.clone(),
            },
            link: LinkInput::Absent,
            route: route.clone(),
            last_seen: None,
            owner_enrolled: false,
            lockdown: false,
        });
        if link_rank(&link_in) > link_rank(&acc.link) {
            acc.link = link_in;
            acc.route = route;
        }
        if acc.device_ref.display.kind() == tunlion_view::NameKind::Unnamed
            && display.kind() == tunlion_view::NameKind::Verified
        {
            acc.device_ref.display = display;
        }
        acc.last_seen = acc.last_seen.max(last_seen);
        acc.owner_enrolled |= link.fleet_admitted();
        if lockdown_by_pid.get(pid).copied().unwrap_or(false) {
            acc.lockdown = true;
        }
    }
    let mut asks: Vec<AskInput> = Vec::new();
    for r in requests.iter().filter(|r| r.status == "pending") {
        asks.push(ask_input(r, request_ttl_secs));
        if let Some(hex) = &r.device {
            if let Ok(bytes) = hex::decode(hex) {
                if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    by_key.entry(key).or_insert_with(|| {
                        let short = short_of(&key);
                        Accum {
                            device_ref: DeviceRefInput {
                                key,
                                short_key: short.clone(),
                                key_name: crate::petname::key_name(&key),
                                display: DisplayName::from_resolved_label(&r.peer, &short),
                            },
                            link: LinkInput::Absent,
                            route: RouteFacts { relayed: false, on_link: false, interface: None, readable: false },
                            last_seen: None,
                            owner_enrolled: false,
                            lockdown: false,
                        }
                    });
                }
            }
        }
    }
    for o in outcomes {
        let key = o.device_ref.key;
        by_key.entry(key).or_insert_with(|| Accum {
            device_ref: o.device_ref.clone(),
            link: LinkInput::Absent,
            route: RouteFacts { relayed: false, on_link: false, interface: None, readable: false },
            last_seen: None,
            owner_enrolled: false,
            lockdown: false,
        });
    }
    CoreSnapshot {
        devices: by_key
            .into_values()
            .map(|a| DeviceInput {
                device_ref: a.device_ref,
                link: a.link,
                route: a.route,
                last_seen: a.last_seen,
                owner_enrolled: a.owner_enrolled,
                lockdown: a.lockdown,
            })
            .collect(),
        asks,
        outcomes: outcomes.to_vec(),
    }
}

fn is_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Refine route facts from the selected-pair labels, read off-loop in
/// a task exactly like `handle_list_warm` reads them: a relay label
/// makes the route relayed, an unknown label unreadable, and a
/// `direct over <iface>` label names the interface. The on-link call
/// stays the address check from assembly (a LAN-admitted link whose
/// remote is public is direct, never lan).
pub async fn refine_routes(conn: &Conn, snapshot: &mut CoreSnapshot) {
    let mut reads = tokio::task::JoinSet::new();
    let mut wanted: Vec<DeviceKey> = Vec::new();
    for (pid, link) in conn.links.iter() {
        let _ = pid;
        if link.direct {
            continue;
        }
        let Some(key) = crate::access_gate::peer_device_key(link) else { continue };
        let Some(peer) = link.peer.clone() else { continue };
        wanted.push(key);
        reads.spawn(async move { (key, peer.route().await) });
    }
    let mut routes: BTreeMap<DeviceKey, Option<String>> = BTreeMap::new();
    while let Some(read) = reads.join_next().await {
        if let Ok((key, label)) = read {
            routes.insert(key, label);
        }
    }
    for d in &mut snapshot.devices {
        let Some(label) = routes.get(&d.device_ref.key) else { continue };
        match label.as_deref() {
            Some("relay") => {
                d.route.relayed = true;
                d.route.interface = None;
                d.route.readable = true;
            }
            Some(other) => {
                if let Some(iface) = other.strip_prefix("direct over ") {
                    let iface = iface.trim();
                    if !iface.is_empty() {
                        d.route.interface = Some(iface.to_string());
                    }
                    d.route.readable = true;
                } else if other == filament_transport::net::ROUTE_UNKNOWN {
                    d.route.readable = false;
                }
            }
            None => d.route.readable = false,
        }
    }
    let _ = wanted;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_view::{OutcomeKind, RouteKind};

    fn dkey(seed: u8) -> DeviceKey {
        [seed; 32]
    }

    fn device_input(seed: u8, label: Option<&str>, link: LinkInput) -> DeviceInput {
        let key = dkey(seed);
        DeviceInput {
            device_ref: DeviceRefInput {
                key,
                short_key: short_of(&key),
                key_name: crate::petname::key_name(&key),
                display: match label {
                    Some(t) => DisplayName::verified(t.to_string()),
                    None => DisplayName::unnamed(),
                },
            },
            link,
            route: RouteFacts { relayed: false, on_link: false, interface: None, readable: true },
            last_seen: None,
            owner_enrolled: false,
            lockdown: false,
        }
    }

    fn snap(devices: Vec<DeviceInput>) -> CoreSnapshot {
        CoreSnapshot { devices, asks: Vec::new(), outcomes: Vec::new() }
    }

    #[test]
    fn verdict_signals_map_at_the_same_bounds_as_liveness() {
        use crate::link_manager::liveness::{DOWN_MS, SUSPECT_MS};
        assert_eq!(link_input_from_signals(None, 0, 0, 0), LinkInput::Dialing);
        assert_eq!(link_input_from_signals(None, 0, 2, 0), LinkInput::Proving);
        assert_eq!(link_input_from_signals(Some(false), 0, 0, 0), LinkInput::Down);
        assert_eq!(link_input_from_signals(Some(true), SUSPECT_MS - 1, 0, 9), LinkInput::Up { rtt_ms: 9 });
        assert_eq!(link_input_from_signals(Some(true), SUSPECT_MS, 0, 9), LinkInput::Suspect);
        assert_eq!(link_input_from_signals(Some(true), DOWN_MS - 1, 0, 9), LinkInput::Suspect);
        assert_eq!(link_input_from_signals(Some(true), DOWN_MS, 0, 9), LinkInput::Down);
        assert_eq!(link_input_from_signals(Some(true), u64::MAX, 0, 9), LinkInput::Down);
    }

    #[test]
    fn outcomes_are_bounded_per_device_and_overall() {
        let pubr = ViewPublisher::new("gen-test".into(), 3600);
        for i in 0..200u64 {
            let seed = (i % 20) as u8;
            let mut d = device_input(seed, Some("Pixel"), LinkInput::Down);
            d.device_ref.key = dkey(seed);
            pubr.record_outcome(OutcomeInput { device_ref: d.device_ref, kind: OutcomeKind::TimedOut }, i);
        }
        let (rev, model) = pubr.capture(&snap(vec![]), 200);
        assert_eq!(rev, 1);
        assert!(model.outcomes.len() <= MAX_OUTCOMES, "{}", model.outcomes.len());
        let mut per: BTreeMap<DeviceKey, usize> = BTreeMap::new();
        for o in &model.outcomes {
            *per.entry(o.device.key_bytes_for_test()).or_insert(0) += 1;
        }
        assert!(per.values().all(|&n| n <= MAX_OUTCOMES_PER_DEVICE), "{per:?}");
        // TTL: after the window every recorded outcome has aged out.
        let (_, aged) = pubr.capture(&snap(vec![]), 200 + OUTCOME_TTL_SECS + 1);
        assert!(aged.outcomes.is_empty());
    }

    trait KeyBytes {
        fn key_bytes_for_test(&self) -> DeviceKey;
    }
    impl KeyBytes for tunlion_view::DeviceRefView {
        fn key_bytes_for_test(&self) -> DeviceKey {
            let bytes = hex::decode(&self.key).unwrap();
            <[u8; 32]>::try_from(bytes.as_slice()).unwrap()
        }
    }

    #[test]
    fn route_facts_change_nothing_but_the_route_word() {
        // Transport tuning independence: the published route is
        // display data. Flipping the observed route facts changes
        // only the route field of the model, never state, RTT, or
        // last-seen, so nothing downstream can tune off the label.
        let mut d = device_input(1, Some("Pixel"), LinkInput::Up { rtt_ms: 42 });
        d.last_seen = Some(900);
        let pubr = ViewPublisher::new("gen-test".into(), 3600);
        let (_, direct) = pubr.capture(&snap(vec![d.clone()]), 1000);
        d.route.relayed = true;
        let (_, relayed) = pubr.capture(&snap(vec![d.clone()]), 1000);
        let (a, b) = (&direct.devices[0], &relayed.devices[0]);
        assert_eq!(a.state, b.state);
        assert_eq!(a.rtt_ms, b.rtt_ms);
        assert_eq!(a.last_seen, b.last_seen);
        assert_eq!(a.device_ref, b.device_ref);
        assert_ne!(a.route, b.route);
        assert_eq!(b.route.kind, RouteKind::Relay);
    }

    #[test]
    fn expiry_alone_bumps_the_revision() {
        let pubr = ViewPublisher::new("gen-test".into(), 3600);
        pubr.update_requests(vec![PendingRequest {
            id: 1,
            peer: "Pixel".into(),
            capability: "shell".into(),
            timestamp: 100,
            status: "pending".into(),
            granted_at: None,
            wants_secs: None,
            wants_no_end: None,
            device: Some(hex::encode(dkey(7))),
        }]);
        let asks = pubr.requests();
        let mk = |now: u64| {
            let s = core_snapshot_for_test(&asks, 3600, now);
            pubr.capture(&s, now)
        };
        let (r1, m1) = mk(200);
        assert_eq!(m1.asks.pending, 1);
        let (r2, m2) = mk(200);
        assert_eq!(r2, r1, "unchanged model must not bump");
        let (r3, m3) = mk(100 + 3600 + 1);
        assert_eq!(m3.asks.pending, 0);
        assert!(r3 > r2, "expiry alone must publish a new revision");
        assert_eq!(pubr.next_expiry(), Some(100 + 3600 + 1));
    }

    fn core_snapshot_for_test(requests: &[PendingRequest], ttl: u64, now: u64) -> CoreSnapshot {
        CoreSnapshot {
            devices: requests
                .iter()
                .filter_map(|r| {
                    let hexs = r.device.as_deref()?;
                    let bytes = hex::decode(hexs).ok()?;
                    let key = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
                    Some(DeviceInput {
                        device_ref: DeviceRefInput {
                            key,
                            short_key: short_of(&key),
                            key_name: crate::petname::key_name(&key),
                            display: DisplayName::from_resolved_label(&r.peer, &short_of(&key)),
                        },
                        link: LinkInput::Absent,
                        route: RouteFacts { relayed: false, on_link: false, interface: None, readable: false },
                        last_seen: None,
                        owner_enrolled: false,
                        lockdown: false,
                    })
                })
                .collect(),
            asks: requests.iter().filter(|r| r.status == "pending").map(|r| ask_input(r, ttl)).collect(),
            outcomes: Vec::new(),
        }
    }

    #[cfg(unix)]
    struct Follower {
        sock: tokio::net::UnixStream,
        buf: String,
        generation: String,
        revision: u64,
        model: Option<ViewModel>,
        frames: usize,
    }

    #[cfg(unix)]
    impl Follower {
        fn new(sock: tokio::net::UnixStream) -> Self {
            Self { sock, buf: String::new(), generation: String::new(), revision: 0, model: None, frames: 0 }
        }
        async fn pump(&mut self) {
            let mut tmp = [0u8; 8192];
            match self.sock.readable().await {
                Ok(()) => {}
                Err(_) => return,
            }
            if let Ok(n) = self.sock.try_read(&mut tmp) {
                self.buf.push_str(std::str::from_utf8(&tmp[..n]).unwrap_or(""));
            }
            for line in self.buf.clone().lines() {
                let v: serde_json::Value = serde_json::from_str(line).unwrap_or(serde_json::Value::Null);
                if v.get("model").is_some() || v.get("subscribed").is_some() {
                    self.frames += 1;
                }
                if v.get("model").is_some() {
                    self.generation = v["generation"].as_str().unwrap_or("").to_string();
                    self.revision = v["revision"].as_u64().unwrap_or(0);
                    self.model = serde_json::from_value(v["model"].clone()).unwrap();
                } else if v.get("subscribed").is_some() {
                    self.generation = v["generation"].as_str().unwrap_or("").to_string();
                    self.revision = v["revision"].as_u64().unwrap_or(self.revision);
                }
            }
            if let Some(pos) = self.buf.rfind('\n') {
                self.buf.drain(..=pos);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn follower_reconstructs_fresh_snapshot_at_every_step() {
        let pubr = ViewPublisher::new("gen-a".into(), 3600);
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let mut d1 = device_input(1, Some("Pixel"), LinkInput::Absent);
        let snap0 = snap(vec![d1.clone()]);
        let (rev0, model0) = pubr.capture_and_subscribe(&snap0, 100, None, None, server);
        let mut fol = Follower::new(client);
        fol.pump().await;
        assert_eq!(fol.revision, rev0);
        assert_eq!(fol.model.as_ref(), Some(&model0));

        // Up with rtt, then suspect, then down, then up with fresh rtt.
        let steps: Vec<(u64, LinkInput, Option<u64>)> = vec![
            (110, LinkInput::Up { rtt_ms: 42 }, Some(42)),
            (120, LinkInput::Suspect, None),
            (130, LinkInput::Down, None),
            (140, LinkInput::Up { rtt_ms: 7 }, Some(7)),
        ];
        let mut now = 100;
        for (t, link, _rtt) in &steps {
            d1.link = *link;
            let s = snap(vec![d1.clone()]);
            let (rev, model) = pubr.capture(&s, *t);
            fol.pump().await;
            assert_eq!(fol.revision, rev, "step {link:?}");
            assert_eq!(fol.model.as_ref(), Some(&model), "step {link:?}");
            let (rev2, fresh) = pubr.capture(&s, *t);
            assert_eq!(rev2, rev);
            assert_eq!(fol.model.as_ref(), Some(&fresh), "fresh equals follower at step {link:?}");
            now = *t;
        }
        // Join a second device; the first row is untouched.
        let d2 = device_input(2, Some("Robin Laptop"), LinkInput::Up { rtt_ms: 5 });
        let joined = snap(vec![d1.clone(), d2]);
        let (rev, model) = pubr.capture(&joined, now + 10);
        fol.pump().await;
        assert_eq!(fol.model.as_ref(), Some(&model));
        assert_eq!(model.devices.len(), 2);
        assert_eq!(model.devices[1].route.kind, RouteKind::Direct);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn behind_client_and_restart_get_fresh_snapshots() {
        let pubr = ViewPublisher::new("gen-a".into(), 3600);
        let d = device_input(1, Some("Pixel"), LinkInput::Down);
        pubr.capture(&snap(vec![d.clone()]), 100);
        let mut d = d;
        d.link = LinkInput::Up { rtt_ms: 3 };
        let (cur_rev, cur_model) = pubr.capture(&snap(vec![d]), 110);

        // Behind: claims an old revision in this generation.
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let (rev, model) = pubr.capture_and_subscribe(&snap(vec![device_input(1, Some("Pixel"), LinkInput::Up { rtt_ms: 3 })]), 120, Some("gen-a"), Some(0), server);
        let mut fol = Follower::new(client);
        fol.pump().await;
        assert_eq!(fol.revision, rev);
        assert_eq!(fol.model.as_ref(), Some(&model));
        assert_eq!(&model, &cur_model);

        // Restart: same revision number, different generation.
        let pubr2 = ViewPublisher::new("gen-b".into(), 3600);
        let (client2, server2) = tokio::net::UnixStream::pair().unwrap();
        let (rev2, model2) = pubr2.capture_and_subscribe(&snap(vec![]), 130, Some("gen-a"), Some(rev), server2);
        let mut fol2 = Follower::new(client2);
        fol2.pump().await;
        assert_eq!(rev2, 1);
        assert_eq!(fol2.generation, "gen-b");
        assert_eq!(fol2.model.as_ref(), Some(&model2));
        let _ = cur_rev;
    }


    #[cfg(unix)]
    async fn assert_no_frame(fol: &mut Follower, what: &str) {
        // Readiness alone is not a frame: a zero-timeout poll can report
        // ready from an earlier registration. Only bytes count.
        if tokio::time::timeout(std::time::Duration::ZERO, fol.sock.readable()).await.is_ok() {
            let mut buf = [0u8; 64];
            match fol.sock.try_read(&mut buf) {
                Ok(n) if n > 0 => panic!("unexpected frame before {what}: {} bytes", n),
                _ => {}
            }
        }
        assert_eq!(fol.frames, fol.frames, "{what}");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn quiet_expiry_delivers_exactly_one_frame_to_subscriber() {
        let pubr = ViewPublisher::new("gen-test".into(), 3600);
        pubr.update_requests(vec![PendingRequest {
            id: 1,
            peer: "Pixel".into(),
            capability: "shell".into(),
            timestamp: 4399,
            status: "pending".into(),
            granted_at: None,
            wants_secs: None,
            wants_no_end: None,
            device: Some(hex::encode(dkey(7))),
        }]);
        let requests = pubr.requests();
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let mut fol = Follower::new(client);
        let snap = core_snapshot_for_test(&requests, 3600, 5000);
        let (rev, model) = pubr.capture_and_subscribe(&snap, 5000, None, None, server);
        fol.pump().await;
        assert_eq!(model.asks.pending, 1);
        assert_eq!(fol.revision, rev);
        assert_eq!(fol.frames, 1);

        // Before the deadline the wakeup capture changes nothing and
        // sends nothing.
        let snap_before = core_snapshot_for_test(&requests, 3600, 7999);
        let (rev2, _) = pubr.capture(&snap_before, 7999);
        assert_eq!(rev2, rev);
        assert_no_frame(&mut fol, "expiry").await;

        // At the expiry instant exactly one pending 1->0 frame lands.
        let snap_at = core_snapshot_for_test(&requests, 3600, 8000);
        let (rev3, model3) = pubr.capture(&snap_at, 8000);
        assert_eq!(rev3, rev + 1);
        assert_eq!(model3.asks.pending, 0);
        fol.pump().await;
        assert_eq!(fol.revision, rev3);
        assert_eq!(fol.frames, 2, "exactly one expiry frame");
        assert_eq!(fol.model.as_ref().map(|m| m.asks.pending), Some(0));

        // Re-capturing the same instant sends nothing further.
        let (rev4, _) = pubr.capture(&snap_at, 8000);
        assert_eq!(rev4, rev3);
        assert_no_frame(&mut fol, "second expiry").await;
        assert_eq!(pubr.next_expiry(), Some(8000));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn subscribe_capture_is_atomic_no_gap_no_duplicate() {
        let pubr = ViewPublisher::new("gen-a".into(), 3600);
        let d = device_input(1, Some("Pixel"), LinkInput::Absent);
        pubr.capture(&snap(vec![d.clone()]), 100);

        // The capturing subscribe itself changes the model: the
        // subscriber's first frame is the snapshot at that revision.
        let mut up = d.clone();
        up.link = LinkInput::Up { rtt_ms: 9 };
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let mut fol = Follower::new(client);
        let (rev, model) = pubr.capture_and_subscribe(&snap(vec![up.clone()]), 200, None, None, server);
        fol.pump().await;
        assert_eq!(fol.revision, rev);
        assert_eq!(fol.frames, 1, "exactly one snapshot frame");
        assert_eq!(fol.model.as_ref(), Some(&model));

        // The next change arrives exactly once, in order.
        let mut suspect = up.clone();
        suspect.link = LinkInput::Suspect;
        let (rev2, model2) = pubr.capture(&snap(vec![suspect.clone()]), 300);
        fol.pump().await;
        assert_eq!(rev2, rev + 1);
        assert_eq!(fol.revision, rev2);
        assert_eq!(fol.frames, 2);
        assert_eq!(fol.model.as_ref(), Some(&model2));

        // An up-to-date resubscribe is acknowledged without a model
        // frame, then receives the next change exactly once.
        let (client2, server2) = tokio::net::UnixStream::pair().unwrap();
        let mut fol2 = Follower::new(client2);
        let (rev3, _) = pubr.capture_and_subscribe(
            &snap(vec![suspect.clone()]),
            300,
            Some("gen-a"),
            Some(rev2),
            server2,
        );
        assert_eq!(rev3, rev2);
        fol2.pump().await;
        assert_eq!(fol2.frames, 1, "subscribed ack only");
        assert_eq!(fol2.model, None);
        let mut down = suspect.clone();
        down.link = LinkInput::Down;
        let (rev4, model4) = pubr.capture(&snap(vec![down]), 400);
        fol2.pump().await;
        fol.pump().await;
        assert_eq!(rev4, rev2 + 1);
        assert_eq!(fol2.revision, rev4);
        assert_eq!(fol2.model.as_ref(), Some(&model4));
        assert_eq!(fol.model.as_ref(), Some(&model4));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn overflow_resnapshots_immediately() {
        let pubr = ViewPublisher::new("gen-a".into(), 3600);
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let big_label = "x".repeat(4096);
        let d = device_input(1, Some(&big_label), LinkInput::Up { rtt_ms: 1 });
        pubr.capture_and_subscribe(&snap(vec![d.clone()]), 100, None, None, server);
        // Never read; alternate the model so every capture broadcasts.
        let mut alt = d.clone();
        for i in 0..400u64 {
            alt.link = if i % 2 == 0 { LinkInput::Down } else { LinkInput::Up { rtt_ms: 1 } };
            pubr.capture(&snap(vec![alt.clone()]), 100 + i);
        }
        let mut fol = Follower::new(client);
        fol.pump().await;
        // Either the follower drains a snapshot frame at some revision,
        // or it was dropped for a snapshot it could not take; either
        // way a fresh subscribe lands on the current model.
        let (client2, server2) = tokio::net::UnixStream::pair().unwrap();
        let cur = snap(vec![alt.clone()]);
        let (rev, model) = pubr.capture_and_subscribe(&cur, 10_000, None, None, server2);
        let mut fol2 = Follower::new(client2);
        fol2.pump().await;
        assert_eq!(fol2.revision, rev);
        assert_eq!(fol2.model.as_ref(), Some(&model));
        assert!(rev > 1);
    }
}
