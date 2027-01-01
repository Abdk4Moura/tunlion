//! Settle-then-evaluate: shell-class opens parked while their link's
//! possession proof is in flight, the sweep that re-drives or expires them,
//! and the deny rules that decide whether a hold is allowed at all.

use super::*;

/// A shell-class open parked while its link's possession proof is in flight
/// (settle-then-evaluate). The link is identified by pid AND the device key
/// known at park time: only a proof for the same identity on the same link
/// releases it, so a re-keyed peer or another link's proof denies instead.
/// Re-drive calls the same handler the live path uses, which re-gathers
/// everything fresh -- a revoke during the hold therefore denies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkKind {
    Exec,
    Pty,
    SshSign,
    Forward,
    /// A `sync-open`: transfer-class, so the durable-deny check below reads
    /// the transfer capability, not shell.
    Sync,
    /// A `mount-open`: the folders verb.
    Mount,
}

impl ParkKind {
}

#[derive(Clone, Debug)]
pub struct ParkedOpen {
    pub pid: String,
    pub device_pub: [u8; 32],
    /// Link generation at park time (Conn::next_gen, bumped on every
    /// reconnect/repair). Release requires equality: a proof on a later
    /// link, or a binding carried over across a transport swap, denies
    /// instead of releasing into a stale transport.
    pub generation: u32,
    pub kind: ParkKind,
    pub v: Value,
    pub sid: u32,
    pub deadline: Instant,
    pub settle_ms: u64,
}

/// Pure budget check, unit-tested: at most 2 parked opens per link and 32
/// per daemon, so parking can never become a DoS surface. Counts CURRENTLY
/// parked opens.
pub fn park_budget_ok(per_link: usize, total: usize) -> bool {
    per_link < 2 && total < 32
}

/// What the settle sweep does with one parked open, as a PURE decision over
/// the live link state -- so every arm (fire, and the three ways a hold goes
/// stale) is unit-testable without a Conn or a clock.
pub(crate) enum SweepArm {
    /// Still waiting, deadline not reached.
    Keep,
    /// Same link generation, same device key, now Proven: re-drive.
    Fire,
    /// A different device key on the link: the peer re-keyed.
    IdentityChanged,
    /// Same key, newer link generation: the transport was swapped.
    Replaced,
    /// No link at all.
    Dropped,
    /// The settle bound passed.
    Expired,
}

pub fn sweep_arm(
    device_pub: [u8; 32],
    generation: u32,
    live: Option<(bool, Option<[u8; 32]>, u32)>,
    now: Instant,
    deadline: Instant,
) -> SweepArm {
    match live {
        Some((true, Some(pub_), link_gen))
            if pub_ == device_pub && link_gen == generation =>
        {
            SweepArm::Fire
        }
        Some((_, Some(pub_), _)) if pub_ != device_pub => SweepArm::IdentityChanged,
        Some((_, _, link_gen)) if link_gen != generation => SweepArm::Replaced,
        None => SweepArm::Dropped,
        _ if now >= deadline => SweepArm::Expired,
        _ => SweepArm::Keep,
    }
}

/// A possession challenge's hold is over at its deadline.
pub fn hold_expired(deadline: Instant, now: Instant) -> bool {
    now >= deadline
}

/// The settle timeout reason, shared by the expiry deny and the client.
pub fn settle_timeout_reason(ms: u64) -> String {
    format!("identity not proven within {ms} ms; retry")
}

/// Refusal send for unsettled opens (park-time fast denies and sweep
/// expiry): always an l2-close carrying the specific reason, so the
/// initiator can retry cheaply instead of timing out.
pub(super) async fn deny_unsettled(
    t: &Arc<dyn filament_transport::net::Transport>,
    sid: u32,
    kind: ParkKind,
    reason: &str,
    log: &dyn LogSink,
) {
    log.say(&format!("l2: {kind:?} unsettled open denied: {reason}"));
    let _ = t
        .send_control(&serde_json::json!({ "type": "l2-close", "sid": sid, "err": reason }))
        .await;
}

/// The decline for an offer the gate refused, as a TYPED refusal carrying the
/// reason (access expired, device revoked, outside the ceiling), so the sender
/// prints why ("access expired at ...") instead of a bare "declined" that
/// reads as a person saying no. A person's plain no is `decline_msg`. Pure.
pub fn refused_decline_msg(id: &str, refusal: &crate::refusal::Refusal) -> Value {
    let mut m = protocol::refuse_msg(id, refusal.code.as_wire(), &refusal.reason);
    refusal.annotate(&mut m);
    m
}

/// May a parked open's re-drive overturn this deny once the peer proves its
/// key? Only when the engine refused because it could name no device for the
/// link (`Reason::NoChain`): a proof supplies a key, and nothing else. A
/// missing grant, a freeze, the never switch, an ended grant or an outsider
/// are decisions about a key the engine already has, and no proof changes
/// them. A deny that is not the engine's (`None`) is final too. Pure.
pub fn deny_is_proof_attributable(engine: Option<tunlion_access::Reason>) -> bool {
    engine == Some(tunlion_access::Reason::NoChain)
}

/// Settle-then-evaluate, called with an ALREADY-DENIED verdict: decide
/// first, park only when the deny is attributable to the unproven binding.
/// Allows proceed untouched (this fn never runs for them), so legacy
/// shadow allows -- including secret-paired granted peers with no resolved
/// cert -- behave exactly as before. Parks only when ALL hold: binding not
/// Proven, a known device key that can become Proven, neither revoked nor
/// explicitly denied (durable states keep their live verdict), and budget
/// remains. Returns true when the caller must return immediately, having
/// either parked or sent the fast deny itself.
/// Whether a delegated device's access is over now: the staleness the
/// parked-on-deny rule asks about a device whose deny may rest on an old view.
/// The one closure the four servers each typed.
pub fn delegated_expired(host: &dyn crate::host::HostServices, device: &[u8; 32]) -> bool {
    host.delegated_access_for(device).is_some_and(|a| a.expired(filament_id::now_secs()))
}

pub async fn park_on_deny(
    known_device: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    revoked: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    delegated_expired: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    settle_ms: u64,
    parked: &mut Vec<ParkedOpen>,
    conn: &Conn,
    pid: &str,
    kind: ParkKind,
    t: &Arc<dyn filament_transport::net::Transport>,
    sid: u32,
    v: &Value,
    gate_reason: &str,
    engine: Option<tunlion_access::Reason>,
) -> bool {
    let (binding_proven, device_pub, generation) = match conn.link(pid) {
        Some(l) => (
            l.is_proven(),
            // While a path adopted in place proves again, the hold binds to the
            // key the replaced path had proven (`Conn::reproving_key`).
            // claimed_key: only an UNPROVEN, known identity parks; the hold is bound to the claim until it is proved.
            l.claimed_key().or_else(|| conn.reproving_key(pid, l.generation)),
            l.generation,
        ),
        None => (false, None, 0),
    };
    // Settled, revoked, or explicitly denied: the live verdict stands,
    // whatever it was, and the caller emits it (with its enqueue tell).
    // Only an unproven, known, revocable identity parks.
    if binding_proven {
        return false;
    }
    // The engine already decided about an authenticated key: a proof of
    // possession of the same key cannot change that answer, so parking would
    // only delay the refusal (and leave a forward claiming "ready").
    if conn.authenticated_device_key(pid).is_some() {
        return false;
    }
    // A proof can only ever supply PROOF. A deny whose reason is something a
    // proof cannot change (the access expired, the ceiling excludes it, the
    // device was revoked or explicitly denied) is final: parking it handed the
    // verdict to the re-drive, and the re-drive overturned an expiry it had
    // no business touching (the exec ran ~2.5 min past the invitation end).
    if !deny_is_proof_attributable(engine) {
        return false;
    }
    // No resolved key: there is nothing for a hold to bind to, so the LIVE
    // verdict stands -- the caller sends its own reason and raises the
    // access request. Answering here would replace a real denial ("no shell
    // grant") with a retry hint and suppress the requestable tell.
    let Some(device_pub) = device_pub else {
        return false;
    };
    // "Known key" means it resolves to a device record: an unresolved key
    // cannot become Proven against a record, so it must not occupy hold
    // budget (a stream of unknown-key opens would otherwise fill the queue).
    if !known_device(&device_pub) {
        return false;
    }
    if revoked(&device_pub) {
        return false;
    }
    if delegated_expired(&device_pub) {
        return false;
    }
    let per_link = parked.iter().filter(|p| p.pid == pid).count();
    if !park_budget_ok(per_link, parked.len()) {
        deny_unsettled(t, sid, kind, "identity settling, retry", conn.log.as_ref()).await;
        return true;
    }
    let ms = settle_ms;
    parked.push(ParkedOpen {
        pid: pid.to_string(),
        device_pub,
        generation,
        kind,
        v: v.clone(),
        sid,
        deadline: Instant::now() + Duration::from_millis(ms),
        settle_ms: ms,
    });
    conn.log.say(&format!(
        "l2: {kind:?} open parked {ms}ms for identity proof (gate said: {gate_reason})"
    ));
    true
}
