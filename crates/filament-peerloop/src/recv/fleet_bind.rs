//! Link-binding challenge bookkeeping for `fleet-hello` and `l3-announce` on a
//! transport with no exporter (CONTRACT.md, "Link channel binding").
//!
//! Three decisions live here, pure (no I/O; callers pass `now`):
//!
//! - **Epoch.** A challenge belongs to the INSTALLED link's (generation,
//!   source), not to whichever transport delivered an event. An event from a
//!   transport that is not the installed one changes nothing.
//! - **Retry.** Our challenge is re-sent, the SAME nonce, on a bounded backoff
//!   while the peer has not been verified on this link. The peer answers every
//!   nonce with a hello, so a lost nonce or a lost answer costs one backoff step
//!   instead of the link's life.
//! - **Retired nonces.** When the epoch rotates, the previous nonce stays
//!   acceptable for VERIFYING a hello for a short TTL, because a hello the peer
//!   signed over it can be in flight across the rotation. It is only ever
//!   combined with the CURRENT link's binding inputs (its DTLS fingerprint pair),
//!   and nothing here can hand it out for signing.

use filament_transport::net::SourceId;
use filament_transport::clock::Instant;
use std::time::Duration;

/// The installed transport a challenge belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    pub generation: u32,
    pub source: SourceId,
}

/// Re-send schedule for one challenge: the delay before retry N, measured from
/// the previous send. Four retries, the last ~30 s after the first send.
pub const RETRY_BACKOFF: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];

/// How long a superseded nonce may still verify a hello.
pub const RETIRED_TTL: Duration = Duration::from_secs(10);

/// At most this many superseded nonces are held per peer.
pub const RETIRED_MAX: usize = 2;

/// What a ChannelReady means for the held challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochChange {
    /// No link is installed for this peer: touch nothing.
    NotInstalled,
    /// The first challenge for this peer.
    First,
    /// The installed transport is the one the challenge belongs to.
    Same,
    /// A different transport is installed: retire the old nonce, mint a new one,
    /// and drop the peer's nonce (it was for the previous transport).
    Rotated,
}

/// Decide from the held epoch and the installed link's epoch. The event's own
/// source is deliberately not an input: a racing transport that lost can still
/// deliver ChannelReady, and that must not reset the winner's challenge.
pub fn epoch_change(held: Option<Epoch>, installed: Option<Epoch>) -> EpochChange {
    match (held, installed) {
        (_, None) => EpochChange::NotInstalled,
        (None, Some(_)) => EpochChange::First,
        (Some(h), Some(i)) if h == i => EpochChange::Same,
        (Some(_), Some(_)) => EpochChange::Rotated,
    }
}

/// Our outstanding challenge on one link.
#[derive(Clone, Debug)]
pub struct Challenge {
    pub epoch: Epoch,
    pub nonce: Vec<u8>,
    retries: u32,
    last_sent: Instant,
}

impl Challenge {
    pub fn new(epoch: Epoch, nonce: Vec<u8>, now: Instant) -> Self {
        Challenge { epoch, nonce, retries: 0, last_sent: now }
    }

    /// A send that was not a retry (ChannelReady re-sends the same nonce).
    /// Restarts the backoff clock without spending the retry budget.
    pub fn note_sent(&mut self, now: Instant) {
        self.last_sent = now;
    }

    /// Is a retry due now? False forever once the budget is spent.
    pub fn retry_due(&self, now: Instant) -> bool {
        RETRY_BACKOFF
            .get(self.retries as usize)
            .is_some_and(|wait| now.saturating_duration_since(self.last_sent) >= *wait)
    }

    /// Record a retry that went out; returns its 1-based number.
    pub fn note_retry(&mut self, now: Instant) -> u32 {
        self.retries = self.retries.saturating_add(1);
        self.last_sent = now;
        self.retries
    }

    pub fn retries(&self) -> u32 {
        self.retries
    }
}

/// May `c` be re-sent now? Only on the transport it was minted for (an epoch
/// mismatch means the link moved on and ChannelReady owns the new challenge),
/// only while the peer is unverified, and only on the backoff.
pub fn retry_allowed(c: &Challenge, installed: Option<Epoch>, peer_verified: bool, now: Instant) -> bool {
    !peer_verified && installed == Some(c.epoch) && c.retry_due(now)
}

/// Superseded nonces of one peer, verify-only, each with its expiry.
#[derive(Clone, Debug, Default)]
pub struct Retired {
    entries: Vec<(Vec<u8>, Instant)>,
}

impl Retired {
    /// Keep `nonce` verify-only until `now + RETIRED_TTL`; at most RETIRED_MAX.
    pub fn retire(&mut self, nonce: Vec<u8>, now: Instant) {
        self.entries.retain(|(_, until)| *until > now);
        self.entries.push((nonce, now + RETIRED_TTL));
        while self.entries.len() > RETIRED_MAX {
            self.entries.remove(0);
        }
    }

    /// The nonces still inside their TTL, newest first.
    pub fn live(&self, now: Instant) -> Vec<&[u8]> {
        self.entries
            .iter()
            .rev()
            .filter(|(_, until)| *until > now)
            .map(|(n, _)| n.as_slice())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Is `nonce` one of ours, expired or not?
    pub fn holds(&self, nonce: &[u8]) -> bool {
        self.entries.iter().any(|(n, _)| n.as_slice() == nonce)
    }
}

/// The stable reason a received challenge is refused when it is one we issued.
pub const REFLECTED_CHALLENGE: &str = "reflected-challenge";

/// The stable reason a verified hello is refused when it carries our own key.
pub const OWN_DEVICE_KEY: &str = "own-device-key";

/// May a received `l3-nonce` be kept as the peer's challenge? Not when it
/// equals a nonce WE issued, current or retired, on any link: a challenge is
/// answered only when the peer chose it.
pub fn accept_peer_nonce<'a>(
    nonce: &[u8],
    ours: impl IntoIterator<Item = &'a [u8]>,
    retired: impl IntoIterator<Item = &'a Retired>,
) -> Result<(), &'static str> {
    if ours.into_iter().any(|o| o == nonce) || retired.into_iter().any(|r| r.holds(nonce)) {
        return Err(REFLECTED_CHALLENGE);
    }
    Ok(())
}

/// Does a verified hello carry this device's own key? Such a hello is never
/// admitted as a peer.
pub fn is_own_device(device_pub: &[u8; 32], own: Option<[u8; 32]>) -> bool {
    own.is_some_and(|o| &o == device_pub)
}

/// A verified hello naming this device itself: its key equals this device's
/// overlay key (known when the mesh runs) or the device key in this device's
/// own certificate (known in every build, the Android core included).
pub fn is_own_hello(device_pub: &[u8; 32], overlay: Option<[u8; 32]>, cert: Option<[u8; 32]>) -> bool {
    is_own_device(device_pub, overlay) || is_own_device(device_pub, cert)
}

/// The bindings a hello received on one transport may verify against, in
/// order: the current challenge, then live retired nonces. `bind` computes a
/// binding from a nonce over that ARRIVAL transport's inputs (exporter or DTLS
/// fingerprint pair); a nonce it cannot bind (inputs missing) contributes
/// nothing. No stored binding is ever reused, so a superseded nonce cannot
/// verify a hello on a transport other than the one it arrived on.
pub fn verify_candidates<F>(
    current: Option<&[u8]>,
    retired: Option<&Retired>,
    now: Instant,
    bind: F,
) -> Vec<Vec<u8>>
where
    F: Fn(&[u8]) -> Option<Vec<u8>>,
{
    let mut out: Vec<Vec<u8>> = Vec::new();
    if let Some(n) = current {
        if let Some(cb) = bind(n) {
            out.push(cb);
        }
    }
    if let Some(r) = retired {
        for n in r.live(now) {
            if let Some(cb) = bind(n) {
                if !out.contains(&cb) {
                    out.push(cb);
                }
            }
        }
    }
    out
}

/// The fleet standing a link holds, each part stamped with the binding epoch
/// it was earned on: `verified` (we verified the peer's hello) and `greeted`
/// (we sent the peer our hello). A hello proves possession over ONE link
/// binding, so each part is only good for the epoch it names.
///
/// The stamps are what make a rotation honest in both orders. A rotation used
/// to clear the verdict unconditionally, so when the peer rotated first and
/// its hello for the NEW binding was verified before our own rotation was
/// processed, the rotation then threw that fresh verdict away; the peer,
/// having already greeted us on that binding, never sent another, and the link
/// stayed unverified for good. With the stamps a rotation drops only what an
/// OLDER epoch earned, and a hello sent on an older epoch no longer counts as
/// "already greeted", so the peer's next hello is answered.
#[derive(Debug, Default)]
pub struct Standing {
    verified: std::collections::HashMap<String, Epoch>,
    greeted: std::collections::HashMap<String, Epoch>,
}

impl Standing {
    /// The peer's hello verified on the link installed at `epoch`. Returns
    /// whether this is a new verdict for that epoch (not a repeat hello).
    pub fn verified(&mut self, pid: &str, epoch: Epoch) -> bool {
        self.verified.insert(pid.to_string(), epoch) != Some(epoch)
    }

    /// We sent the peer our hello on the link installed at `epoch`.
    pub fn greeted(&mut self, pid: &str, epoch: Epoch) {
        self.greeted.insert(pid.to_string(), epoch);
    }

    /// Do we still owe the peer our hello on the link installed at
    /// `installed`? A hello sent on an older epoch was signed over a binding
    /// the peer no longer verifies with, so it does not count.
    pub fn hello_owed(&self, pid: &str, installed: Option<Epoch>) -> bool {
        installed.is_some() && self.greeted.get(pid).copied() != installed
    }

    /// Forget this peer's standing entirely (its link was dropped or cut).
    pub fn forget(&mut self, pid: &str) {
        self.verified.remove(pid);
        self.greeted.remove(pid);
    }

    /// Keep only the peers `keep` says still have a link.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.verified.retain(|p, _| keep(p.as_str()));
        self.greeted.retain(|p, _| keep(p.as_str()));
    }

    /// The binding rotated to `installed`. Whatever an OLDER epoch earned is
    /// dropped: the verdict (the hello has to verify again on the new binding)
    /// and the hello marker (so the peer's next hello is answered, and the
    /// peer, which needs our hello on the new binding, gets it). A verdict
    /// already earned on `installed` (the peer rotated first and greeted us
    /// before this rotation was processed) is KEPT. Returns whether the
    /// verdict is stale, so the caller can drop it and queue the hello again.
    /// Fail closed: a verdict with NO stamp is stale, so a verdict recorded
    /// anywhere but through `verified` can never outlive a rotation (costs at
    /// most one redundant hello).
    pub fn rotated(&mut self, pid: &str, installed: Epoch) -> bool {
        if self.greeted.get(pid).is_some_and(|e| *e != installed) {
            self.greeted.remove(pid);
        }
        match self.verified.get(pid) {
            Some(e) if *e == installed => false,
            _ => {
                self.verified.remove(pid);
                true
            }
        }
    }
}

/// The links whose challenge is re-sent now: [`retry_allowed`], and either
/// the peer is still pending or its link has the fleet shape by the device
/// store's pairings (`shaped`). The pairings are read only when a challenge
/// passed the cheap checks, and at most once: the loop asks this every pass
/// while any fleet link holds a challenge (it does for the link's life, a
/// verified one included), and reading the pairings lists the device records
/// against the access store, a whole translation of the store for the engine
/// on the loop each pass the store changed (the link-latency L9
/// `exit-checks/...` passes of 28-33 ms). Pure but for `pairings`.
pub fn due_retries<'a, P>(
    challenges: impl IntoIterator<Item = (&'a String, &'a Challenge)>,
    installed: impl Fn(&str) -> Option<Epoch>,
    verified: impl Fn(&str) -> bool,
    pending: impl Fn(&str) -> bool,
    shaped: impl Fn(&str, &P) -> bool,
    pairings: impl FnOnce() -> P,
    now: Instant,
) -> Vec<String> {
    let mut pairings = Some(pairings);
    let mut read: Option<P> = None;
    let mut due = Vec::new();
    for (pid, c) in challenges {
        if !retry_allowed(c, installed(pid), verified(pid), now) {
            continue;
        }
        if pending(pid) {
            due.push(pid.clone());
            continue;
        }
        if read.is_none() {
            read = pairings.take().map(|f| f());
        }
        if read.as_ref().is_some_and(|ps| shaped(pid, ps)) {
            due.push(pid.clone());
        }
    }
    due
}

#[cfg(test)]
mod tests {
    /// A hello signed with this device's own key is refused also without the
    /// mesh, where only the certificate names this device's key.
    #[test]
    fn a_hello_with_this_devices_own_key_is_refused_with_or_without_the_overlay() {
        let me = [7u8; 32];
        let other = [8u8; 32];
        assert!(super::is_own_hello(&me, None, Some(me)), "fleet-only: the certificate's key");
        assert!(super::is_own_hello(&me, Some(me), None), "mesh: the overlay key");
        assert!(!super::is_own_hello(&other, None, Some(me)));
        assert!(!super::is_own_hello(&me, None, None), "nothing known: no claim");
    }

    use super::*;
    use sha2::{Digest, Sha256};

    fn epoch(generation: u32, source: SourceId) -> Epoch {
        Epoch { generation, source }
    }

    // Stand-in for the DTLS binding: a hash over the fingerprint pair and nonce.
    fn dtls(fps: (&str, &str), nonce: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(fps.0.as_bytes());
        h.update([0u8]);
        h.update(fps.1.as_bytes());
        h.update([0u8]);
        h.update(nonce);
        h.finalize().to_vec()
    }

    /// A challenge kept for a verified link (kept for the link's life) costs
    /// the loop nothing: the device store's pairings are read only for a
    /// challenge that may be re-sent, and once for all of them.
    #[test]
    fn a_verified_links_challenge_never_reads_the_pairings() {
        let t0 = Instant::now();
        let e = epoch(1, SourceId::next());
        let challenges: std::collections::HashMap<String, Challenge> = [
            ("verified".to_string(), Challenge::new(e, vec![1; 32], t0)),
            ("also-verified".to_string(), Challenge::new(e, vec![2; 32], t0)),
        ]
        .into();
        let later = t0 + RETRY_BACKOFF[0];
        let reads = std::cell::Cell::new(0);
        let due = due_retries(&challenges, |_| Some(e), |_| true, |_| false, |_, _: &()| true, || reads.set(reads.get() + 1), later);
        assert!(due.is_empty(), "a verified peer is never challenged again: {due:?}");
        assert_eq!(reads.get(), 0, "the pairings were read for links that are all verified");
        // Unverified and due: re-sent, by the pairings read once for both.
        let due = due_retries(&challenges, |_| Some(e), |_| false, |_| false, |_, _: &()| true, || reads.set(reads.get() + 1), later);
        assert_eq!(due.len(), 2, "{due:?}");
        assert_eq!(reads.get(), 1, "the pairings are read once per pass");
        // A pending peer needs no pairings; one not yet due is not re-sent.
        let due = due_retries(&challenges, |_| Some(e), |_| false, |_| true, |_, _: &()| false, || reads.set(reads.get() + 1), later);
        assert_eq!(due.len(), 2, "{due:?}");
        let due = due_retries(&challenges, |_| Some(e), |_| false, |_| false, |_, _: &()| true, || reads.set(reads.get() + 1), t0);
        assert!(due.is_empty(), "not yet due: {due:?}");
        assert_eq!(reads.get(), 1, "nothing due and nothing pending read the pairings");
    }

    #[test]
    fn retry_is_bounded_and_follows_the_backoff() {
        let t0 = Instant::now();
        let mut c = Challenge::new(epoch(1, SourceId::next()), vec![7; 32], t0);
        let mut at = t0;
        for (i, wait) in RETRY_BACKOFF.iter().enumerate() {
            assert!(!c.retry_due(at + *wait - Duration::from_millis(1)), "retry {i} early");
            at += *wait;
            assert!(c.retry_due(at), "retry {i} not due on time");
            assert_eq!(c.note_retry(at), i as u32 + 1);
        }
        // Budget spent: never due again, however long the link waits.
        assert!(!c.retry_due(at + Duration::from_secs(3600)));
        assert_eq!(c.retries() as usize, RETRY_BACKOFF.len());
        // The nonce never changed across retries.
        assert_eq!(c.nonce, vec![7; 32]);
    }

    #[test]
    fn a_non_retry_send_restarts_the_clock_without_spending_budget() {
        let t0 = Instant::now();
        let mut c = Challenge::new(epoch(1, SourceId::next()), vec![1; 32], t0);
        c.note_sent(t0 + Duration::from_secs(1));
        assert!(!c.retry_due(t0 + RETRY_BACKOFF[0]));
        assert!(c.retry_due(t0 + Duration::from_secs(1) + RETRY_BACKOFF[0]));
        assert_eq!(c.retries(), 0);
    }

    #[test]
    fn retry_stops_on_epoch_mismatch_and_once_verified() {
        let t0 = Instant::now();
        let a = SourceId::next();
        let b = SourceId::next();
        let c = Challenge::new(epoch(3, a), vec![2; 32], t0);
        let due = t0 + RETRY_BACKOFF[0];
        assert!(retry_allowed(&c, Some(epoch(3, a)), false, due));
        assert!(!retry_allowed(&c, Some(epoch(3, b)), false, due), "other source");
        assert!(!retry_allowed(&c, Some(epoch(4, a)), false, due), "other generation");
        assert!(!retry_allowed(&c, None, false, due), "no link");
        assert!(!retry_allowed(&c, Some(epoch(3, a)), true, due), "peer already verified");
    }

    #[test]
    fn epoch_follows_the_installed_link_not_the_event() {
        let a = SourceId::next();
        let b = SourceId::next();
        assert_eq!(epoch_change(None, None), EpochChange::NotInstalled);
        assert_eq!(epoch_change(Some(epoch(1, a)), None), EpochChange::NotInstalled);
        assert_eq!(epoch_change(None, Some(epoch(1, a))), EpochChange::First);
        assert_eq!(epoch_change(Some(epoch(1, a)), Some(epoch(1, a))), EpochChange::Same);
        // A new transport (source) or a new link generation rotates.
        assert_eq!(epoch_change(Some(epoch(1, a)), Some(epoch(1, b))), EpochChange::Rotated);
        assert_eq!(epoch_change(Some(epoch(1, a)), Some(epoch(2, a))), EpochChange::Rotated);
    }

    #[test]
    fn a_retired_nonce_verifies_only_within_its_ttl() {
        let t0 = Instant::now();
        let fps = ("AA", "BB");
        let mut r = Retired::default();
        r.retire(vec![9; 32], t0);
        let bind = |n: &[u8]| Some(dtls(fps, n));
        let inside = verify_candidates(Some(&[1u8; 32][..]), Some(&r), t0 + RETIRED_TTL / 2, bind);
        assert_eq!(inside.len(), 2, "current plus the live retired nonce");
        assert_eq!(inside[0], dtls(fps, &[1; 32]), "the current challenge is tried first");
        let after = verify_candidates(Some(&[1u8; 32][..]), Some(&r), t0 + RETIRED_TTL, bind);
        assert_eq!(after, vec![dtls(fps, &[1; 32])], "expired retired nonce is gone");
    }

    #[test]
    fn retired_nonces_are_capped() {
        let t0 = Instant::now();
        let mut r = Retired::default();
        for i in 0..5u8 {
            r.retire(vec![i; 32], t0);
        }
        let live = r.live(t0);
        assert_eq!(live.len(), RETIRED_MAX);
        assert_eq!(live[0], &[4u8; 32][..], "newest first");
    }

    #[test]
    fn a_nonce_binds_only_to_the_link_it_is_presented_on() {
        // A hello signed on link A (fingerprints A) over a nonce that is later
        // retired is replayed onto link B (fingerprints B). Every candidate on B
        // is computed over B's inputs, so A's signed binding is never among them.
        let t0 = Instant::now();
        let nonce = vec![5u8; 32];
        let on_a = dtls(("A1", "A2"), &nonce);
        let mut r = Retired::default();
        r.retire(nonce.clone(), t0);
        let on_b = verify_candidates(Some(&[6u8; 32][..]), Some(&r), t0, |n| Some(dtls(("B1", "B2"), n)));
        assert!(!on_b.contains(&on_a), "a binding from another link must not verify here");
        // The same nonce under the same link's inputs is what verifies.
        assert!(on_b.contains(&dtls(("B1", "B2"), &nonce)));
    }

    #[test]
    fn a_challenge_we_issued_is_refused_when_received() {
        let t0 = Instant::now();
        let current = vec![4u8; 32];
        let mut r = Retired::default();
        r.retire(vec![5u8; 32], t0);
        let ours = [current.as_slice()];
        // Our current nonce, echoed back.
        assert_eq!(
            accept_peer_nonce(&current, ours, [&r]),
            Err(REFLECTED_CHALLENGE)
        );
        // A retired one, echoed back.
        assert_eq!(accept_peer_nonce(&[5u8; 32], ours, [&r]), Err(REFLECTED_CHALLENGE));
        // A nonce the peer chose is kept.
        assert_eq!(accept_peer_nonce(&[6u8; 32], ours, [&r]), Ok(()));
        // Refused means nothing is bound from it: the only binding we would
        // sign is over a kept peer nonce, and there is none.
        assert!(accept_peer_nonce(&current, ours, [&r]).is_err());
    }

    #[test]
    fn a_hello_or_announce_carrying_our_own_key_is_ours() {
        let own = [8u8; 32];
        assert!(is_own_device(&own, Some(own)));
        assert!(!is_own_device(&[9u8; 32], Some(own)));
    }

    /// KNOWN LIMITATION, pinned so it cannot change unnoticed: with the local
    /// overlay key unavailable the own-key refusal is inert. This is not the
    /// intended property; admission then rests on the reflected-challenge
    /// refusal alone (and on exporter links, on nothing).
    #[test]
    fn own_key_refusal_is_inert_without_the_local_key() {
        assert!(!is_own_device(&[8u8; 32], None));
    }

    /// Wherever fleet admission is compiled, a hello naming this device itself
    /// is refused: with `mesh` the overlay key names this device, and without
    /// it (the Android core: `fleet` alone) the key in this device's own
    /// certificate does (`is_own_hello`). The fleet-hello arm calls it before
    /// admission (signing_call_sites::our_own_key_is_refused_before_admission).
    #[test]
    fn fleet_builds_refuse_their_own_key_with_or_without_the_overlay() {
        if cfg!(feature = "fleet") {
            let me = [5u8; 32];
            assert!(is_own_hello(&me, None, Some(me)), "fleet without mesh: the certificate's key refuses");
            assert!(is_own_hello(&me, Some(me), Some(me)), "fleet with mesh: refused either way");
        }
    }

    #[test]
    fn missing_binding_inputs_yield_no_candidates() {
        let t0 = Instant::now();
        let mut r = Retired::default();
        r.retire(vec![3; 32], t0);
        // Fingerprints unknown: nothing can be verified (never a bare-nonce fallback).
        assert!(verify_candidates(Some(&[1u8; 32][..]), Some(&r), t0, |_| None).is_empty());
    }
}
