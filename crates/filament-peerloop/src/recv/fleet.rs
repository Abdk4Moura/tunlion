//! Fleet link-shape decisions the receive dispatch asks before routing.
//!
//! Moved from `cli/src/fleet_support.rs`: these are pure reads over `Conn`
//! (and the fleet rendezvous secret), with no terminal or host effect.

use crate::conn::Conn;

/// May a route be installed to this peer? A direct-QUIC link always can (real
/// QUIC datagrams). A relay link only when the peer advertised relay datagrams.
pub fn route_ok(conn: &Conn, pid: &str, peer_relay_datagrams: bool) -> bool {
    conn.link(pid).map(|l| l.direct).unwrap_or(false) || peer_relay_datagrams
}

/// Is `secret` the secret of one of these pairings (the store's, from
/// `HostServices::pairings`)? Only a pairing's secret makes a link paired: a
/// secret that no pairing holds (the fleet rendezvous secret among them) leaves
/// the link a fleet link, whose standing is the access store's. The one place
/// that decides it.
pub fn secret_is_pairing(pairings: &[crate::recv::store::Pairing], secret: Option<&str>) -> bool {
    secret.is_some_and(|s| pairings.iter().any(|p| p.secret == s))
}

#[cfg(test)]
mod secret_is_pairing_tests {
    use super::secret_is_pairing;
    use crate::recv::store::Pairing;

    /// A link is paired by a pairing's secret and by nothing else: the fleet
    /// rendezvous secret, or any other secret no pairing holds, makes none.
    #[test]
    fn only_a_secret_a_pairing_holds_makes_a_link_paired() {
        let pairings = [Pairing::bind([1; 32], "pair-secret".into(), "laptop".into())];
        assert!(secret_is_pairing(&pairings, Some("pair-secret")), "a pairing's secret");
        assert!(!secret_is_pairing(&pairings, Some("rv-secret")), "the fleet rendezvous secret");
        assert!(!secret_is_pairing(&pairings, Some("anything-else")), "a secret no pairing holds");
        assert!(!secret_is_pairing(&pairings, None), "no secret");
    }

    /// A link needs the fleet hello unless it is trusted or its secret is a
    /// pairing's: any other bound secret leaves it a fleet link (fail closed).
    #[test]
    fn a_link_is_fleet_shaped_unless_a_pairing_holds_its_secret() {
        use super::link_is_shaped;
        let pairings = [Pairing::bind([1; 32], "pair-secret".into(), "laptop".into())];
        assert!(!link_is_shaped(false, Some("pair-secret"), &pairings), "a pairing's link");
        assert!(link_is_shaped(false, Some("rv-secret"), &pairings), "the rendezvous secret");
        assert!(link_is_shaped(false, Some("some-other-secret"), &pairings), "a secret no pairing holds");
        assert!(link_is_shaped(false, None, &pairings), "no secret");
        assert!(!link_is_shaped(true, None, &pairings), "a trusted link");
    }
}

/// Is this link one that must prove itself with a `fleet-hello`? Every link
/// that is not trusted and whose bound secret is not a pairing's (`pairings`:
/// the store's snapshot, `HostServices::pairings`): a link with no secret, one
/// on the fleet rendezvous secret, and one on any secret no pairing holds.
pub fn shaped_link(conn: &Conn, pid: &str, pairings: &[crate::recv::store::Pairing]) -> bool {
    conn.link(pid)
        .map(|l| link_is_shaped(l.trusted, l.expected_secret.as_ref().map(|(_, s)| s.as_str()), pairings))
        .unwrap_or(false)
}

/// The rule behind [`shaped_link`]. Pure.
pub fn link_is_shaped(trusted: bool, bound_secret: Option<&str>, pairings: &[crate::recv::store::Pairing]) -> bool {
    !trusted && !secret_is_pairing(pairings, bound_secret)
}

/// Does the peer on `pid` already have a fleet-shaped link under another
/// session id for the same device (`uid`)? One device runs one daemon, so a
/// restarted sibling's new sid carries the same uid as the half-open link on
/// its old sid. The old link is still the fleet relationship's evidence for
/// the new sid's offer, which can then arm a new attempt and let its verified
/// fleet-hello supersede the old link. `links` holds `(sid, uid, trusted,
/// bound secret)`. Pure.
pub fn fleet_link_on_same_device(
    links: &[(String, Option<String>, bool, Option<String>)],
    pid: &str,
    uid: Option<&str>,
    pairings: &[crate::recv::store::Pairing],
) -> bool {
    let Some(uid) = uid else { return false };
    links.iter().any(|(sid, link_uid, trusted, bound)| {
        sid != pid
            && link_uid.as_deref() == Some(uid)
            && link_is_shaped(*trusted, bound.as_deref(), pairings)
    })
}

/// What a ready link does with the fleet hello/nonce exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FleetExchange {
    /// Send our `l3-nonce` challenge on this link.
    pub send_nonce: bool,
    /// The link owes a `fleet-hello`: mark it fleet-pending and send when the
    /// link's binding is ready.
    pub send_hello: bool,
    /// The link has its own binding now, so our hello goes out on this
    /// ChannelReady; a relayed/WebRTC link answers the peer's challenge in
    /// `on_l3_nonce`.
    pub hello_now: bool,
}

/// The one hello/nonce exchange decision for a ready link, from what the link
/// needs: its kind (`direct`, `link_shaped`, `fleet_pending`) and what this
/// device can present (`fleet_rv`, `mesh_member`).
///
/// A direct link has its own exporter, so it sends no nonce; a relayed or
/// WebRTC link opens the challenge with `l3-nonce` whatever binding the
/// transport later reports. A fleet-shaped link (`shaped_link`) or one the
/// peer was seen on the fleet channel owes a fleet-hello while unverified or
/// while our hello on this binding is still owed (`hello_owed`). The device
/// must have something to present: the fleet rendezvous secret, or membership
/// in its access mesh. A group-key joiner has no `fleet_rv` but is a member,
/// so it greets; a plain device with neither does not start the exchange.
pub fn fleet_exchange(
    direct: bool,
    link_shaped: bool,
    fleet_pending: bool,
    hello_owed: bool,
    fleet_rv: bool,
    mesh_member: bool,
) -> FleetExchange {
    let needs_hello = cfg!(feature = "fleet")
        && hello_owed
        && (link_shaped || fleet_pending)
        && (fleet_rv || mesh_member);
    FleetExchange {
        send_nonce: !direct,
        send_hello: needs_hello,
        hello_now: needs_hello && direct,
    }
}

#[cfg(test)]
mod fleet_exchange_tests {
    use super::*;

    #[test]
    fn a_group_key_joiner_with_no_fleet_rv_still_exchanges_on_a_shaped_link() {
        let web = fleet_exchange(false, true, false, true, false, true);
        assert!(web.send_nonce, "the relayed link opens the challenge");
        let direct = fleet_exchange(true, true, false, true, false, true);
        assert!(!direct.send_nonce, "a direct link has its own exporter");
        #[cfg(feature = "fleet")]
        {
            assert!(web.send_hello, "the member owes a hello");
            assert!(!web.hello_now, "the hello answers the peer's challenge");
            assert!(direct.send_hello);
            assert!(direct.hello_now, "the direct link sends the hello at once");
        }
        #[cfg(not(feature = "fleet"))]
        {
            assert!(!web.send_hello, "no fleet feature: the link never owes a hello");
            assert!(!web.hello_now);
            assert!(!direct.send_hello);
            assert!(!direct.hello_now);
        }
    }

    #[test]
    fn a_device_with_no_credentials_or_a_paired_link_does_not_greet() {
        let none = fleet_exchange(false, true, false, true, false, false);
        assert!(none.send_nonce);
        assert!(!none.send_hello);
        let paired = fleet_exchange(false, false, false, true, true, true);
        assert!(paired.send_nonce);
        assert!(!paired.send_hello, "a paired link proves itself another way");
        let owed_done = fleet_exchange(true, true, false, false, true, true);
        assert!(!owed_done.send_nonce);
        assert!(!owed_done.send_hello, "nothing is owed on a verified link");
        let pending = fleet_exchange(true, false, true, true, true, false);
        #[cfg(feature = "fleet")]
        {
            assert!(pending.send_hello, "the fleet channel itself owes the hello");
            assert!(pending.hello_now);
        }
        #[cfg(not(feature = "fleet"))]
        {
            assert!(!pending.send_hello, "no fleet feature: no hello on the fleet channel");
            assert!(!pending.hello_now);
        }
    }
}

/// Does the access store count the key this hello proves on one of these
/// bindings one of the owner's own devices? The ONE membership question a
/// hello is admitted by, read from the snapshot published off the loop. The
/// certificate (the issuer's, or none) does not enter it.
#[cfg(feature = "fleet")]
pub fn hello_store_owned(v: &serde_json::Value, bindings: &[Vec<u8>], cache: &crate::access_store::SharedAccessStore) -> bool {
    bindings
        .iter()
        .any(|cb| filament_fleet::proved_key(v, cb).is_ok_and(|key| cache.owner_device_now(&key)))
}

/// The verdict on a hello for one binding: a key the store counts as the
/// owner's is proved by possession alone; any other key must carry a
/// certificate that chains to this device's own owner key.
#[cfg(feature = "fleet")]
pub fn check_hello(
    v: &serde_json::Value,
    cb: &[u8],
    owner: Option<[u8; 32]>,
    store_owned: bool,
    now: u64,
) -> anyhow::Result<filament_fleet::Verified> {
    match owner {
        _ if store_owned => filament_fleet::store_member_hello(v, cb),
        Some(owner) => filament_fleet::verify_hello(v, cb, &owner, now),
        None => Err(anyhow::anyhow!("no owner key")),
    }
}

/// What a verified fleet hello is, decided once for the device and the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedHello {
    /// The device's own key: never admitted as a peer.
    OwnDeviceKey,
    /// Frozen or removed in the access store: refused, and told with the
    /// signed objects that cut it.
    CutInStore,
    /// Certificate or key revoked: refused.
    Revoked,
    /// A sibling the access store does not hold as a member yet: held until
    /// its enrolment arrives.
    NotMember,
    /// Admitted.
    Admit,
}

/// The one verdict on a verified fleet hello. A cut device is answered before
/// the broader revoked check so it receives its signed cut objects; the
/// broader revoked check answers before membership holds it; a paired or
/// already-admissible link is admitted. Pure; the store questions are asked
/// only in the order the verdict needs them.
pub fn verified_hello(
    own_key: bool,
    sibling_link: bool,
    cut_in_store: impl FnOnce() -> bool,
    revoked: impl FnOnce() -> bool,
    admissible: impl FnOnce() -> bool,
) -> VerifiedHello {
    if own_key {
        VerifiedHello::OwnDeviceKey
    } else if cut_in_store() {
        VerifiedHello::CutInStore
    } else if revoked() {
        VerifiedHello::Revoked
    } else if sibling_link && !admissible() {
        VerifiedHello::NotMember
    } else {
        VerifiedHello::Admit
    }
}

#[cfg(test)]
mod verified_hello_tests {
    use super::{VerifiedHello, verified_hello};

    /// One verdict with distinct outcomes: own key first, the access-store cut
    /// before the broader revoked check (so the cut device is told), a sibling
    /// held only while the store does not hold it as a member, else admitted.
    #[test]
    fn a_verified_hello_has_one_verdict_with_distinct_outcomes() {
        assert_eq!(verified_hello(true, true, || true, || true, || false), VerifiedHello::OwnDeviceKey);
        assert_eq!(
            verified_hello(false, true, || true, || true, || false),
            VerifiedHello::CutInStore,
            "a cut device is refused with its signed cut objects, not the broader revoked arm"
        );
        assert_eq!(verified_hello(false, true, || false, || true, || false), VerifiedHello::Revoked);
        assert_eq!(verified_hello(false, true, || false, || false, || false), VerifiedHello::NotMember);
        assert_eq!(verified_hello(false, true, || false, || false, || true), VerifiedHello::Admit);
        assert_eq!(
            verified_hello(false, false, || false, || false, || false),
            VerifiedHello::Admit,
            "a paired link is not held for access-store membership"
        );
        let asked = std::cell::RefCell::new(Vec::new());
        let _ = verified_hello(
            true,
            true,
            || {
                asked.borrow_mut().push("cut");
                false
            },
            || {
                asked.borrow_mut().push("revoked");
                false
            },
            || {
                asked.borrow_mut().push("admissible");
                false
            },
        );
        assert!(asked.borrow().is_empty(), "an own-key hello asks nothing of the store");
        asked.borrow_mut().clear();
        let _ = verified_hello(
            false,
            true,
            || {
                asked.borrow_mut().push("cut");
                true
            },
            || {
                asked.borrow_mut().push("revoked");
                false
            },
            || {
                asked.borrow_mut().push("admissible");
                false
            },
        );
        assert_eq!(*asked.borrow(), ["cut"], "a cut device is not judged by the broader checks");
    }
}

/// Why a member refused another owner's fleet hello whose key its access
/// store does not know yet: said on the refusal, never silence. The device is
/// greeted again when its enrolment arrives ([`regreet_due`]).
pub const UNKNOWN_KEY_REFUSAL: &str = "unknown key, waiting for its enrolment";

/// Why a member refused another owner's fleet hello whose certificate chains
/// to an owner key its access store does not hold: the device is another
/// owner's and can never be this mesh's by that certificate. It is not
/// greeted again.
pub const ANOTHER_OWNER_REFUSAL: &str = "another owner's device";

/// What a fleet hello a member cannot admit proved about its sender, on a
/// fleet-shaped link, as [`hello_refusal`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloProof {
    /// A key proved on this link and a certificate that verifies for the
    /// owner key it names, which is not this device's owner key.
    /// `owner_known`: the access store holds that owner key
    /// ([`crate::access_store::SharedAccessStore::owner_key_known_now`]).
    OtherOwner { owner_known: bool },
    /// A key proved on this link and no certificate at all.
    NoCertificate,
    /// A key proved on this link and a self-certified certificate
    /// ([`names_an_owner`] false): the certificate a device that joined with
    /// a group join key carries. It names no owner, so it is waited on like
    /// a device with none.
    SelfCertified,
    /// Nothing proved.
    Unproved,
}

/// How a member refuses a fleet hello it cannot admit, and what follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloRefusal {
    /// The key could still become one of this mesh's (its certificate chains
    /// to an owner key the store holds, or it carries none): said, and the
    /// device is greeted again when its enrolment arrives.
    AwaitingEnrolment,
    /// Its certificate chains to an owner key the store does not hold: said,
    /// and never greeted again.
    AnotherOwner,
    /// Nothing about it verified: a debug line only.
    Unverified,
}

impl HelloRefusal {
    /// The `reason=` of the `dropped` fleet step.
    pub const fn step_reason(self) -> &'static str {
        match self {
            Self::AwaitingEnrolment => "unknown-key",
            Self::AnotherOwner => "another-owner",
            Self::Unverified => "verify-failed",
        }
    }
    /// The refusal as said on the daemon log, `None` for a debug line only.
    pub const fn said(self) -> Option<&'static str> {
        match self {
            Self::AwaitingEnrolment => Some(UNKNOWN_KEY_REFUSAL),
            Self::AnotherOwner => Some(ANOTHER_OWNER_REFUSAL),
            Self::Unverified => None,
        }
    }
    /// Is the device greeted again when the store vouches for its key?
    pub const fn regreet(self) -> bool {
        matches!(self, Self::AwaitingEnrolment)
    }
}

/// Does a hello's certificate name an owner: is it signed by a user key
/// other than the device's own? A self-certified one (the device's own key
/// signs for itself, as a device that joined with a group join key does)
/// names none, so it is never read as another owner's device. Pure.
pub fn names_an_owner(cert: &filament_id::DeviceCert) -> bool {
    cert.user_pub != cert.device_pub
}

/// The one table of fleet hello refusals. Pure.
pub const fn hello_refusal(proof: HelloProof) -> HelloRefusal {
    match proof {
        HelloProof::OtherOwner { owner_known: true } | HelloProof::NoCertificate | HelloProof::SelfCertified => {
            HelloRefusal::AwaitingEnrolment
        }
        HelloProof::OtherOwner { owner_known: false } => HelloRefusal::AnotherOwner,
        HelloProof::Unproved => HelloRefusal::Unverified,
    }
}

#[cfg(test)]
mod hello_refusal_tests {
    use super::*;

    /// A certificate that chains to an owner key this store does not hold is
    /// another owner's device, never re-greeted; one that chains to an owner
    /// key it holds, or a key with no certificate, may still be enrolled here.
    #[test]
    fn the_refusal_table() {
        use HelloProof::*;
        assert_eq!(hello_refusal(OtherOwner { owner_known: false }), HelloRefusal::AnotherOwner);
        // A group join key's member carries a self-certified certificate: it
        // is waited on and greeted again when its redemption arrives, never
        // "another owner's device" (agent demo 2027-01-01).
        assert_eq!(hello_refusal(SelfCertified), HelloRefusal::AwaitingEnrolment);
        assert!(hello_refusal(SelfCertified).regreet());
        assert!(!hello_refusal(OtherOwner { owner_known: false }).regreet());
        assert_eq!(hello_refusal(OtherOwner { owner_known: true }), HelloRefusal::AwaitingEnrolment);
        assert_eq!(hello_refusal(NoCertificate), HelloRefusal::AwaitingEnrolment);
        assert!(hello_refusal(NoCertificate).regreet());
        assert_eq!(hello_refusal(Unproved), HelloRefusal::Unverified);
        assert_eq!(HelloRefusal::AnotherOwner.step_reason(), "another-owner");
        assert_eq!(HelloRefusal::AnotherOwner.said(), Some(ANOTHER_OWNER_REFUSAL));
    }
}

/// How a member greets again a device whose hello it refused for an unknown
/// key, once its store holds that key's enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Regreet {
    /// No link holds the device's pid: dial it.
    Dial,
    /// A link to it is up: ask it for a fresh hello on that link.
    Hello,
}

/// The refused devices (`awaiting`: pid -> the key its hello proved) to greet
/// again NOW, because the store vouches for their key (`vouched`), each with
/// how; and the entries to forget: a pid a verified hello has admitted since
/// (`admitted`), or one that neither a link nor the roster holds any more
/// (`present`), so the map never outgrows the roster. Event-driven: the
/// caller runs it on every pass, nothing is retried on a timer. Pure; sorted.
pub fn regreet_due(
    awaiting: &std::collections::HashMap<String, [u8; 32]>,
    vouched: impl Fn(&[u8; 32]) -> bool,
    linked: impl Fn(&str) -> bool,
    present: impl Fn(&str) -> bool,
    admitted: impl Fn(&str) -> bool,
) -> (Vec<(String, Regreet)>, Vec<String>) {
    let mut due = Vec::new();
    let mut gone = Vec::new();
    for (pid, key) in awaiting {
        if admitted(pid) || !(linked(pid) || present(pid)) {
            gone.push(pid.clone());
        } else if vouched(key) {
            due.push((pid.clone(), if linked(pid) { Regreet::Hello } else { Regreet::Dial }));
        }
    }
    due.sort();
    gone.sort();
    (due, gone)
}

/// What a `fleet-hello` that does not verify for this owner does to its link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectedHello {
    /// Nothing: the link is paired, and its authority is the pairing's. A
    /// device of another owner answers every nonce with its own hello; that
    /// admits nothing here and ends nothing. Only a note is written.
    Ignore,
    /// A hello of this owner that fails (an expired certificate, a bad
    /// binding) on a paired link: any fleet standing an earlier hello gave the
    /// link ends; the link and its pairing stay.
    Unadmit,
    /// The link was met on the fleet channel and claims fleet standing it
    /// cannot prove: refused and dropped.
    Drop,
    /// Another owner's hello on a fleet-shaped link whose peer key (proven by
    /// the hello on this link) is a current, uncut member of this device's
    /// access mesh: the mesh vouches for the link, not the fleet. Never
    /// admitted as fleet; the link stays; a plain line says so.
    KeepForMesh,
}

/// The rule behind [`RejectedHello`]: a fleet-shaped (sibling) link,
/// [`shaped_link`], is dropped, unless the hello is another owner's and the
/// access mesh vouches for the peer (`mesh_vouched`: the key the hello proved
/// on this link is a current, uncut member of this device's access mesh),
/// when it is kept for the mesh; on a paired link only another owner's hello
/// is ignored, and this owner's failing one ends the link's fleet standing.
/// `cross_owner`: the hello's certificate names an owner other than this one.
/// A hello of this owner is never kept for the mesh. Pure.
pub fn rejected_hello_action(sibling_link: bool, cross_owner: bool, mesh_vouched: bool) -> RejectedHello {
    match (sibling_link, cross_owner) {
        (true, true) if mesh_vouched => RejectedHello::KeepForMesh,
        (true, _) => RejectedHello::Drop,
        (false, true) => RejectedHello::Ignore,
        (false, false) => RejectedHello::Unadmit,
    }
}

/// The links a verified hello admitted (`verified`) that are NOT sibling links
/// (a sibling link is closed by the revocation sweep instead) and whose
/// certificate has ended by `now`: their fleet standing ends, the link stays.
pub fn fleet_standing_expired<'a, L>(
    links: L,
    verified: &std::collections::HashSet<String>,
    now: u64,
) -> Vec<String>
where
    L: IntoIterator<Item = (&'a String, &'a crate::conn::Link)>,
{
    links
        .into_iter()
        .filter(|(pid, l)| {
            verified.contains(*pid) && !l.is_sibling_link() && l.identity_cert_expires.is_some_and(|e| e <= now)
        })
        .map(|(pid, _)| pid.clone())
        .collect()
}

/// A link adopted onto another transport starts its identity over (no
/// certificate end, no proof): any fleet standing a hello gave it ends with
/// that, and it is earned again only by a fresh hello on the new transport.
pub fn end_standing_on_adoption(
    verified: &mut std::collections::HashSet<String>,
    standing: &mut crate::recv::fleet_bind::Standing,
    pid: &str,
) {
    verified.remove(pid);
    standing.forget(pid);
}

/// Must a request on this link wait for its `fleet-hello`? Only while a hello
/// is coming (`pending`: the fleet channel classified it; not yet `verified`)
/// and the link has nothing else proving who the peer is. That is the same
/// "fleet-shaped" answer as [`shaped_link`]: not trusted and not on a pairing's
/// secret. The fleet rendezvous secret proves membership of a meeting place,
/// not identity, so a link carrying it still waits. A link that is not known
/// waits too (nothing proves it).
///
/// A link whose identity proof is applied (it holds a proven device key) is
/// no longer pending: the proof says who the peer is, and the store says what
/// it is (a sibling or not). Waiting on for a fleet hello then waits on a fact
/// that is already decided: a stranger's send (`send --room` to a `receive`
/// on another primary device) waited out the whole grace, 8 s, on every
/// transfer, with its proof logged 2 ms after the offer was deferred.
pub fn identity_pending(conn: &Conn, pid: &str, pending: bool, verified: bool, pairings: &[crate::recv::store::Pairing]) -> bool {
    let link = conn.link(pid).map(|l| {
        (l.trusted, l.expected_secret.as_ref().map(|(_, s)| s.as_str()), crate::access_gate::peer_device_key(l).is_some())
    });
    identity_is_pending(link, pending, verified, pairings)
}

/// The rule behind [`identity_pending`] over the link's `(trusted, bound
/// secret, identity proven)`, `None` when no such link is held. Pure.
pub fn identity_is_pending(
    link: Option<(bool, Option<&str>, bool)>,
    pending: bool,
    verified: bool,
    pairings: &[crate::recv::store::Pairing],
) -> bool {
    if !pending || verified {
        return false;
    }
    link.is_none_or(|(trusted, secret, proven)| !proven && link_is_shaped(trusted, secret, pairings))
}

/// The file offers deferred for `pid`'s identity, taken out: its proof was
/// applied, so they are decided now (the one event that ends the deferral
/// before its grace).
pub fn take_deferred_for<T, I>(deferred: &mut Vec<(String, T, I)>, pid: &str) -> Vec<T> {
    let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(deferred).into_iter().partition(|(p, _, _)| p == pid);
    *deferred = rest;
    mine.into_iter().map(|(_, v, _)| v).collect()
}

#[cfg(test)]
mod identity_pending_tests {
    use super::identity_is_pending;
    use crate::recv::store::Pairing;

    /// A link waits for its hello unless a pairing's secret or the pair proof
    /// already says who it is. The fleet rendezvous secret is no proof: a file
    /// offer on such a link, hello still coming, is held.
    #[test]
    fn a_link_on_the_rendezvous_secret_still_waits_for_its_hello() {
        let pairings = [Pairing::bind([1; 32], "pair-secret".into(), "laptop".into())];
        assert!(identity_is_pending(Some((false, Some("rv-secret"), false)), true, false, &pairings), "the rendezvous secret");
        assert!(identity_is_pending(Some((false, None, false)), true, false, &pairings), "no secret");
        assert!(identity_is_pending(None, true, false, &pairings), "no such link");
        assert!(!identity_is_pending(Some((false, Some("pair-secret"), false)), true, false, &pairings), "a pairing's secret proves it");
        assert!(!identity_is_pending(Some((true, None, false)), true, false, &pairings), "the pair proof");
        assert!(!identity_is_pending(Some((false, None, false)), false, false, &pairings), "no hello coming");
        assert!(!identity_is_pending(Some((false, None, false)), true, true, &pairings), "already verified");
    }

    /// A link whose identity proof is applied waits for nothing more: the
    /// proof names the device and the store says whether it is a sibling. A
    /// stranger's file offer (no fleet hello will verify it) was held the full
    /// grace on every send, its proof applied 2 ms after it was deferred.
    #[test]
    fn a_proven_link_waits_for_no_fleet_hello() {
        assert!(!identity_is_pending(Some((false, None, true)), true, false, &[]), "the identity proof is applied");
        assert!(!identity_is_pending(Some((false, Some("rv-secret"), true)), true, false, &[]), "proven on the rendezvous secret");
    }

    /// The proof's event takes out the offers deferred for that link only.
    #[test]
    fn the_proof_releases_that_links_deferred_offers() {
        let at = std::time::Instant::now();
        let mut d = vec![("a".to_string(), 1, at), ("b".to_string(), 2, at), ("a".to_string(), 3, at)];
        assert_eq!(super::take_deferred_for(&mut d, "a"), vec![1, 3]);
        assert_eq!(d.iter().map(|(p, v, _)| (p.as_str(), *v)).collect::<Vec<_>>(), vec![("b", 2)]);
        assert!(super::take_deferred_for(&mut d, "a").is_empty());
    }
}

/// The dispatch asks the store, and only through the one pair of functions:
/// a hello is never judged by the issuer of its certificate on this device.
#[cfg(all(test, feature = "fleet"))]
mod admission_wiring_tests {
    #[test]
    fn the_hello_handler_admits_through_the_store_question_only() {
        let src = tunlion_source_scan::source!("dispatch/handlers/control_fleet.rs");
        assert!(src.contains("crate::recv::fleet::hello_store_owned("), "the handler asks the store");
        assert!(src.contains("crate::recv::fleet::check_hello("), "the verdict is the one function's");
        assert!(!src.contains(concat!("fleet::verify", "_hello(")), "a certificate issuer decides admission beside the store");
        assert!(!src.contains("store_member_hello("), "the handler builds its own store verdict");
    }
}

#[cfg(test)]
mod rejected_hello_tests {
    use super::*;

    /// A member that refused a hello for an unknown key greets the device
    /// again the moment its store vouches for the key: a dial when no link
    /// holds it, a fresh hello asked on the link that does. Nothing before
    /// that, and an entry the roster and the links forgot is dropped.
    #[test]
    fn a_refused_device_is_greeted_again_when_its_enrolment_arrives() {
        let (ka, kb, kc) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let awaiting: std::collections::HashMap<String, [u8; 32]> =
            [("a".to_string(), ka), ("b".to_string(), kb), ("c".to_string(), kc), ("gone".to_string(), ka)].into();
        let none = regreet_due(&awaiting, |_| false, |p| p == "b", |p| p != "gone", |_| false);
        assert!(none.0.is_empty(), "no enrolment yet: nothing is greeted");
        assert_eq!(none.1, ["gone"], "a pid no link and no roster holds is forgotten");
        let (due, gone) = regreet_due(&awaiting, |k| *k != kc, |p| p == "b", |p| p != "gone", |p| p == "c");
        assert_eq!(due, [("a".to_string(), Regreet::Dial), ("b".to_string(), Regreet::Hello)]);
        assert_eq!(gone, ["c", "gone"], "a pid a verified hello admitted since is forgotten");
        assert!(UNKNOWN_KEY_REFUSAL.contains("waiting for its enrolment"));
    }

    /// A hello that does not verify is dropped only on a sibling link; on a
    /// paired link it is ignored, and the ignoring arm writes notes and
    /// nothing else (no record, principal, proven key, standing or link role).
    #[test]
    fn a_rejected_hello_drops_only_a_sibling_link() {
        for vouched in [false, true] {
            assert_eq!(rejected_hello_action(true, false, vouched), RejectedHello::Drop, "a failing sibling is dropped");
            assert_eq!(rejected_hello_action(false, true, vouched), RejectedHello::Ignore, "another owner's hello on a paired link");
            assert_eq!(rejected_hello_action(false, false, vouched), RejectedHello::Unadmit);
        }
        assert_eq!(rejected_hello_action(true, true, false), RejectedHello::Drop, "an impostor on the fleet channel is dropped");
        assert_eq!(
            rejected_hello_action(true, true, true),
            RejectedHello::KeepForMesh,
            "another owner's device the access mesh counts keeps its link"
        );
        assert_eq!(
            rejected_hello_action(false, false, false),
            RejectedHello::Unadmit,
            "this owner's failing hello ends the paired link's fleet standing"
        );
        let src = tunlion_source_scan::source!("dispatch/handlers/control_fleet.rs");
        let start = src.find("== crate::recv::fleet::RejectedHello::Ignore =>").expect("the ignore arm");
        let arm = &src[start..];
        let end = arm.find("\n                    Err(e) if").expect("the unadmit arm follows");
        let arm = &arm[..end];
        for effect in [
            "drop_link", "link_mut", "admit", "insert(", "remove(", "fleet_standing", "fleet_verified",
            "fleet_pending", "store", "set_peer", "identity_",
        ] {
            assert!(!arm.contains(effect), "the ignore arm changes state ({effect}): {arm}");
        }
        assert!(arm.contains("fleet_hello_note"), "the ignore arm still notes the hello");
        // The mesh-vouched arm: another owner's hello is never admitted and
        // never drops the link; it only says so, in plain words.
        let start = src.find("== crate::recv::fleet::RejectedHello::KeepForMesh =>").expect("the kept-for-mesh arm");
        let arm = &src[start..];
        let arm = &arm[..arm.find("\n                    // A paired link carries").expect("the ignore arm follows")];
        for effect in [
            "drop_link", "link_mut", "admit", "insert(", "remove(", "fleet_standing", "fleet_verified",
            "fleet_pending", "set_peer", "identity_", "queue_gossip", "fleet_step", "with_store", "reload",
        ] {
            assert!(!arm.contains(effect), "the kept-for-mesh arm changes state ({effect}): {arm}");
        }
        // Its one effect: the proved key on the link, for the cut sweep.
        assert_eq!(arm.matches("conn.").count(), 1, "one link effect only: {arm}");
        assert!(arm.contains("conn.bind_mesh_member(&pid, proved)"), "{arm}");
        // The vouching is read from the published snapshot, never the store.
        let decide = &src[src.find("let vouched_key").expect("the vouching")..];
        let decide = &decide[..decide.find("let mesh_vouched").expect("its end")];
        assert!(decide.contains("mesh_vouches_now(") && decide.contains("other_owner_hello("), "{decide}");
        for blocking in ["with_store", "reload", "PersistentAccessStore", "flock", ".open("] {
            assert!(!decide.contains(blocking), "the vouching touches the store on the loop ({blocking})");
        }
        assert!(!arm.contains("say_folded(") && !arm.contains("another owner"), "a member is never met as a stranger: the arm says nothing: {arm}");
        let start = src.find("== crate::recv::fleet::RejectedHello::Unadmit =>").expect("the unadmit arm");
        let arm = &src[start..];
        let arm = &arm[..arm.find("\n                    Err(e) => {").expect("the drop arm follows")];
        assert!(arm.contains("fleet_verified.remove(&pid)") && arm.contains("fleet_standing.forget(&pid)"), "the unadmit arm ends fleet standing: {arm}");
        assert!(!arm.contains("drop_link"), "the unadmit arm keeps the paired link: {arm}");
    }
}

#[cfg(test)]
mod standing_expiry_tests {
    use super::*;
    use crate::shell_gate::link_fixture::{link, StoreHost};
    use std::sync::Arc;

    /// A paired link a hello admitted loses its fleet standing when the
    /// certificate ends (the link stays); one still in date keeps it; a link
    /// no hello admitted has none to lose.
    #[test]
    fn a_paired_link_s_fleet_standing_ends_with_its_certificate() {
        let host: Arc<dyn crate::host::HostServices> = Arc::new(StoreHost { dir: std::env::temp_dir(), me: [5u8; 32] });
        let mut paired = link(host.clone(), Some([6u8; 32]), None);
        paired.trusted = true;
        paired.identity_cert_expires = Some(100);
        let mut fresh = link(host.clone(), Some([7u8; 32]), None);
        fresh.trusted = true;
        fresh.identity_cert_expires = Some(1_000);
        let mut unadmitted = link(host, Some([8u8; 32]), None);
        unadmitted.trusted = true;
        unadmitted.identity_cert_expires = Some(100);
        let links: std::collections::HashMap<String, crate::conn::Link> =
            [("p".to_string(), paired), ("f".to_string(), fresh), ("u".to_string(), unadmitted)].into_iter().collect();
        let verified: std::collections::HashSet<String> = ["p".to_string(), "f".to_string()].into_iter().collect();
        assert_eq!(fleet_standing_expired(&links, &verified, 500), vec!["p".to_string()]);
        assert!(fleet_standing_expired(&links, &verified, 50).is_empty(), "nothing has ended yet");
    }

    /// An adopted link has no fleet standing until a new hello: the adoption
    /// clears it (its certificate end is cleared with its identity, so the
    /// expiry sweep could never end it), and the DirectReady handler does so
    /// right after a successful adoption.
    #[test]
    fn an_adopted_link_has_no_standing_without_a_new_hello() {
        let mut verified: std::collections::HashSet<String> = ["p".to_string(), "q".to_string()].into_iter().collect();
        let mut standing = crate::recv::fleet_bind::Standing::default();
        end_standing_on_adoption(&mut verified, &mut standing, "p");
        assert!(!verified.contains("p") && verified.contains("q"));
        let src = tunlion_source_scan::source!("dispatch/handlers/links.rs");
        let adopted = src.find("if !matches!(verdict, crate::conn::DirectAdoption::Adopted { .. }) {").expect("the adoption");
        let after = &src[adopted..adopted + 600];
        assert!(
            after.contains("end_standing_on_adoption(fleet_verified, fleet_standing, &pid)"),
            "links.rs: an adopted link keeps the fleet standing its old transport earned"
        );
    }
}

#[cfg(test)]
mod fleet_link_on_same_device_tests {
    use super::fleet_link_on_same_device;
    use crate::recv::store::Pairing;

    #[test]
    fn a_fleet_shaped_link_on_another_sid_of_the_same_device_is_evidence() {
        let pairings = [Pairing::bind([1; 32], "pair-secret".into(), "laptop".into())];
        let link = |sid: &str, uid: Option<&str>, trusted: bool, secret: Option<&str>| {
            (
                sid.to_string(),
                uid.map(str::to_string),
                trusted,
                secret.map(str::to_string),
            )
        };
        // Restarted sibling: the old sid holds the fleet-shaped link, the
        // new sid has none yet, both carry the same device uid.
        let links = vec![
            link("sid-old", Some("uid-b"), false, Some("fleet-rv")),
            link("sid-other", Some("uid-c"), false, Some("fleet-rv")),
        ];
        assert!(fleet_link_on_same_device(&links, "sid-new", Some("uid-b"), &pairings));
        // A link on the same sid is the linked case, not this one.
        assert!(!fleet_link_on_same_device(&links, "sid-old", Some("uid-b"), &pairings));
        // Different device, no uid, or a paired/trusted link is no evidence.
        assert!(!fleet_link_on_same_device(&links, "sid-new", Some("uid-z"), &pairings));
        assert!(!fleet_link_on_same_device(&links, "sid-new", None, &pairings));
        assert!(!fleet_link_on_same_device(
            &[link("sid-old", Some("uid-b"), false, Some("pair-secret"))],
            "sid-new",
            Some("uid-b"),
            &pairings,
        ));
        assert!(!fleet_link_on_same_device(
            &[link("sid-old", Some("uid-b"), true, None)],
            "sid-new",
            Some("uid-b"),
            &pairings,
        ));
    }
}
