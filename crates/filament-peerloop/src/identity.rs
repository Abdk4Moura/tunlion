//! Peer identity resolution: what a link PROVED, applied to the link.
//!
//! This function used to live in `cli/src/identity_lifecycle.rs`, next to the
//! challenge/response machinery. It operates on `Link`, and the only host facts
//! it needs (the stored certificate, the persisted principal record, the
//! ceiling, the clock) are read through the link's injected `HostServices`, so
//! it moves with `Link` rather than staying behind.
//!
//! The precedence rule and both fail-closed branches are unchanged.

use crate::conn::Link;
use crate::host::HostServices;
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};

/// Populate link identity from the peer's stored device cert, if the
/// link already has a proof-verified name but identity pubkeys are absent.
/// Cached back onto the link on first successful resolution (resolve-once,
/// not per open).
///
/// The binding model: `verified_name` is set ONLY after a session-bound
/// pair-proof HMAC (proof_for over shared secret + UIDs + fingerprints),
/// so the name is cryptographically bound to this link. `device_cert_for`
/// returns the cert we already verified at pairing (provisional_promote_ok
/// checked device_pub against the overlay transport key at storage time).
/// Together these form a sufficient trust join: a proven name plus the
/// cert trusted-for-that-name. No additional link-level cert-to-transport
/// comparison is needed.
///
/// Fail-closed on: no verified_name, no stored cert, cert expired or
/// otherwise invalid. For a DELEGATED peer "fail closed" cannot be a bare
/// `return`: see `pin_delegated_denied`.
pub fn resolve_peer_identity(link: &mut Link) {
    resolve_peer_identity_in(link, None)
}

/// [`resolve_peer_identity`] against a device store read made off the loop
/// (`conn::StoreView`, when it read identity facts): the stored certificate,
/// ceiling and principal for the link's name come from that read, and from
/// the host only for a name it does not hold. Same rules, same order.
pub fn resolve_peer_identity_in(link: &mut Link, view: Option<&crate::conn::StoreView>) {
    // Precedence rule: a Proven binding must NOT be downgraded to Inferred.
    // The identity-expose handler (possession-sig) sets Proven, and this
    // function (symmetric-secret proof + name->cert lookup) sets Inferred.
    // An Inferred MAY later be upgraded to Proven by identity-expose.
    if link.identity_device_pub.is_some() || link.identity_user_pub.is_some() {
        link.identity_state = IdentityState::Resolved;
        return; // already resolved (any binding, Proven or Inferred, stays)
    }
    if link.verified_name.is_none() {
        return; // no proven name, nothing to resolve
    }
    // The record behind the link is the one that holds the pair secret it
    // proved; its key is the record's own, not a lookup of the name.
    let Some(secret) = link.pair_secret().map(str::to_string) else {
        return;
    };
    let host = link.host.clone();
    let now = host.now_secs();
    let facts = view.and_then(|v| v.identity.as_ref()).and_then(|m| m.get(&secret));
    let bound_key = || host.pairing_by_secret(&secret).map(|p| p.key());
    let ceiling = || match facts {
        Some(f) => f.ceiling.clone(),
        None => bound_key().and_then(|k| host.principal_ceiling_for_key(&k)),
    };
    // A device whose key proves itself on every link (a browser) is never
    // inferred from its record: holding the pair secret is not holding the
    // key. Its identity resolves only when it proves the key on this link.
    let proves_key = match facts {
        Some(f) => f.proves_key,
        None => bound_key().is_some_and(|k| host.pairing_proves_key(&k)),
    };
    if proves_key {
        return;
    }
    let stored = match facts {
        Some(f) => f.cert.clone(),
        None => bound_key().and_then(|k| host.cert_for_key(&k)),
    };
    let Some(cert) = stored else {
        // A record that holds its device's key and no certificate (the code
        // ceremony enrols by the store's signed Enrol, and the record keeps
        // only the key): the record's key is who the link is, inferred from
        // the pair secret exactly as a certificate's key would be. What the
        // device may do is the access engine's, by that key. A delegated
        // record with no certificate stays closed.
        let ceiling = ceiling();
        match bound_key() {
            Some(key) if ceiling.is_none() && facts.is_none_or(|f| f.cert.is_none()) => {
                link.identity_device_pub = Some(key);
                link.identity_binding = BindingStrength::Inferred;
                link.identity_state = IdentityState::Resolved;
            }
            _ => pin_delegated_denied(link, ceiling),
        }
        return;
    };
    if cert.verify(now).is_err() {
        pin_delegated_denied(link, ceiling());
        // An INVITED device whose certificate ran out has ended, and the gate
        // must be able to say so. Leaving the link with no identity made every
        // refusal read "outside the device's invitation ceiling" (the pinned
        // empty ceiling), which sent the user to widen a ceiling that was fine.
        // The key is the record's own, so this names who the link is without
        // trusting anything the peer said; binding stays unproven.
        if ceiling().is_some() {
            link.identity_device_pub = Some(cert.device_pub);
            link.identity_user_pub = Some(cert.user_pub);
            link.identity_cert_expires = Some(cert.expires);
            link.identity_state = IdentityState::Resolved;
        }
        return;
    }
    link.identity_device_pub = Some(cert.device_pub);
    link.identity_user_pub = Some(cert.user_pub);
    link.identity_binding = BindingStrength::Inferred;
    link.identity_state = IdentityState::Resolved;
    let principal = match facts.and_then(|f| f.principal.clone()) {
        Some(p) => p,
        None => host.persisted_principal_for_cert(&cert),
    };
    let deadline = host.principal_deadline(
        cert.expires,
        principal.not_after,
        principal.last_seen,
        principal.max_offline,
    );
    link.identity_cert_expires = Some(deadline);
    // A delegated principal runs on three clocks: cert expiry, an absolute stop
    // time, and an offline budget. `principal_deadline` composes them, and a
    // passed deadline empties the ceiling here (#272).
    link.principal_kind = principal_after_liveness(principal.kind, deadline > now);
}

/// The device key the paired record holding `secret` is bound to: its stored
/// certificate's key, valid or not, read as [`resolve_peer_identity_in`] reads
/// it (the event's store view when it holds that record, else the host). None
/// when the record holds no key.
pub fn record_device_key(
    link: &Link,
    secret: &str,
    view: Option<&crate::conn::StoreView>,
) -> Option<[u8; 32]> {
    record_key(link.host.as_ref(), secret, view)
}

/// [`record_device_key`] read through `host`: the key the paired record
/// holding `secret` names.
fn record_key(host: &dyn crate::host::HostServices, secret: &str, view: Option<&crate::conn::StoreView>) -> Option<[u8; 32]> {
    match view.and_then(|v| v.identity.as_ref()).and_then(|m| m.get(secret)) {
        Some(f) => f.cert.as_ref().map(|c| c.device_pub),
        None => host.pairing_by_secret(secret).map(|p| p.key()),
    }
}

/// Which device a link (or a link about to be one) is, by key.
#[derive(Clone, Copy)]
pub enum DeviceOf<'a> {
    /// A link this end holds.
    Link(&'a str),
    /// A link keyed by a pair secret before it is a link (a LAN link).
    Secret(&'a str),
}

/// THE decision which device a link is, by key: a fleet-admitted sibling is
/// the key it was admitted on; a link paired as a record (or keyed by its
/// pair secret) is the key that record holds, read from the record
/// ([`record_device_key`]), the rule [`binds_another_device`] checks every
/// proof against. None while it has proven no device. One device holds one
/// session whatever local id each of its links carries.
pub fn device_of(conn: &crate::conn::Conn, of: DeviceOf<'_>) -> Option<[u8; 32]> {
    let view = conn.store_view();
    match of {
        DeviceOf::Link(pid) => {
            let l = conn.link(pid)?;
            if matches!(l.principal_kind, PrincipalKind::FleetSibling) {
                return l.identity_device_pub;
            }
            record_key(conn.host.as_ref(), l.pair_secret()?, view.as_deref())
        }
        DeviceOf::Secret(secret) => record_key(conn.host.as_ref(), secret, view.as_deref()),
    }
}

/// Name `link` as the paired record `name`, whose pair secret this link just
/// proved. A device key the link already carries stays only when it is the
/// key that record holds (or the link is a fleet-admitted sibling, which is
/// the key it was admitted on): any other key, or any key on a record that
/// holds none, is dropped with everything derived from it, so resolution
/// reads the record. A matching key keeps its binding.
pub fn name_paired_link(link: &mut Link, name: &str, secret: &str, view: Option<&crate::conn::StoreView>) {
    link.verified_name = Some(name.to_string());
    let Some(carried) = link.identity_device_pub else {
        return;
    };
    if matches!(link.principal_kind, PrincipalKind::FleetSibling)
        || record_device_key(link, secret, view) == Some(carried)
    {
        return;
    }
    link.identity_device_pub = None;
    link.identity_user_pub = None;
    link.identity_binding = BindingStrength::None;
    link.identity_state = IdentityState::Pending;
    link.identity_cert_expires = None;
    link.principal_kind = PrincipalKind::OwnerDevice;
}

/// The pair proof for the record `name` (secret `secret`) verified on
/// `link`: mark it pair-trusted, name it (see [`name_paired_link`]) and
/// resolve its identity from the record. What `on_pair_proof` does with a
/// verified proof.
pub fn admit_pair_proof(
    link: &mut Link,
    name: &str,
    secret: &str,
    view: Option<&crate::conn::StoreView>,
) {
    link.trusted = true;
    link.expected_secret = Some((name.to_string(), secret.to_string()));
    name_paired_link(link, name, secret, view);
    resolve_peer_identity_in(link, view);
}

/// The binding a gate may decide on for `link`. A possession proof binds a
/// key to a link, but on a link that is neither named by a record nor
/// fleet-admitted the proof alone does not stand for a device of this owner:
/// it is reported as Inferred, so it never feeds the same-owner defaults. The
/// key still binds revocation and cuts. Pure.
pub fn gate_binding(link: &Link) -> BindingStrength {
    let authenticated = link.verified_name.is_some()
        || matches!(link.principal_kind, PrincipalKind::FleetSibling);
    match link.identity_binding {
        BindingStrength::Proven if !authenticated => BindingStrength::Inferred,
        b => b,
    }
}

/// The key a link PROVED, for a link whose proof stands for a device of this
/// owner too (`gate_binding`: a proof on an unauthenticated link is only
/// inferred). `None` otherwise. Pure.
pub fn gate_proved_key(link: &Link) -> Option<[u8; 32]> {
    (gate_binding(link) == BindingStrength::Proven).then_some(link.identity_device_pub).flatten()
}

/// The principal a link must carry once liveness is known. `alive` is whether
/// the peer's certificate verifies AND its composed deadline is still ahead.
///
/// A delegated principal that is not alive collapses to an EMPTY ceiling. An
/// owner device passes through unchanged: owner cert semantics are a separate
/// question and this is not the place to answer it.
///
/// Pure on purpose. The bug this closes (#272) lived in the one branch that had
/// no test, so the branch is now reachable without a `Link` or a config dir.
pub fn principal_after_liveness(stored: PrincipalKind, alive: bool) -> PrincipalKind {
    match stored {
        PrincipalKind::Delegated { .. } if !alive => {
            PrincipalKind::Delegated { caps: Vec::new() }
        }
        other => other,
    }
}

/// What a possession proof (`identity-expose`) is decided on: the link's
/// state BEFORE the proof is applied, and the proof itself.
pub struct ProofFacts<'a> {
    /// The link's principal now (set by admission, or by an earlier proof).
    pub current: &'a PrincipalKind,
    /// The device key the link was admitted on, if any.
    pub admitted_device: Option<&'a [u8; 32]>,
    /// The device key the proof names.
    pub proven_device: &'a [u8; 32],
    /// Is the proven key a recognized sibling: a device record carries it, OR,
    /// on a joined device only, the access store holds it as
    /// a member ([`crate::recv::store::DeviceStore::sibling_recognized`]). On a
    /// joined device the store is the authorization fact and the index record
    /// may be missing (a failed or refused index write); on the owner device
    /// only a record counts.
    pub recognized: bool,
    /// The proven certificate's own expiry.
    pub cert_expires: u64,
}

/// The principal, and the deadline for `identity_cert_expires`, a link carries
/// once a possession proof lands on it, or `None` when the proof must be
/// refused.
///
/// A link the fleet hello already admitted as a SIBLING keeps that kind, with
/// its certificate's own expiry, when the proof names the same device key and
/// that key is recognized (recorded, or on a joined device held as a member by
/// the access store). The persisted principal cannot stand in for it: a
/// sibling's index record carries no principal kind and reads back as an owner
/// device, and an unrelated record's deadline is not the sibling's. A proof
/// naming a DIFFERENT key than the admitted one is refused: one link cannot be
/// two devices. A sibling with no admitted key, or a key that is not
/// recognized (on the owner device: has no record), fails closed to an empty
/// ceiling that has already ended.
///
/// Every other link takes the persisted principal, after liveness, and the
/// persisted (composed) deadline, exactly as before. Pure, so the decision is
/// testable without a `Link`.
pub fn principal_after_proof(
    f: &ProofFacts<'_>,
    persisted: PrincipalKind,
    persisted_deadline: u64,
    now: u64,
) -> Option<(PrincipalKind, u64)> {
    if matches!(f.current, PrincipalKind::FleetSibling) {
        return match f.admitted_device {
            Some(k) if k != f.proven_device => None,
            Some(_) if f.recognized => Some((PrincipalKind::FleetSibling, f.cert_expires)),
            _ => Some((PrincipalKind::Delegated { caps: Vec::new() }, 0)),
        };
    }
    Some((
        principal_after_liveness(persisted, persisted_deadline > now),
        persisted_deadline,
    ))
}

/// Which device link `pid` is: the one decision on whether a proof of
/// `device_pub` may bind the link to that key, returning why not, or None
/// when it may. One link cannot be two devices: a fleet-admitted sibling
/// link is the key it was admitted on, and a link with a verified name is the
/// device key that name's RECORD holds (read from the record, never from the
/// link, whose key an earlier proof may have set). A record that holds no key
/// takes none from a proof. Every proof that binds a link's device key asks
/// here: an identity proof (`identity-expose`) and a fleet hello alike.
pub fn binds_another_device(conn: &crate::conn::Conn, pid: &str, device_pub: &[u8; 32]) -> Option<&'static str> {
    if admitted_as_another_device(conn, pid, device_pub) {
        return Some("the certificate names a different device than the sibling admitted on this link");
    }
    let l = conn.link(pid)?;
    if matches!(l.principal_kind, PrincipalKind::FleetSibling) {
        return None;
    }
    l.verified_name.as_deref()?;
    let secret = l.pair_secret()?;
    let view = conn.store_view();
    match record_device_key(l, secret, view.as_deref()) {
        Some(k) if k == *device_pub => None,
        Some(_) => Some("the certificate names a different device than the record this link is paired as"),
        None => Some("this link's paired record holds no certificate; pair again to give it one"),
    }
}

/// Link `pid` was admitted as a sibling on a different device key than the
/// one `cert` names: one link cannot be two devices.
pub fn admitted_as_another_device(conn: &crate::conn::Conn, pid: &str, device_pub: &[u8; 32]) -> bool {
    conn.link(pid).is_some_and(|l| {
        let f = ProofFacts {
            current: &l.principal_kind,
            admitted_device: l.identity_device_pub.as_ref(),
            proven_device: device_pub,
            recognized: true,
            cert_expires: 0,
        };
        principal_after_proof(&f, PrincipalKind::OwnerDevice, 0, 0).is_none()
    })
}

#[cfg(test)]
mod proof_principal_tests {
    use super::*;

    fn facts<'a>(
        current: &'a PrincipalKind,
        admitted: Option<&'a [u8; 32]>,
        proven: &'a [u8; 32],
        recognized: bool,
    ) -> ProofFacts<'a> {
        ProofFacts {
            current,
            admitted_device: admitted,
            proven_device: proven,
            recognized,
            cert_expires: 5_000,
        }
    }

    #[test]
    fn a_proof_keeps_an_admitted_sibling_a_sibling_and_others_unchanged() {
        let k = [7u8; 32];
        let other = [8u8; 32];
        let sib = PrincipalKind::FleetSibling;
        // The decision point: a sibling's record reads back as OwnerDevice with
        // an unrelated deadline; neither replaces the sibling admission, and
        // the deadline is the certificate's own.
        assert_eq!(
            principal_after_proof(&facts(&sib, Some(&k), &k, true), PrincipalKind::OwnerDevice, 0, 100),
            Some((PrincipalKind::FleetSibling, 5_000))
        );
        // A different key on an admitted sibling link is refused outright.
        assert_eq!(
            principal_after_proof(&facts(&sib, Some(&k), &other, true), PrincipalKind::OwnerDevice, 9_000, 100),
            None
        );
        // Positive controls: a non-sibling link takes the persisted principal
        // and deadline, and an expired delegated one still collapses to an
        // empty ceiling.
        let owner = PrincipalKind::OwnerDevice;
        assert_eq!(
            principal_after_proof(&facts(&owner, None, &k, true), PrincipalKind::OwnerDevice, 9_000, 100),
            Some((PrincipalKind::OwnerDevice, 9_000))
        );
        assert_eq!(
            principal_after_proof(
                &facts(&owner, None, &k, true),
                PrincipalKind::Delegated { caps: vec!["transfer".into()] },
                50,
                100
            ),
            Some((PrincipalKind::Delegated { caps: Vec::new() }, 50))
        );
    }

    #[test]
    fn an_unrecognized_sibling_or_one_with_no_admitted_key_fails_closed() {
        let k = [7u8; 32];
        let sib = PrincipalKind::FleetSibling;
        let closed = Some((PrincipalKind::Delegated { caps: Vec::new() }, 0));
        // Neither recorded nor listed: whatever the persisted principal says
        // (an owner device, a live deadline), the link is not kept a sibling
        // and is not owner-equivalent.
        assert_eq!(
            principal_after_proof(&facts(&sib, Some(&k), &k, false), PrincipalKind::OwnerDevice, 9_000, 100),
            closed
        );
        // Admitted without a key: not a state admission produces.
        assert_eq!(
            principal_after_proof(&facts(&sib, None, &k, true), PrincipalKind::OwnerDevice, 9_000, 100),
            closed
        );
    }
}

/// Pin a DELEGATED peer to a ceiling-less principal, which denies every action.
/// A no-op for an owner device, whose semantics are unchanged.
///
/// This is what "fail closed" has to mean on the resolver's early-return paths.
/// A bare `return` was not it (#272): a `Link` is constructed with
/// `PrincipalKind::OwnerDevice`, so leaving the principal untouched left an
/// expired guest looking like an owner device.
fn pin_delegated_denied(link: &mut Link, ceiling: Option<Vec<String>>) {
    if let Some(caps) = ceiling {
        link.principal_kind =
            principal_after_liveness(PrincipalKind::Delegated { caps }, false);
    }
}

/// A browser's record holds its key, but the link proves it: the pair secret
/// (which the page can read) never stands in for the key (which it cannot).
#[cfg(test)]
mod proves_key_tests {
    use super::*;
    use crate::shell_gate::link_fixture::{link, NAME};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    const BROWSER_KEY: &str = include_str!("../../../proofs/browser_key_vectors.json");

    struct Records {
        cert: filament_id::DeviceCert,
        proves_key: bool,
    }

    impl HostServices for Records {
        fn settings_get_str(&self, key: &str) -> Option<String> { crate::host::NoHost.settings_get_str(key) }
        fn pairings(&self) -> Vec<crate::host::Pairing> {
            vec![crate::host::Pairing::bind(self.cert.device_pub, "00".repeat(32), NAME.into())]
        }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { crate::host::NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { crate::host::NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { crate::host::NoHost.channel_of(secret) }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> PathBuf { PathBuf::new() }
        fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
        fn cert_for_key(&self, key: &[u8; 32]) -> Option<filament_id::DeviceCert> {
            (*key == self.cert.device_pub).then(|| self.cert.clone())
        }
        fn pairing_proves_key(&self, key: &[u8; 32]) -> bool {
            *key == self.cert.device_pub && self.proves_key
        }
        fn proves_key_for_secret(&self, secret: &str) -> bool {
            secret == "00".repeat(32) && self.proves_key
        }
    }

    fn resolved(proves_key: bool) -> Link {
        let d: serde_json::Value = serde_json::from_str(BROWSER_KEY).unwrap();
        let cert = filament_id::DeviceCert::from_json(&d["cert"]).unwrap();
        let host: Arc<dyn HostServices> = Arc::new(Records { cert, proves_key });
        let mut l = link(host, None, None);
        l.trusted = true; // the pair proof verified `NAME`
        l.expected_secret = Some((NAME.to_string(), "00".repeat(32)));
        l.identity_binding = BindingStrength::Inferred;
        l.identity_state = IdentityState::Pending;
        resolve_peer_identity(&mut l);
        l
    }

    #[test]
    fn only_a_link_whose_binding_is_proven_gives_a_proved_key() {
        let mut l = resolved(true);
        l.identity_device_pub = Some([7; 32]);
        for binding in [BindingStrength::None, BindingStrength::Inferred] {
            l.identity_binding = binding;
            assert_eq!(l.proved_key(), None, "{binding:?} proves nothing");
            assert!(!l.is_proven());
            assert_eq!(l.claimed_key(), Some([7; 32]), "the claim is still there");
            assert_eq!(gate_proved_key(&l), None);
        }
        l.identity_binding = BindingStrength::Proven;
        assert_eq!(l.proved_key(), Some([7; 32]));
        assert!(l.is_proven());
        // On a link nobody authenticated (no verified name, not a fleet
        // sibling) the proof alone is only inferred for the gate.
        l.verified_name = None;
        l.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
        assert_eq!(gate_proved_key(&l), None);
        l.verified_name = Some("phone".into());
        assert_eq!(gate_proved_key(&l), Some([7; 32]));
    }

    #[test]
    fn only_a_link_that_proved_the_recorded_key_carries_what_is_meant_for_it() {
        let d: serde_json::Value = serde_json::from_str(BROWSER_KEY).unwrap();
        let cert = filament_id::DeviceCert::from_json(&d["cert"]).unwrap();
        let (a, b) = (d["fp_daemon"].as_str().unwrap(), d["fp_browser"].as_str().unwrap());
        let browser = Records { cert: cert.clone(), proves_key: true };
        let host: Arc<dyn HostServices> = Arc::new(Records { cert: cert.clone(), proves_key: true });
        let mut l = link(host, Some(cert.device_pub), None);
        l.expected_secret = Some((NAME.to_string(), "00".repeat(32)));
        l.identity_binding = BindingStrength::Proven;
        l.identity_proven_fps = Some((a.to_string(), b.to_string()));
        let ok = |l: &Link, cur| crate::conn::link_proves_recorded_key(&browser, l, cur);
        assert!(ok(&l, Some((b, a))), "proved, the recorded key, on this link (either order)");
        assert!(!ok(&l, Some((a, "SHA-256 00:11"))), "the same link id, a rebuilt transport: prove again");
        assert!(!ok(&l, None), "fingerprints unknown");
        l.identity_binding = BindingStrength::Inferred;
        assert!(!ok(&l, Some((a, b))), "the pair secret alone");
        l.identity_binding = BindingStrength::Proven;
        l.identity_device_pub = Some([7; 32]);
        assert!(!ok(&l, Some((a, b))), "another key");
        let native = Records { cert, proves_key: false };
        assert!(crate::conn::link_proves_recorded_key(&native, &l, None), "a native record is not gated");
        // The warm send asks the same question, and says why it refuses.
        l.identity_device_pub = Some(browser.cert.device_pub);
        assert_eq!(crate::l2::warm_send::key_refusal(&browser, &l, Some((a, b))), None);
        l.identity_binding = BindingStrength::Inferred;
        assert!(crate::l2::warm_send::key_refusal(&browser, &l, Some((a, b))).is_some());
    }

    #[test]
    fn a_key_that_proves_itself_is_never_inferred_from_its_record() {
        let native = resolved(false);
        assert!(native.identity_device_pub.is_some(), "a native record's key is inferred, as before");
        assert!(crate::access_gate::peer_device_key(&native).is_some());
        let browser = resolved(true);
        assert_eq!(browser.identity_device_pub, None, "the pair secret alone names no key");
        assert_eq!(crate::access_gate::peer_device_key(&browser), None, "no key: the engine refuses");
    }
}

/// A device the code ceremony enrolled: its pairing record holds its key and
/// no certificate. The pair proof names the record, and the record's key is
/// the link's identity (fleet-cert C, D, E: without it a frozen device was
/// refused as unknown, never as frozen).
#[cfg(test)]
mod keyed_record_tests {
    use super::*;
    use crate::shell_gate::link_fixture::{link, NAME};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    const KEY: [u8; 32] = [0x42; 32];

    struct Keyed {
        ceiling: Option<Vec<String>>,
    }

    impl HostServices for Keyed {
        fn settings_get_str(&self, key: &str) -> Option<String> { crate::host::NoHost.settings_get_str(key) }
        fn pairings(&self) -> Vec<crate::host::Pairing> {
            vec![crate::host::Pairing::bind(KEY, "00".repeat(32), NAME.into())]
        }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { crate::host::NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { crate::host::NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { crate::host::NoHost.channel_of(secret) }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> PathBuf { PathBuf::new() }
        fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
        fn cert_for_key(&self, _key: &[u8; 32]) -> Option<filament_id::DeviceCert> { None }
        fn principal_ceiling_for_key(&self, _key: &[u8; 32]) -> Option<Vec<String>> { self.ceiling.clone() }
    }

    fn resolved(ceiling: Option<Vec<String>>) -> Link {
        let host: Arc<dyn HostServices> = Arc::new(Keyed { ceiling });
        let mut l = link(host, None, None);
        l.trusted = true; // the pair proof verified `NAME`
        l.expected_secret = Some((NAME.to_string(), "00".repeat(32)));
        l.identity_binding = BindingStrength::Inferred;
        l.identity_state = IdentityState::Pending;
        resolve_peer_identity(&mut l);
        l
    }

    #[test]
    fn a_record_holding_a_key_and_no_certificate_names_the_link_by_that_key() {
        let l = resolved(None);
        assert_eq!(l.identity_device_pub, Some(KEY));
        assert_eq!(l.identity_binding, BindingStrength::Inferred, "the pair secret infers; it never proves");
        assert_eq!(l.identity_state, IdentityState::Resolved);
        assert_eq!(crate::access_gate::peer_device_key(&l), Some(KEY));
    }

    #[test]
    fn a_delegated_record_with_no_certificate_still_fails_closed() {
        let l = resolved(Some(vec!["transfer".into()]));
        assert_eq!(l.identity_device_pub, None);
        assert!(matches!(l.principal_kind, PrincipalKind::Delegated { .. }));
    }
}
