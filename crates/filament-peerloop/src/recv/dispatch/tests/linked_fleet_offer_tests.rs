//! The linked-fleet re-dial offer decision (`linked_fleet_offer_action`).
//! Live shape: charlie held an installed WebRTC link to bravo, bravo
//! re-offered on the fleet channel once a second, and every offer was
//! buffered with "no pending yet", so the direct path never armed.

use super::{
    fleet_arm_allowed, fleet_arm_skips_pair_link, fleet_standing_after_rotation,
    linked_fleet_offer_action, owed_arm_step, refuse_forgotten_dial, LinkedFleetOffer, OwedStep,
};
use filament_transport::clock::Instant;
use std::time::Duration;

const FLEET: &str = "chan-fleet";
const LOW: &str = "sid-aaa";
const HIGH: &str = "sid-zzz";

#[allow(clippy::too_many_arguments)]
fn decide(
    has_link: bool,
    has_pending: bool,
    offer_ch: Option<&str>,
    fleet_ch: Option<&str>,
    link_is_fleet_shaped: bool,
    peer_is_fleet_pending: bool,
    same_device_fleet_link: bool,
    my_id: &str,
    pid: &str,
) -> LinkedFleetOffer {
    linked_fleet_offer_action(
        has_link,
        has_pending,
        offer_ch,
        fleet_ch,
        link_is_fleet_shaped,
        peer_is_fleet_pending,
        same_device_fleet_link,
        false,
        my_id,
        pid,
    )
}

/// A fleet-channel offer from a linked, fleet-shaped sibling with no
/// pending arms exactly one pending, and which role it takes follows the
/// same sid comparison as the fleet adoption arm: the lower sid is the
/// dialer, the higher sid only answers the offer it was sent.
#[test]
fn a_fleet_offer_on_a_shaped_link_with_no_pending_arms_one() {
    // We are the higher sid: the peer is the elected dialer, we answer.
    assert_eq!(
        decide(true, false, Some(FLEET), Some(FLEET), true, false, false, HIGH, LOW),
        LinkedFleetOffer::ArmAnswer
    );
    // We are the lower sid: we are the elected dialer.
    assert_eq!(
        decide(true, false, Some(FLEET), Some(FLEET), true, false, false, LOW, HIGH),
        LinkedFleetOffer::ArmDial
    );
}

/// Once that pending exists, the identical offer (the sibling re-emits
/// every 1.2 s) is fed into it and never arms a second one, from either
/// role and whatever else is true of the link.
#[test]
fn a_repeat_offer_feeds_the_existing_pending() {
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        for has_link in [false, true] {
            for shaped in [false, true] {
                for ch in [None, Some(FLEET), Some("chan-pair")] {
                    assert_eq!(
                        decide(has_link, true, ch, Some(FLEET), shaped, false, false, me, peer),
                        LinkedFleetOffer::Feed,
                        "a pending peer was re-armed (link={has_link} shaped={shaped} ch={ch:?})"
                    );
                }
            }
        }
    }
}

/// Everything that is not the linked-fleet case keeps buffering: a
/// `ch`-less unicast offer, an offer on another channel, an empty `ch`,
/// no fleet channel of our own, no link, or a link that is not
/// fleet-shaped (a paired or trusted link).
#[test]
fn every_other_offer_still_buffers() {
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        // ch-less unicast offer on a shaped link.
        assert_eq!(
            decide(true, false, None, Some(FLEET), true, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        // Another meeting place (a pair channel) on a shaped link.
        assert_eq!(
            decide(true, false, Some("chan-pair"), Some(FLEET), true, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        // An empty `ch` never matches, even against an empty fleet channel.
        assert_eq!(
            decide(true, false, Some(""), Some(""), true, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        // We are in no fleet.
        assert_eq!(
            decide(true, false, Some(FLEET), None, true, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        // No link to the peer: not this case (the one-shot and
        // known-device arms own it).
        assert_eq!(
            decide(false, false, Some(FLEET), Some(FLEET), true, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        assert_eq!(
            decide(false, false, Some(FLEET), Some(FLEET), false, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
        // A link that is not fleet-shaped.
        assert_eq!(
            decide(true, false, Some(FLEET), Some(FLEET), false, false, false, me, peer),
            LinkedFleetOffer::Buffer
        );
    }
}

/// A peer we saw on the FLEET CHANNEL is fleet-shaped for this decision
/// even when its link still carries a pair expectation. The two ends can
/// file the same peer under different relationships (the peer still holds
/// us as a paired device while we forgot it): the pair expectation kept
/// the link out of the fleet shape, so the fleet direct was never armed on
/// either end, the peer sat with no transport at all, and nothing was ever
/// refused or admitted. The fleet relationship is the certificate-proven
/// one and it wins here.
#[test]
fn a_fleet_pending_peer_arms_the_fleet_direct_despite_a_pair_expectation() {
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        let want = if me < peer {
            LinkedFleetOffer::ArmDial
        } else {
            LinkedFleetOffer::ArmAnswer
        };
        assert_eq!(
            decide(true, false, Some(FLEET), Some(FLEET), false, true, false, me, peer),
            want,
            "a fleet-pending peer on a pair-shaped link was not armed (me={me})"
        );
    }
}

/// The fleet-pending escape does not reach past the other rules: a pending
/// is still fed, and an offer that does not name our fleet channel is
/// still buffered.
#[test]
fn the_fleet_pending_escape_respects_the_other_rules() {
    // A pending peer is fed, never re-armed.
    assert_eq!(
        decide(true, true, Some(FLEET), Some(FLEET), false, true, false, HIGH, LOW),
        LinkedFleetOffer::Feed
    );
    // Another meeting place (a pair channel) is still not the fleet one.
    assert_eq!(
        decide(true, false, Some("chan-pair"), Some(FLEET), false, true, false, HIGH, LOW),
        LinkedFleetOffer::Buffer
    );
    // A ch-less unicast offer is still not the fleet one.
    assert_eq!(
        decide(true, false, None, Some(FLEET), false, true, false, HIGH, LOW),
        LinkedFleetOffer::Buffer
    );
    // A fleet-pending peer needs no link to arm its offer: its old link is
    // half-open on the other sid. The higher sid only answers the dialer.
    assert_eq!(
        decide(false, false, Some(FLEET), Some(FLEET), false, true, false, HIGH, LOW),
        LinkedFleetOffer::ArmAnswer
    );
    assert_eq!(
        decide(false, false, Some(FLEET), Some(FLEET), false, true, false, LOW, HIGH),
        LinkedFleetOffer::ArmDial
    );
    // We are in no fleet, so there is no fleet channel to match.
    assert_eq!(
        decide(true, false, Some(FLEET), None, false, true, false, HIGH, LOW),
        LinkedFleetOffer::Buffer
    );
}

/// A frozen or removed peer never arms or feeds an offer, whatever else is
/// true of the link and the channels.
#[test]
fn a_cut_peer_never_arms_or_feeds_an_offer() {
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        for has_link in [false, true] {
            for has_pending in [false, true] {
                for shaped in [false, true] {
                    for pending_fleet in [false, true] {
                        for same_device in [false, true] {
                            assert_eq!(
                                linked_fleet_offer_action(
                                    has_link,
                                    has_pending,
                                    Some(FLEET),
                                    Some(FLEET),
                                    shaped,
                                    pending_fleet,
                                    same_device,
                                    true,
                                    me,
                                    peer,
                                ),
                                LinkedFleetOffer::Buffer,
                                "a cut peer armed or fed an offer (me={me})"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// The whole input space, so no combination slips between the rules:
/// arm iff !cut && !pending && ch == fleet channel (non-empty) && (the peer
/// is fleet-pending || the same device has another fleet-shaped link ||
/// (has a link && shaped)), feed iff !cut && pending, buffer otherwise; the
/// arm's role is the sid order.
#[test]
fn the_decision_is_exhaustive() {
    let chans = [None, Some(""), Some(FLEET), Some("chan-pair")];
    let fleets = [None, Some(FLEET)];
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        for has_link in [false, true] {
            for has_pending in [false, true] {
                for shaped in [false, true] {
                    for pending_fleet in [false, true] {
                        for same_device in [false, true] {
                            for cut in [false, true] {
                                for ch in chans {
                                    for fleet in fleets {
                                        let got = linked_fleet_offer_action(
                                            has_link,
                                            has_pending,
                                            ch,
                                            fleet,
                                            shaped,
                                            pending_fleet,
                                            same_device,
                                            cut,
                                            me,
                                            peer,
                                        );
                                        let on_fleet =
                                            ch.is_some_and(|c| !c.is_empty()) && ch == fleet;
                                        let want = if cut {
                                            LinkedFleetOffer::Buffer
                                        } else if has_pending {
                                            LinkedFleetOffer::Feed
                                        } else if (pending_fleet
                                            || same_device
                                            || (has_link && shaped))
                                            && on_fleet
                                        {
                                            if me < peer {
                                                LinkedFleetOffer::ArmDial
                                            } else {
                                                LinkedFleetOffer::ArmAnswer
                                            }
                                        } else {
                                            LinkedFleetOffer::Buffer
                                        };
                                        assert_eq!(
                                            got, want,
                                            "link={has_link} pending={has_pending} shaped={shaped} fleet_pending={pending_fleet} same_device={same_device} cut={cut} ch={ch:?} fleet={fleet:?} me={me}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A restarted sibling arrives on a new sid with its half-open link still
/// under the previous sid: there is no link for the new sid and its fleet
/// presence was already retired, but the same device's fleet-shaped link is
/// evidence its offer belongs to the fleet relationship, so the higher sid
/// answers the dialer's offer at once.
#[test]
fn a_same_device_fleet_offer_on_a_new_sid_arms_an_answer() {
    for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
        let want = if me < peer {
            LinkedFleetOffer::ArmDial
        } else {
            LinkedFleetOffer::ArmAnswer
        };
        assert_eq!(
            decide(false, false, Some(FLEET), Some(FLEET), false, false, true, me, peer),
            want,
            "a new sid of a fleet-linked device did not arm its offer (me={me})"
        );
        // It does not bypass the channel rule.
        assert_eq!(
            decide(false, false, Some("chan-pair"), Some(FLEET), false, false, true, me, peer),
            LinkedFleetOffer::Buffer
        );
    }
}

/// The honest "not recognized" answer is owed to a forgotten peer EVEN
/// WHILE we still hold a stale link to it. The link used to suppress the
/// answer, so the forgotten device appeared, never connected, and said
/// nothing about the owner: it waited out its whole window for a reply
/// that was already true.
#[test]
fn a_forgotten_peer_is_refused_despite_a_stale_link() {
    assert!(
        refuse_forgotten_dial(false, true, true),
        "a stale link suppressed the honest refusal"
    );
}
/// The refusal still does not fire for a peer that is not forgotten, and
/// a live direct pending (we are dialing that peer right now, on the same
/// credential) keeps the offer in our own race.
#[test]
fn the_refusal_fires_only_for_a_forgotten_channel() {
    // Not forgotten: nothing to refuse.
    assert!(!refuse_forgotten_dial(false, false, false));
    assert!(!refuse_forgotten_dial(false, true, false));
    // We are dialing this peer right now: its offer is part of our race.
    assert!(!refuse_forgotten_dial(true, false, true));
    assert!(!refuse_forgotten_dial(true, true, true));
    // Forgotten, no pending, no link: the plain case still refuses.
    assert!(refuse_forgotten_dial(false, false, true));
}

/// The fleet arm is bounded: one per peer per window. The arm sites are
/// event-driven (a roster push on every sync tick, a sibling re-offer
/// every ~1.2 s) and each arm starts a direct attempt, so an unbounded arm
/// fills the bounded retirement drain and then EVERY direct attempt fails
/// closed for the whole session.
#[test]
fn the_fleet_arm_is_bounded_per_peer() {
    let start = Instant::now();
    let cooldown = Duration::from_secs(5);
    // A peer we never armed: allowed.
    assert!(fleet_arm_allowed(None, start, cooldown));
    // Armed just now: refused.
    assert!(!fleet_arm_allowed(Some(start), start, cooldown));
    // Still inside the window: refused.
    assert!(!fleet_arm_allowed(
        Some(start),
        start + Duration::from_secs(4),
        cooldown
    ));
    // The window has passed: allowed again.
    assert!(fleet_arm_allowed(
        Some(start),
        start + Duration::from_secs(5),
        cooldown
    ));
}

/// A fleet arm must not take over a live PAIR link, and must still arm
/// for a forgotten one (the secret we no longer hold).
#[test]
fn a_fleet_arm_skips_a_live_pair_link_and_keeps_the_forgotten_one() {
    // A pair secret we still hold: a live pair relationship, skipped.
    assert!(fleet_arm_skips_pair_link(true, Some("pair-secret"), true));
    assert!(fleet_arm_skips_pair_link(false, Some("pair-secret"), true));
    // The same secret, but we no longer hold it: the peer was forgotten or
    // revoked here, so the fleet relationship may take the link over.
    assert!(!fleet_arm_skips_pair_link(true, Some("pair-secret"), false));
    assert!(!fleet_arm_skips_pair_link(false, Some("pair-secret"), false));
    // The fleet rendezvous secret is never a store entry: a fleet link
    // keeps arming.
    assert!(!fleet_arm_skips_pair_link(false, Some("fleet-rv"), false));
    // A trusted link with no secret at all has unknown standing (a code
    // ceremony, an ephemeral link): left alone.
    assert!(fleet_arm_skips_pair_link(true, None, false));
    // An untrusted link with no secret is the secretless fleet shape.
    assert!(!fleet_arm_skips_pair_link(false, None, false));
}

fn epoch(generation: u32) -> super::fleet_bind::Epoch {
    super::fleet_bind::Epoch {
        generation,
        source: filament_transport::net::SourceId::next(),
    }
}

/// A binding epoch rotation drops a fleet verdict earned on an OLDER
/// binding, so the hello runs again on the new one. Without this, a
/// sibling verified on the old binding stays a non-sibling forever.
#[test]
fn a_rotated_binding_re_earns_the_fleet_standing() {
    let (old, new) = (epoch(7), epoch(8));
    let mut standing = super::fleet_bind::Standing::default();
    let mut verified = std::collections::HashSet::new();
    let mut pending = std::collections::HashSet::new();
    verified.insert("sib".to_string());
    standing.verified("sib", old);
    standing.greeted("sib", old);
    assert!(
        fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
        "the rotation did not drop the standing"
    );
    assert!(!verified.contains("sib"), "the stale standing survived");
    assert!(standing.hello_owed("sib", Some(new)), "the stale greeting still counts");
    assert!(pending.contains("sib"), "the hello was not queued again");
    // A peer that was not verified keeps its pending state, and the
    // rotation reports that nothing was standing.
    let mut pending2 = std::collections::HashSet::new();
    pending2.insert("other".to_string());
    assert!(!fleet_standing_after_rotation(
        &mut standing,
        &mut verified,
        &mut pending2,
        "other",
        new
    ));
    assert!(pending2.contains("other"), "the pending state was changed");
}

/// The ordering race: the peer rotates first and greets us on the NEW
/// binding, and we verify that hello before our own rotation is
/// processed. The rotation must keep that verdict (the peer has already
/// greeted us on this binding and will not again), and it must still
/// leave our hello OWED on the new binding (ours was sent on the old one),
/// so the peer gets it and verifies us too. Either half missing is a link
/// that stays unverified on one side for good.
#[test]
fn a_peer_that_rotates_and_greets_first_keeps_its_verdict_and_gets_our_hello() {
    let (old, new) = (epoch(7), epoch(8));
    let mut standing = super::fleet_bind::Standing::default();
    let mut verified = std::collections::HashSet::new();
    let mut pending = std::collections::HashSet::new();
    // Steady state on the old binding: mutual hellos done.
    verified.insert("sib".to_string());
    standing.verified("sib", old);
    standing.greeted("sib", old);
    // The new link is installed and the peer's hello for it verifies
    // BEFORE our rotation runs. "Already greeted" on the old binding does
    // not count here, so the answer-once arm answers it.
    assert!(standing.hello_owed("sib", Some(new)), "a hello from the old binding counted");
    assert!(standing.verified("sib", new), "a verdict on a new binding read as a repeat");
    // Then our rotation is processed.
    assert!(
        !fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
        "a verdict earned on the installed binding was dropped as stale"
    );
    assert!(verified.contains("sib"), "the current verdict was removed");
    assert!(!pending.contains("sib"), "a hello was queued for a verified peer");
    assert!(
        standing.hello_owed("sib", Some(new)),
        "our hello is not owed on the new binding, so the peer never verifies us"
    );
    // Once we greet on the new binding, it is no longer owed: the mutual
    // hello still terminates.
    standing.greeted("sib", new);
    assert!(!standing.hello_owed("sib", Some(new)));
    assert!(
        !fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
        "a repeat rotation event to the same binding changed the standing"
    );
    assert!(!standing.hello_owed("sib", Some(new)));
}

/// No installed link: nothing is owed and nothing is greeted.
#[test]
fn no_installed_link_owes_no_hello() {
    let standing = super::fleet_bind::Standing::default();
    assert!(!standing.hello_owed("sib", None));
    assert!(standing.hello_owed("sib", Some(epoch(1))));
}

/// The restart deadlock (link_manager_model R3): a sibling's re-dial offer
/// arrived while this side was inside its own arm cooldown, with its attempt
/// already gone. The offer was buffered and the arm dropped, the sibling
/// stopped re-offering before the cooldown ended, and nothing ever answered.
/// The arm is owed instead and fires on the first tick after the cooldown.
#[test]
fn an_arm_the_cooldown_refused_is_owed_and_fires_when_it_ends() {
    let cd = Duration::from_secs(5);
    let armed = Instant::now();
    let inside = armed + Duration::from_secs(2);
    let after = armed + Duration::from_secs(6);
    // Inside the cooldown: kept, not fired, not dropped.
    assert_eq!(owed_arm_step(Some(armed), inside, cd, false, true, false, false), OwedStep::Wait);
    // After it, with the offer still buffered and nothing pending: fired,
    // whether or not the sibling is still re-offering.
    assert_eq!(owed_arm_step(Some(armed), after, cd, false, true, false, false), OwedStep::Fire);
    // Nothing owed any more: an attempt is pending, no offer waits, or a live
    // link carries the device.
    assert_eq!(owed_arm_step(Some(armed), after, cd, true, true, false, false), OwedStep::Drop);
    assert_eq!(owed_arm_step(Some(armed), after, cd, false, false, false, false), OwedStep::Drop);
    assert_eq!(owed_arm_step(Some(armed), after, cd, false, true, true, false), OwedStep::Drop);
    // A cut device is never fired, even when the cooldown is over.
    assert_eq!(owed_arm_step(Some(armed), after, cd, false, true, false, true), OwedStep::Drop);
}

/// Both cooldown refusals in the offer handler record the arm as owed, and
/// the upkeep loop fires owed arms. Before, both only logged "armed
/// recently" and the buffered offer was stranded.
#[test]
fn the_cooldown_refusals_owe_their_arm_and_upkeep_fires_it() {
    let signaling = tunlion_source_scan::source!("../handlers/signaling.rs");
    for skipped in ["\"fleet: re-arm for {from} skipped, armed recently\"", "\"fleet: arm for {from} skipped, armed recently\""] {
        let at = signaling.rfind(skipped).unwrap_or_else(|| panic!("{skipped} is gone"));
        let rest = &signaling[at..];
        let close = rest.find("buffering re-dial transport-offer").expect("the offer is buffered after the arm sites");
        assert!(rest[..close].contains("fleet_arm_owed"), "{skipped}: the refused arm is not owed");
    }
    let upkeep = tunlion_source_scan::source!("../phases/upkeep.rs");
    assert!(upkeep.contains("OwedStep::Fire =>"), "upkeep does not fire owed arms");
    let recv_loop = tunlion_source_scan::source!("../recv_loop.rs");
    assert!(recv_loop.contains("self.owed_fleet_arms().await;"), "the owed arms phase does not run");
}
