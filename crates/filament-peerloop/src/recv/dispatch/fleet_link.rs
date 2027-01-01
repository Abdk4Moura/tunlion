//! Fleet links in the loop: the linked-sibling offer rule, the fleet arm
//! guards (cooldown and the pair-link rule), the binding-epoch standing, the
//! verified-hello admission, and the fleet establishment trace lines.

use super::*;

/// May an unsolicited presence on the fleet channel start a dial or adopt?
/// Only when a verifier is compiled in, the channel is this fleet's, and the
/// peer is not a device the access store froze or removed.
pub fn fleet_presence_allowed(is_fleet_channel: bool, peer_is_cut: bool) -> bool {
    cfg!(feature = "fleet") && is_fleet_channel && !peer_is_cut
}

/// The pair binding a re-dial transport-offer is answered on, when this end
/// holds no direct pending for its sender: the one place that decides
/// whether such an offer starts our attempt at once or is buffered.
///
/// A link that still exists names its own device (`link`, read from the
/// link's verified key). A link that is gone is the case that matters: after
/// a one-sided loss (this end's verdict went Down and the link was dropped)
/// the peer re-dials and its offers used to be buffered here ("no pending
/// yet") until the warm-hold tick started an attempt 10 to 30 s later, on
/// both ends, so re-establishment took 14 to 36 s. The offer names its
/// meeting place (`ch`, the channel of the pair secret it dials on; else the
/// sender's roster channel), and that names a device we hold (`roster`); when
/// this end wants a link to that device (`wanted`: warm-hold holds it, and a
/// daemon holds every online paired device), the
/// offer is answered NOW by starting the attempt it belongs to, event
/// driven. A device we do not want a link to, or a sender we cannot name,
/// is buffered as before.
///
/// Answering grants nothing the warm-hold dial would not: it arms the same
/// `start_direct` on the same held secret, and the link is born only from a
/// handshake that proves that secret.
pub fn redial_offer_binding(
    link: Option<(String, String)>,
    roster: Option<(String, String)>,
    wanted: impl Fn(&str) -> bool,
) -> Option<(String, String)> {
    link.or_else(|| roster.filter(|(name, _)| wanted(name)))
}

/// What the receive dispatch does with a transport-offer from a peer whose
/// pending (if any) is decided by `linked_fleet_offer_action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkedFleetOffer {
    /// A pending already exists for this peer: the offer feeds it. A repeat
    /// offer is a no-op there once the race runs, so nothing is armed twice.
    Feed,
    /// Arm one fleet pending for this offer and feed it. Our sid is the
    /// lower one, so we are the end the fleet adoption arm elects to dial.
    ArmDial,
    /// Arm one fleet pending for this offer and feed it, as the answer to
    /// the peer's dial. Our sid is the higher one: we never dial this peer
    /// on presence, only reply to the offer it already sent, so the two ends
    /// still meet on the peer's single attempt and cannot glare.
    ArmAnswer,
    /// Not the linked-fleet case: keep buffering, as before.
    Buffer,
}

/// A re-dial transport-offer arrived from a fleet sibling we already hold a
/// link to (typically the WebRTC fallback), with no direct pending here. The
/// sibling keeps re-offering on the fleet channel, and before this nothing
/// ever armed a pending to consume it: it was buffered forever and the
/// direct path, which alone carries the fleet-hello channel binding, never
/// formed.
///
/// Arm only when every fact holds: no pending exists, the offer names a
/// meeting place (`ch`) that is exactly this fleet's channel, and either
/// the peer was seen on the fleet channel (`peer_is_fleet_pending`), a
/// fleet-shaped link exists, or the same device already has a fleet-shaped
/// link under another sid (`same_device_fleet_link`). A restarted sibling
/// arrives on a new sid with its old link still half-open on the previous
/// sid, so there is no link for the new sid yet: its presence or its new
/// sid's offer is the event that arms the new attempt, whose verified hello
/// supersedes the old link. A `ch`-less unicast offer and an offer for any
/// other channel keep the old behavior.
///
/// A peer we saw ON THE FLEET CHANNEL counts as fleet-shaped here even when
/// its link still carries a pair expectation. The two ends can file the same
/// peer under different relationships: the peer still holds us as a paired
/// device while we forgot it, so its link keeps the pair expectation, the
/// link was never fleet-shaped, the fleet direct was never armed on either
/// end, and the peer sat with no transport at all until the silence watchdog
/// tore the link down. The fleet relationship is the certificate-proven one,
/// so it wins here.
///
/// A peer the access store knows is frozen or removed never arms or feeds
/// an offer: the owner cut it, so this device does not redial it.
///
/// Arming grants NO authority: the link stays fleet-pending until the fleet
/// hello verifies, and that verification is where a revoked or forgotten
/// device is refused. A peer that was never seen on the fleet channel is not
/// fleet-pending, so a pair-only peer keeps the old behaviour, and a pending
/// still wins earlier, because a pending is fed, not armed.
pub fn linked_fleet_offer_action(
    has_link: bool,
    has_pending: bool,
    offer_ch: Option<&str>,
    fleet_ch: Option<&str>,
    link_is_fleet_shaped: bool,
    peer_is_fleet_pending: bool,
    same_device_fleet_link: bool,
    peer_is_cut: bool,
    my_id: &str,
    pid: &str,
) -> LinkedFleetOffer {
    if peer_is_cut {
        return LinkedFleetOffer::Buffer;
    }
    if has_pending {
        return LinkedFleetOffer::Feed;
    }
    if !(peer_is_fleet_pending
        || same_device_fleet_link
        || (has_link && link_is_fleet_shaped))
    {
        return LinkedFleetOffer::Buffer;
    }
    let on_fleet_channel = match (offer_ch, fleet_ch) {
        (Some(offer), Some(fleet)) => !offer.is_empty() && offer == fleet,
        _ => false,
    };
    if !on_fleet_channel {
        return LinkedFleetOffer::Buffer;
    }
    if my_id < pid {
        LinkedFleetOffer::ArmDial
    } else {
        LinkedFleetOffer::ArmAnswer
    }
}

/// One fleet arm per peer per window.
///
/// The fleet arm sites are driven by repeated events: the server re-pushes the
/// roster on every sync tick, and a sibling re-offers its transport every
/// ~1.2 s. Each arm starts a direct attempt, and a retired attempt leaves a
/// tombstone in the retirement drain, which is bounded (16). Armed without a
/// bound, a handful of peers fill that drain in seconds and then EVERY direct
/// attempt fails closed ("retirement drain capacity full"), which reads as
/// "can't reach the tunlion server" on the whole fleet.
pub fn fleet_arm_allowed(last_armed_at: Option<Instant>, now: Instant, cooldown: Duration) -> bool {
    match last_armed_at {
        Some(at) => now.duration_since(at) >= cooldown,
        None => true,
    }
}

/// A fleet arm must not take over a LEGITIMATE PAIR link.
///
/// `expected_secret` is the secret the link is bound to (a pair secret, or the
/// fleet rendezvous secret, which is never a store entry), `secret_is_held`
/// says whether that secret is still in our device store, and `trusted` is the
/// link's own standing.
///
/// - A link whose secret we STILL hold is a live pair relationship. Arming a
///   fleet direct on it replaces the transport and strips its standing, which
///   breaks the pair path for a device we still know.
/// - A link whose secret we NO LONGER hold is stale: the peer was forgotten or
///   revoked here, so the fleet relationship is exactly what may take it over.
///   This is the restart case the fix is for.
/// - A trusted link with NO secret has unknown standing (a code ceremony, an
///   ephemeral link), so it is left alone.
pub fn fleet_arm_skips_pair_link(
    trusted: bool,
    expected_secret: Option<&str>,
    secret_is_held: bool,
) -> bool {
    match expected_secret {
        Some(_) => secret_is_held,
        None => trusted,
    }
}

/// Does a live PAIR link to `pid` block a fleet arm? The one place every
/// fleet arm site (the roster push, the one-shot dialer's offer, the linked
/// sibling's offer) reads the link and the store for
/// `fleet_arm_skips_pair_link`, so no site can arm over a pair link another
/// site would have left alone. `devices` is the device store as the caller
/// holds it now.
///
/// Residual race, not closed here: the rule reads the link as it is when the
/// fleet event arrives. If the fleet KnownPeer for a device arrives BEFORE its
/// pair KnownPeer, there is no pair link yet to protect, so the fleet arm
/// proceeds and the pair establish that follows meets a fleet-pending link.
///
/// Only a LIVE pair link blocks (proofs/link_manager_model.py R1). A pair link
/// still building, or one whose transport died, carries nothing for the
/// sibling. Blocking on it left a sibling's re-dial offer buffered with no
/// attempt to answer it: a buffered offer is replayed only when a first link
/// installs, so after the sibling restarted the link never came back.
pub fn fleet_arm_blocked_by_pair_link(conn: &Conn, pid: &str, devices: &[(String, String)]) -> bool {
    let link = conn.link(pid);
    let live = conn.link_liveness(pid).answering();
    let trusted = link.map(|l| l.trusted).unwrap_or(false);
    let expected = link.and_then(|l| l.expected_secret.as_ref().map(|(_, s)| s.as_str()));
    // Whether the link's secret is a pairing this device keeps is read from the
    // one set of kept peers, never from the device list directly.
    let kept = conn.kept_warm_peers(devices);
    let held = expected.is_some_and(|s| {
        kept.iter().any(|k| k.dial == crate::conn::WarmDial::Pair && k.secret.as_deref() == Some(s))
    });
    live && fleet_arm_skips_pair_link(trusted, expected, held)
}

/// What a binding epoch rotation does to the fleet standing.
///
/// The binding moved to `installed`, so what an OLDER binding proved is
/// stale. A fleet sibling verified on an older epoch must verify again on the
/// new one: its verdict is dropped and the hello is queued again, otherwise it
/// stays a non-sibling forever (the reset to Delegated would never be undone).
/// A verdict already earned on `installed` is kept: the peer can rotate first
/// and greet us on the new binding before our own rotation is processed, and
/// it will not greet us again (`fleet_bind::Standing`).
pub fn fleet_standing_after_rotation(
    standing: &mut fleet_bind::Standing,
    verified: &mut std::collections::HashSet<String>,
    pending: &mut std::collections::HashSet<String>,
    pid: &str,
    installed: fleet_bind::Epoch,
) -> bool {
    if standing.rotated(pid, installed) && verified.remove(pid) {
        pending.insert(pid.to_string());
        true
    } else {
        false
    }
}

/// The binding epoch of the link installed for `pid` now.
pub fn link_epoch(conn: &Conn, pid: &str) -> Option<fleet_bind::Epoch> {
    conn.link(pid).map(|l| fleet_bind::Epoch {
        generation: l.generation,
        source: l.source,
    })
}

/// What a proof superseded.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Superseded {
    /// Every earlier daemon link this proof superseded: from the proof on,
    /// everything but the sessions already riding it belongs to the
    /// replacement. The receive loop ends its L3 pump and forgets its fleet
    /// state now; the overlay route and every new placement already pass it
    /// by (`Conn::superseded`).
    pub moved: Vec<String>,
    /// The ones no session rode, retired now ([`retire_quiet_superseded`]).
    pub retired: Vec<String>,
}

/// Record every earlier daemon link a proof of `device_pub` on `proven`
/// supersedes, and retire the ones no session rides now
/// ([`retire_quiet_superseded`]). `ridden`: the links an L2 stream (exec,
/// shell, forward, mount) rides now ([`ridden_links`]).
pub fn retire_superseded_daemon_links(
    conn: &mut Conn,
    proven: &str,
    device_pub: &[u8; 32],
    ridden: &HashSet<String>,
) -> Superseded {
    let held: Vec<(String, Option<[u8; 32]>, bool, bool)> = conn
        .links
        .iter()
        .map(|(sid, l)| {
            (
                sid.clone(),
                l.swept_key(),
                l.peer_daemon,
                l.direct_route == filament_transport::lan::ROUTE_LAN,
            )
        })
        .collect();
    let moved: Vec<String> = crate::recv::identity::superseded_daemon_links_lan(&held, proven, device_pub)
        .into_iter()
        .filter(|old| supersede(conn, old, proven))
        .collect();
    let retired = retire_quiet_superseded(conn, ridden);
    Superseded { moved, retired }
}

/// Mark link `old` superseded by the proven link `by` of the same device.
/// THE list of what a superseded link keeps and what moves at the proof;
/// returns whether it was marked (both links installed).
///
/// Keeps, until no session rides it or it stops answering
/// (`retire_quiet_superseded`):
/// - the link itself: its transport, peer connection and heartbeat verdict;
/// - its L2 mux and every stream already on it (exec, shell, forward, mount);
/// - a warm send registered on it, and a sync task on it (cancelled when the
///   link is retired);
/// - its access gate: the sessions on it stay gated by the link's own
///   principal and the store, and a cut still drops it at once (Refused);
/// - its L3 binding facts (`l3_verified`, `l3_seen`) and its L3 name entry:
///   facts about that link's channel and the device's name and address, the
///   same on both links; the route already passes the link by, and both go
///   with the link;
/// - its part in `list-warm` and `devices` online (`proven_peer`): online is
///   about the device, which answers on it.
///
/// Moves to the replacement at the proof:
/// - the overlay route and every new placement and reach: `Conn::is_superseded`
///   takes it out of `with_link_observations` (route_link, warm placement,
///   reach), and the link epoch moves so the route is derived again now;
/// - its L3 datagram pump and its fleet state (pending, verified, standing,
///   deferred offers, unlisted hellos): the receive loop ends and forgets
///   them for every link in `Superseded::moved`.
///
/// A supersession names the exact superseded link: its transport. A new link
/// or transport on that pid is a link of its own, and the mark ends with the
/// link (`Conn::unlink`). The replacement is named by its pid alone
/// ([`supersession_holds`]).
pub fn supersede(conn: &mut Conn, old: &str, by: &str) -> bool {
    if !conn.links.contains_key(by) {
        return false;
    }
    let Some(transport_id) = conn.links.get(old).map(|l| l.transport_id) else {
        return false;
    };
    conn.resil.superseded.insert(old.to_string(), crate::conn::Supersession { transport_id, by: by.to_string() });
    conn.bump_link_epoch();
    true
}

/// THE decision whether a supersession still holds: the superseded link is
/// still the one installed on its pid (`Conn::is_superseded`, its exact
/// transport), and the replacement's pid still holds a link. Pure.
///
/// The replacement is its pid's link, whatever transport it carries. A pid is
/// one far-end process (the restarted daemon), and a link moves to a better
/// transport on the same pid on nearly every connection (WebRTC first, then a
/// hole-punched or relayed QUIC path). The mark used to name the replacement's
/// transport too, so that move ended it: the earlier daemon's link, kept for
/// the exec riding it and still answering until its heartbeat ran out, was the
/// device's link again, and while the replacement's new transport was still
/// proving, `route_link` moved the overlay route back onto the dead daemon's
/// link (macOS network helper, chaos-ping-by-name on 315cd20f9: the peer
/// logged "L3 route to mac-utun moved from link 2Yqg.. to Lly43h.." at the
/// replacement's move to hole-punched QUIC, and the one ping was lost).
pub fn supersession_holds(superseded_installed: bool, replacement_linked: bool) -> bool {
    superseded_installed && replacement_linked
}

/// Retire each superseded daemon link that no session rides, or that no
/// longer answers: make before break. The replacement already carries every new placement; a session
/// already riding the earlier link (a warm exec streaming its output, a
/// shell, a warm send) finishes on it, and the link is retired once it ends.
/// Retiring it at the proof cut such a session mid-stream ("link to 'boxa'
/// died during exec", gate exec-stream W3). A superseded link whose
/// replacement left is no longer superseded: it is the device's link again.
/// The one decision for when a superseded link ends; called at every proof
/// and on every upkeep pass. Returns the retired sids.
pub fn retire_quiet_superseded(conn: &mut Conn, ridden: &HashSet<String>) -> Vec<String> {
    let mut entries: Vec<(String, crate::conn::Supersession)> =
        conn.resil.superseded.iter().map(|(old, s)| (old.clone(), s.clone())).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut retired = Vec::new();
    for (old, s) in entries {
        let by = s.by.clone();
        if !supersession_holds(conn.is_superseded(&old), conn.links.contains_key(&by)) {
            conn.resil.superseded.remove(&old);
            conn.bump_link_epoch();
            continue;
        }
        // Kept for a session only while it answers: a session can finish
        // on a live link, never on one that stopped answering (its bridge
        // must end so the client reattaches over the replacement).
        if conn.link_answers(&old) && (ridden.contains(&old) || crate::l2::warm_send::has_live_session(&old)) {
            continue;
        }
        conn.resil.superseded.remove(&old);
        conn.log.debug(&format!(
            "  {by} proved the device {old} was: retiring the earlier daemon link"
        ));
        conn.retire_link(&old, crate::conn::DropReason::ReplacementProven);
        retired.push(old);
    }
    retired
}

/// The links an L2 stream rides now: each mux with a live stream.
pub async fn ridden_links(muxes: &HashMap<String, std::sync::Arc<crate::l2::Mux>>) -> HashSet<String> {
    let mut out = HashSet::new();
    for (pid, mux) in muxes {
        if mux.live_streams().await > 0 {
            out.insert(pid.clone());
        }
    }
    out
}

/// Record a verified fleet hello: the verdict, stamped with the binding epoch
/// it was earned on, and the link's sibling standing. `verified_name` is
/// resolved by the caller from the PROVEN certificate key, never from a name
/// the peer sent. Returns whether the verdict is new for this pid, and the
/// earlier daemon links it retired.
#[allow(clippy::too_many_arguments)]
pub fn admit_verified_fleet_hello(
    conn: &mut Conn,
    ridden: &HashSet<String>,
    standing: &mut fleet_bind::Standing,
    verified: &mut std::collections::HashSet<String>,
    pid: &str,
    verified_name: Option<String>,
    owner_pub: [u8; 32],
    device_pub: [u8; 32],
    cert_expires: u64,
) -> Result<(bool, Superseded), &'static str> {
    // Which device this link is: the one decision, before anything records it.
    if let Some(why) = crate::identity::binds_another_device(conn, pid, &device_pub) {
        return Err(why);
    }
    let fresh = verified.insert(pid.to_string());
    if let Some(e) = link_epoch(conn, pid) {
        standing.verified(pid, e);
    }
    if let Some(l) = conn.link_mut(pid) {
        l.verified_name = verified_name;
        l.admit_fleet(owner_pub, device_pub, cert_expires);
    }
    let superseded = retire_superseded_daemon_links(conn, pid, &device_pub, ridden);
    Ok((fresh, superseded))
}

/// Forget the loop's fleet state for a link this end is dropping as a
/// duplicate (#965): what the revoked arm clears for a refused link, and what
/// `enforce_peer_not_cut` clears of the L3 announce state. The link itself is
/// dropped by the caller after this. Generic over the stored values so it is
/// testable without building them.
#[allow(clippy::too_many_arguments)]
pub fn forget_dropped_fleet_link<D, U, A, B>(
    pid: &str,
    pending: &mut HashSet<String>,
    verified: &mut HashSet<String>,
    standing: &mut fleet_bind::Standing,
    deferred: &mut Vec<(String, D, Instant)>,
    unlisted: &mut HashMap<String, U>,
    l3_seen: Option<&mut HashMap<String, A>>,
    l3_verified: Option<&mut HashMap<String, B>>,
) {
    pending.remove(pid);
    verified.remove(pid);
    standing.forget(pid);
    deferred.retain(|(p, _, _)| p != pid);
    unlisted.remove(pid);
    if let Some(m) = l3_seen {
        m.remove(pid);
    }
    if let Some(m) = l3_verified {
        m.remove(pid);
    }
}

/// An arm the cooldown refused while nothing was pending: what to arm once
/// the cooldown ends (proofs/link_manager_model.py R3). Recorded with what
/// the refused site knew, so firing it reads nothing from the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwedArm {
    /// The pair re-arm: the device's name and its pair secret.
    Pair { name: String, secret: String },
    /// The fleet arm, on the fleet rendezvous secret.
    Fleet { rv: String },
}

/// What the upkeep tick does with an owed arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwedStep {
    /// Still inside the cooldown: keep it.
    Wait,
    /// Arm now; the attempt replays the buffered offer.
    Fire,
    /// Nothing is owed any more: an attempt is pending, no offer waits, or
    /// a live link already carries the device.
    Drop,
}

/// The owed arm's rule (R3). The cooldown still bounds attempts; it only
/// never strands an offer: once it ends, a buffered offer with no attempt and
/// no live link gets its arm, even if the sibling stopped re-offering. A
/// peer the access store froze or removed is dropped, never fired. Pure.
pub fn owed_arm_step(
    last_armed_at: Option<Instant>,
    now: Instant,
    cooldown: Duration,
    pending: bool,
    offer_buffered: bool,
    link_live: bool,
    peer_is_cut: bool,
) -> OwedStep {
    if peer_is_cut || pending || !offer_buffered || link_live {
        OwedStep::Drop
    } else if fleet_arm_allowed(last_armed_at, now, cooldown) {
        OwedStep::Fire
    } else {
        OwedStep::Wait
    }
}

/// How often the unverified watchdog may speak: once per link, after this long.
pub(super) const FLEET_UNVERIFIED_SAY_SECS: u64 = 20;
/// How long one fleet direct arm per peer is allowed to stand before the next
/// arm site may start another attempt for that peer.
pub(super) const FLEET_ARM_COOLDOWN: Duration = Duration::from_secs(5);

/// The first 8 hex characters of a binding nonce. Nonces travel in the clear,
/// so a prefix is safe to log; it lets two daemons' lines be matched up.
pub(super) fn nonce_prefix(nonce: &[u8]) -> String {
    hex::encode(nonce).chars().take(8).collect()
}

/// What a hello on this transport is bound to: the transport's own exporter,
/// or (a DataChannel) the DTLS fingerprint pair plus a nonce.
pub(super) fn cb_kind(t: &Arc<dyn Transport>) -> &'static str {
    if t.proof_exporter().is_some() {
        "exporter"
    } else {
        "dtls"
    }
}

/// The trace file stops growing at this size, after one final marker line.
pub(super) const FLEET_TRACE_CAP: u64 = 4 * 1024 * 1024;

pub(super) fn fleet_trace_append(sink: Option<&Path>, line: &str) {
    use std::io::Write as _;
    let Some(path) = sink else { return };
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if len >= FLEET_TRACE_CAP {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut record = format!("t_ms={ms} {line}\n");
    if len + record.len() as u64 >= FLEET_TRACE_CAP {
        record = format!("t_ms={ms} trace truncated at {FLEET_TRACE_CAP} bytes\n");
    }
    // One append-mode write per record, so concurrent writers cannot interleave
    // within a line.
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(record.as_bytes());
    }
}

/// One fleet establishment transition, with stable tokens:
/// `fleet pid=<pid> gen=<n> src=<id> step=<step> reason=<..> cb=<..> dev=<..>`.
/// INFO on a daemon (where the gates and an operator read it), debug for a
/// one-shot. `dev` is a device-key prefix (16 hex), `none` when unknown.
#[allow(clippy::too_many_arguments)]
pub(super) fn fleet_step(
    log: &dyn LogSink,
    info: bool,
    sink: Option<&Path>,
    conn: &Conn,
    pid: &str,
    step: &str,
    reason: &str,
    cb: &str,
    dev: &str,
) {
    let (generation, src) = conn
        .link(pid)
        .map(|l| (l.generation.to_string(), format!("{:?}", l.source)))
        .unwrap_or_else(|| ("none".into(), "none".into()));
    let line = format!(
        "fleet pid={pid} gen={generation} src={src} step={step} reason={reason} cb={cb} dev={dev}"
    );
    if info {
        log.say(&line);
    } else {
        log.debug(&line);
    }
    fleet_trace_append(sink, &line);
}

pub(super) fn fleet_hello_note(log: &dyn LogSink, sink: Option<&Path>, line: &str) {
    log.debug(line);
    fleet_trace_append(sink, line);
}

/// The inputs a fleet-hello verdict rested on, in one line: whether the
/// transport supplied an exporter binding, whether our own l3 nonce (the only
/// other source `in_binding` reads) was present, the DTLS fingerprint pair it
/// was combined with, the transport source and how many source changes have
/// cleared this pid's nonce maps, and the name and device key the hello CLAIMS
/// (unverified until the verdict says otherwise).
#[cfg(feature = "fleet")]
#[allow(clippy::too_many_arguments)]
pub(super) fn fleet_hello_context(
    pid: &str,
    t: Option<&Arc<dyn Transport>>,
    cb: bool,
    ours_nonce: bool,
    theirs_nonce: bool,
    fps: Option<&(String, String)>,
    source: Option<net::SourceId>,
    resets: u32,
    v: &Value,
) -> String {
    let exporter = t.is_some_and(|t| t.proof_exporter().is_some());
    let dc = t.is_some_and(|t| t.as_any().is::<net::DataChannelTransport>());
    let cb_from = match (cb, exporter) {
        (false, _) => "none",
        (true, true) => "exporter",
        (true, false) => "ours-l3-nonce",
    };
    let short = |s: &str| s.chars().take(23).collect::<String>();
    let fps = fps
        .map(|(mine, theirs)| format!("{}/{}", short(mine), short(theirs)))
        .unwrap_or_else(|| "none".into());
    let claimed: String = v["name"].as_str().unwrap_or("").chars().take(64).collect();
    let claimed_dev = identity::DeviceCert::from_json(&v["cert"])
        .map(|c| hex::encode(c.device_pub))
        .unwrap_or_else(|| "none".into());
    format!(
        "pid={pid} transport={} cb={cb_from} dc={dc} ours_nonce={ours_nonce} theirs_nonce={theirs_nonce} fps={fps} source={source:?} resets={resets} claimed={claimed:?} claimed_dev={claimed_dev}",
        t.is_some()
    )
}

#[cfg(test)]
mod dropped_duplicate_tests {
    use super::*;

    /// A dropped duplicate leaves none of its fleet state behind, and the
    /// kept link's state is untouched.
    #[test]
    fn a_dropped_duplicate_leaves_no_fleet_state() {
        let mut pending: HashSet<String> = ["dup".into(), "keep".into()].into();
        let mut verified: HashSet<String> = ["dup".into(), "keep".into()].into();
        let mut standing = fleet_bind::Standing::default();
        let mut deferred: Vec<(String, u8, Instant)> = vec![("dup".into(), 1, Instant::now()), ("keep".into(), 2, Instant::now())];
        let mut unlisted: HashMap<String, u8> = [("dup".to_string(), 1u8), ("keep".to_string(), 2u8)].into();
        let mut seen: HashMap<String, u8> = [("dup".to_string(), 1u8), ("keep".to_string(), 2u8)].into();
        let mut l3v: HashMap<String, [u8; 32]> = [("dup".to_string(), [1; 32]), ("keep".to_string(), [2; 32])].into();
        forget_dropped_fleet_link("dup", &mut pending, &mut verified, &mut standing, &mut deferred, &mut unlisted, Some(&mut seen), Some(&mut l3v));
        assert!(!verified.contains("dup") && verified.contains("keep"), "no fleet_verified entry is left for the dropped link");
        assert!(!pending.contains("dup") && pending.contains("keep"));
        assert_eq!(deferred.iter().map(|(p, _, _)| p.as_str()).collect::<Vec<_>>(), vec!["keep"]);
        assert!(!unlisted.contains_key("dup") && !seen.contains_key("dup") && !l3v.contains_key("dup"));
        assert!(unlisted.contains_key("keep") && seen.contains_key("keep") && l3v.contains_key("keep"));
    }
}
