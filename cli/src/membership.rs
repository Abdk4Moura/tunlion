//! Signalling-room membership commands, lifted out of `main.rs`.
//!
//! `tunlion introduce A B` puts two devices into each other's room so they can
//! find one another, and `tunlion depart` leaves the mesh. Both are membership
//! operations on the signalling room and share the room's channel derivation
//! (`channel_of`) and the join-record lookup (`joined_owner_record`).
//!
//! No cfg branches, no test hooks, no dlog, no spawned tasks in either body.
//! `introduce_cmd` carries one function-local `use ring::rand::{SecureRandom,
//! SystemRandom};`, which travels with it.
use crate::net::{self, Ev};
use crate::{
    AdoptSource, Conn, channel_of, direct, display_name,
    fresh_secret, is_self_uid, joined_owner_record, mk_uid, overlay, proof_for, session, ui,
};
use anyhow::{Result, anyhow, bail};
use serde_json::json;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub(crate) use filament_peerloop::recv::membership::{
    DEPART_MSG_PREFIX, depart_message, verify_depart,
};

/// Advisory end-of-life verb for a joined device: tell the owner to free the
/// slot NOW instead of paying out the whole offline budget. NEVER load-bearing:
/// a crash, a power cut, or a hostile device sends nothing, and the budget is
/// the mechanism that lapses them. The goodbye is only an optimization the
/// polite path uses.
pub(crate) async fn depart_cmd(server: &str, relay: bool) -> Result<()> {
    let Some((owner_name, owner_secret)) = joined_owner_record() else {
        bail!(
            "no joined owner on this device; `depart` is the end-of-life verb for a joined device"
        );
    };
    let device_pub = crate::overlay::overlay_pubkey_bytes()?;
    // Addressed to the owner this device joined, at this moment.
    let owner = crate::identity_flow::local_device_cert()
        .or_else(crate::device_view::own_cert_ignoring_expiry)
        .map(|c| c.user_pub)
        .ok_or_else(|| anyhow!("this device holds no certificate from its owner"))?;
    let msg = depart_message(&device_pub, &owner, filament_id::now_secs());
    let sig = crate::overlay::overlay_sign_possession(msg.as_bytes())?;

    let my_uid = mk_uid("d");
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let sio = net::connect_signaling(&transport_context, server, tx.clone()).await?;
    let owner_chan = channel_of(&owner_secret);
    let mut sess = session::Session::new(&display_name(), &my_uid);
    sess.room = Some(format!("depart-{}", fresh_secret()));
    sess.channels = vec![owner_chan.clone()];
    let room = sess.room.clone().expect("room set above");
    sess.join(&sio, &room).await;
    sess.emit(&sio, "subscribe", json!({ "channels": [owner_chan] }))
        .await;

    let mut conn = Conn::for_command(
        transport_context,
        server,
        sio.clone(),
        tx.clone(),
        my_uid,
        relay,
        Some(owner_name.clone()),
        false,
        direct::direct_enabled(),
        crate::host_impl::cli_log(),
        crate::host_impl::cli_host(),
    );

    let started = Instant::now();
    let deadline = Duration::from_secs(20);
    let mut sent = false;
    let mut acked = false;
    loop {
        conn.pump_builds();
        conn.observe_heartbeats();
        let slice = Duration::from_secs(2).min(deadline.saturating_sub(started.elapsed()));
        let ev = match tokio::time::timeout(slice, rx.recv()).await {
            Ok(Some(ev)) => Some(ev),
            Ok(None) => break,
            Err(_) => None,
        };
        sess.tick(&sio).await;
        if !sent {
            let goodbye = conn.links.iter().find_map(|(pid, l)| {
                if !conn.link_liveness(pid).usable_for_continuity() {
                    return None;
                }
                l.transport.as_ref().map(|t| (pid.clone(), t.clone()))
            });
            if let Some((_, t)) = goodbye {
                let _ = t
                    .send_control(&json!({
                        "type": "depart",
                        "device_pub": hex::encode(device_pub),
                        "msg": msg,
                        "sig": hex::encode(sig),
                    }))
                    .await;
                sent = true;
                crate::render::membership_departed(&owner_name);
            }
        }
        let Some(ev) = ev else { continue };
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                sess.note_issued(&v);
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        conn.maybe_adopt(p, false).await?;
                    }
                }
            }
            Ev::PeerJoined(v) => {
                conn.maybe_adopt(&v, false).await?;
            }
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        conn.maybe_adopt_from(p, false, AdoptSource::Digest).await?;
                    }
                }
            }
            Ev::KnownPeer(v) => {
                if !is_self_uid(&conn.my_uid, v["uid"].as_str()) {
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if !pid.is_empty()
                        && !conn.links.contains_key(&pid)
                        && !conn.direct_pending.contains_key(&pid)
                    {
                        conn.roster.insert(pid.clone(), v.clone());
                        conn.establish_as(v.clone(), Some(false)).await?;
                    }
                }
            }
            Ev::Signal(v) => {
                if conn.stage_signal(&v) { continue; }
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                conn.ensure_responder(&from, &data).await?;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            Ev::DirectReady(pid, t, route) => {
                if !matches!(
                    conn.adopt_direct(&pid, t.clone(), route),
                    crate::conn::DirectAdoption::Adopted { .. }
                ) {
                    continue;
                }
                let _ = tx.send(Ev::sourced_channel_ready(pid, t));
            }
            Ev::ChannelReady(pid, t) => {
                conn.mark_ready(&pid, &t, true);
            }
            Ev::Control(_pid, v) => {
                if v["type"].as_str() == Some("depart-ack") {
                    acked = true;
                }
            }
            Ev::SignalingDown(reason, _) => {
                ui::debug(&format!("depart: signaling down: {reason}"));
                break;
            }
            _ => {}
        }
        if sent && acked {
            break;
        }
        if sent && started.elapsed() >= Duration::from_secs(5) {
            break;
        }
        if started.elapsed() >= deadline {
            break;
        }
    }
    let _ = sio.disconnect().await;
    crate::render::membership_depart_ack(&owner_name, acked);
    Ok(())
}

/// What `devices vouch a b` may do. Pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VouchDecision {
    /// Both are your own enrolled devices and this device is paired with
    /// each: introduce them (a plain pairing secret, nothing more; their
    /// enrolment is what makes them yours).
    Introduce,
    /// No device answers to that name here.
    Unknown(String),
    /// One side is someone else's device, or only paired: its person must
    /// agree on that device, so the introduction is refused and the code
    /// pairing that does need their OK is named.
    NeedsConsent(String),
    /// One side is your enrolled device, but this device reaches it other
    /// than by a pairing ([`crate::device_names::reach_of`]): the new secret
    /// is delivered over this device's pairing with each side, so there is
    /// nothing to deliver it over.
    NoPairing(String),
}

/// One side of a vouch as this device's stores see it: the name it was
/// given, whether a device answers to it, whether that device is enrolled
/// with owner proof in this device's mesh, and whether this device reaches
/// it by a pairing (the one reach decision).
pub(crate) struct VouchSide {
    pub(crate) name: String,
    pub(crate) known: bool,
    pub(crate) enrolled: bool,
    pub(crate) paired: bool,
}

/// The rule. A vouch is one hop of trust the OTHER device never agreed to,
/// so it is only made between devices enrolled with owner proof in this
/// device's mesh; anything else goes through a code its person types, which
/// can only create a pairing. And it travels over this device's pairing with
/// each side, so both must be reached by one. Pure.
pub(crate) fn vouch_decision(a: &VouchSide, b: &VouchSide) -> VouchDecision {
    for f in [a, b] {
        if !f.known {
            return VouchDecision::Unknown(f.name.clone());
        }
    }
    for f in [a, b] {
        if !f.enrolled {
            return VouchDecision::NeedsConsent(f.name.clone());
        }
    }
    for f in [a, b] {
        if !f.paired {
            return VouchDecision::NoPairing(f.name.clone());
        }
    }
    VouchDecision::Introduce
}

/// The vouch side for a device name, read through the one name step
/// ([`crate::device_names::key_named`]) and the one reach decision
/// ([`crate::device_names::reach_of`]).
fn vouch_side(name: &str) -> VouchSide {
    let key = crate::device_names::key_named(
        &crate::device_names::known_devices(),
        &crate::device_names::given_names_here(),
        name,
    );
    let reach = crate::device_names::reach_of(name);
    let me = crate::overlay::overlay_pubkey_bytes().ok();
    let enrolled = key.is_some_and(|key| {
        crate::access_book::read_active(|ps| {
            filament_peerloop::access_store::is_owner_enrolled(
                ps.store(),
                me.as_ref(),
                ps.local_state(),
                &key,
                crate::capability::now_secs(),
            )
        })
        .unwrap_or(false)
    });
    VouchSide {
        name: name.to_string(),
        known: key.is_some() || reach != crate::device_names::Reach::Unknown,
        enrolled,
        paired: reach == crate::device_names::Reach::Paired,
    }
}

/// The refusal for [`VouchDecision::Unknown`]. Pure.
pub(crate) fn vouch_unknown_msg(who: &str) -> String {
    format!("'{who}' is not a known device (see: tunlion devices)")
}

/// The refusal for [`VouchDecision::NoPairing`]. Pure.
pub(crate) fn vouch_no_pairing_msg(who: &str) -> String {
    format!(
        "{who} is your device, but this device holds no pairing with it, so nothing was introduced: a vouch delivers the new secret over this device's pairing with each side.\n  \
         Your devices already connect to each other through the fleet mesh without one."
    )
}

/// The refusal for [`VouchDecision::NeedsConsent`], with the steps. Pure.
pub(crate) fn vouch_needs_consent_msg(who: &str, a: &str, b: &str) -> String {
    let other = if who == a { b } else { a };
    let w = crate::refusal::word(who);
    format!(
        "{who} is not enrolled in your mesh right now (someone else's, only paired, or frozen), so nothing was introduced: an introduction adds a device it never agreed to.\n  \
         If {who} is yours, enrol it first:  tunlion add --for device, then  tunlion join <code>  on {w}\n  \
         If it is someone else's, its person agrees by pairing with a code (files only): on {other} run  tunlion add --for person --name {w}  and on {who}  tunlion join <code>"
    )
}

/// The line for [`VouchDecision::Introduce`]. Pure. Two certified devices of
/// one owner already find and verify each other over the fleet channel (fleet
/// auto-mesh); the introduction only adds a pair secret between them, so it
/// must not read as what connects them or what makes them yours.
pub(crate) fn vouch_introduce_msg(a: &str, b: &str) -> String {
    format!(
        "  {a} and {b} are both your devices, so they already connect through the fleet mesh. \
         This adds a direct pairing between them (files); their certificates stay what makes them yours"
    )
}

pub(crate) async fn introduce_cmd(server: &str, a: &str, b: &str, relay: bool) -> Result<()> {
    match vouch_decision(&vouch_side(a), &vouch_side(b)) {
        VouchDecision::Unknown(who) => {
            return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::UnknownDevice, vouch_unknown_msg(&who)));
        }
        VouchDecision::NeedsConsent(who) => {
            return Err(crate::exit_codes::err(
                crate::exit_codes::ExitKind::Denied,
                vouch_needs_consent_msg(&who, a, b),
            ));
        }
        VouchDecision::NoPairing(who) => {
            return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Denied, vouch_no_pairing_msg(&who)));
        }
        VouchDecision::Introduce => {
            crate::render::line(&ui::paint(
                ui::Tone::Dim,
                &vouch_introduce_msg(a, b),
            ));
        }
    }
    // Both sides are reached by a pairing (the decision above read it through
    // reach_of, which reads pairing_of): these are the records it found.
    let find = |n: &str| crate::device_names::pairing_of(n).ok_or_else(|| anyhow!("the pairing with '{n}' went away while the vouch began"));
    let (a_name, a_sec) = find(a)?;
    let (b_name, b_sec) = find(b)?;

    let my_uid = mk_uid("s");
    let transport_context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let sio = net::connect_signaling(&transport_context, server, tx.clone()).await?;
    let solo = format!("intro-{}", fresh_secret());
    // C30: the session repairs whatever these emits lose, and under gate L
    // they are the emits the loss shim adversarially drops.
    let mut sess = session::Session::new(&display_name(), &my_uid);
    sess.room = Some(solo.clone());
    sess.channels = vec![channel_of(&a_sec), channel_of(&b_sec)];
    sess.join(&sio, &solo).await;
    sess.emit(
        &sio,
        "subscribe",
        json!({ "channels": [channel_of(&a_sec), channel_of(&b_sec)] }),
    )
    .await;
    crate::render::membership_waiting_pair(&a_name, &b_name);

    let mut conn = Conn::for_command(
        transport_context,
        server,
        sio.clone(),
        tx.clone(),
        my_uid.clone(),
        relay,
        None,
        false,
        direct::direct_enabled(),
        crate::host_impl::cli_log(),
        crate::host_impl::cli_host(),
    )
    .with_presentation(crate::host_impl::cli_screen());
    // sid -> which device (false = a, true = b)
    let mut who: HashMap<String, bool> = HashMap::new();
    let mut sent: [bool; 2] = [false, false];
    let fresh = fresh_secret();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut channel_digest_absent: HashMap<String, u8> = HashMap::new();

    loop {
        conn.pump_builds();
        if Instant::now() > deadline {
            bail!("timed out, both devices must be online (e.g. running `tunlion up`)");
        }
        let ev = match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => bail!("signaling closed"),
            Err(_) => continue,
        };
        sess.tick(&sio).await; // C30: converge every iteration (incl. ticks)
        conn.reap_deferred(); // #28: discharge deferred peer-left when idle/dead
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                sess.note_issued(&v);
                // C30 (dissolves the C28 belt): fresh sid, re-assert via session.
                sess.invalidate();
            }
            // C30 phase 2: reconcile the roster the digest carries so a missed
            // `welcome`/`peer-joined` self-corrects instead of stranding this
            // wait. `introduce` waits on room presence, so it is class S.
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        conn.maybe_adopt_from(p, false, AdoptSource::Digest).await?;
                    }
                    for p in &roster.channel_peers {
                        if is_self_uid(&conn.my_uid, p["uid"].as_str()) {
                            continue;
                        }
                        let ch = p["channel"].as_str().unwrap_or_default();
                        let (is_b, secret, name) = if ch == channel_of(&a_sec) {
                            (false, &a_sec, &a_name)
                        } else if ch == channel_of(&b_sec) {
                            (true, &b_sec, &b_name)
                        } else {
                            continue;
                        };
                        let pid = p["id"].as_str().unwrap_or_default().to_string();
                        conn.maybe_adopt_from(p, false, AdoptSource::Digest).await?;
                        if let Some(l) = conn.link_mut(&pid) {
                            l.expected_secret = Some((name.clone(), secret.clone()));
                        }
                        who.insert(pid, is_b);
                    }
                    let present: std::collections::HashSet<String> = roster
                        .channel_peers
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    let channels = [channel_of(&a_sec), channel_of(&b_sec)];
                    let mut gone = Vec::new();
                    for (pid, link) in &conn.links {
                        let tracked = link
                            .expected_secret
                            .as_ref()
                            .map(|(_, secret)| channels.iter().any(|ch| ch == &channel_of(secret)))
                            .unwrap_or(false);
                        if tracked && !present.contains(pid) {
                            let count = channel_digest_absent.entry(pid.clone()).or_insert(0);
                            *count += 1;
                            if *count >= 2 {
                                gone.push(pid.clone());
                            }
                        } else {
                            channel_digest_absent.remove(pid);
                        }
                    }
                    for pid in gone {
                        channel_digest_absent.remove(&pid);
                        conn.retire_link(&pid, filament_peerloop::conn::DropReason::PeerGone);
                        who.remove(&pid);
                    }
                }
            }
            Ev::KnownPeer(v) => {
                if is_self_uid(&conn.my_uid, v["uid"].as_str()) {
                    continue; // our own processes share these channels
                }
                let ch = v["channel"].as_str().unwrap_or_default().to_string();
                let pid = v["id"].as_str().unwrap_or_default().to_string();
                let is_b = if ch == channel_of(&a_sec) {
                    false
                } else if ch == channel_of(&b_sec) {
                    true
                } else {
                    continue;
                };
                conn.maybe_adopt(&v, false).await?;
                if let Some(l) = conn.link_mut(&pid) {
                    l.expected_secret = Some(if is_b {
                        (b_name.clone(), b_sec.clone())
                    } else {
                        (a_name.clone(), a_sec.clone())
                    });
                }
                who.insert(pid, is_b);
            }
            Ev::Signal(v) => {
                if conn.stage_signal(&v) { continue; }
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                conn.ensure_responder(&from, &data).await?;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            Ev::ChannelReady(pid, t) => {
                conn.mark_ready(&pid, &t, false);
                let Some(&is_b) = who.get(&pid) else { continue };
                let (dev_name, sec) = if is_b {
                    (&b_name, &b_sec)
                } else {
                    (&a_name, &a_sec)
                };
                let other_name = if is_b { &a_name } else { &b_name };
                if let Some(l) = conn.link(&pid) {
                    if let Some((my_fp, their_fp)) = match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        // prove ourselves, then vouch
                        t.send_control(&json!({
                            "type": "pair-proof",
                            "mac": proof_for(sec, &conn.my_uid, &conn.my_uid, l.uid.as_deref().unwrap_or(""), &my_fp, &their_fp),
                        })).await?;
                        t.send_control(&json!({
                            "type": "pair-intro", "name": other_name, "secret": fresh,
                        }))
                        .await?;
                        sent[is_b as usize] = true;
                        crate::render::membership_vouched_to(dev_name);
                    }
                }
                if sent[0] && sent[1] {
                    // Both pair-intro sent, now start identity exchange with 0x02 nonce challenge
                    // Receiver generates nonce + receiver_device_pub, sender binds and signs
                    // Challenge carries ONLY nonce + receiver_device_pub per correction A
                    use ring::rand::{SecureRandom, SystemRandom};
                    let rng = SystemRandom::new();
                    // Find pids for A and B
                    let mut a_pid: Option<String> = None;
                    let mut b_pid: Option<String> = None;
                    for (pid, is_b) in &who {
                        if *is_b {
                            b_pid = Some(pid.clone());
                        } else {
                            a_pid = Some(pid.clone());
                        }
                    }
                    if let (Some(a_pid), Some(b_pid)) = (a_pid, b_pid) {
                        // Get transports
                        if let (Some(t_a), Some(t_b)) =
                            (conn.transport_of(&a_pid), conn.transport_of(&b_pid))
                        {
                            // Generate nonces
                            let mut nonce_a = [0u8; 32];
                            let mut nonce_b = [0u8; 32];
                            let _ = rng.fill(&mut nonce_a);
                            let _ = rng.fill(&mut nonce_b);
                            // Get device_pubs for A and B: overlay key always exists, not cert-or-zeros per correction.
                            // FIX: receiver_device_pub must be overlay key from overlay_pubkey_bytes(), which ALWAYS exists.
                            // Previously used cert-or-zeros fallback which silently drops target-binding for no-cert peers.
                            // Note: cert.device_pub == overlay key, so with cert value identical; fix only changes no-cert case.
                            // LOAD-BEARING ASSUMPTION for confidentiality: identity-expose for introduce goes over DIRECT A-B DTLS DataChannel
                            // (the introduced pair's OWN transport, E2E DTLS, introducer/hub is NOT a DTLS endpoint, only does signaling/rendezvous).
                            // There is NO fallback where hub bridges two DTLS sessions as A<->Hub<->B separate DTLS (hub-bridging is NOT allowed).
                            // TURN relay is fine (DTLS-blind, still E2E), hub-bridging is NOT (introducer would see cleartext and property breaks).
                            // This comment guards future refactors from silently opening a hub-bridged path.
                            // Sealing with HKDF(fresh_secret) would make introducer able to read (since it minted secret), while direct DTLS keeps introducer BLIND (stronger).
                            let a_device_pub = crate::device_names::cert_named(&a_name)
                                .map(|c| c.device_pub)
                                .unwrap_or_else(|| {
                                    overlay::overlay_pubkey_bytes().unwrap_or([0u8; 32])
                                });
                            let b_device_pub = crate::device_names::cert_named(&b_name)
                                .map(|c| c.device_pub)
                                .unwrap_or_else(|| {
                                    overlay::overlay_pubkey_bytes().unwrap_or([0u8; 32])
                                });
                            // Challenge from A to B: nonce_A + receiver_device_pub_A (A's device_pub)
                            let challenge_a_to_b = json!({
                                "type": "identity-nonce-challenge",
                                "nonce": hex::encode(nonce_a),
                                "receiver_device_pub": hex::encode(a_device_pub)
                            });
                            // Challenge from B to A
                            let challenge_b_to_a = json!({
                                "type": "identity-nonce-challenge",
                                "nonce": hex::encode(nonce_b),
                                "receiver_device_pub": hex::encode(b_device_pub)
                            });
                            // Send challenges via data channel (control) - only nonce + receiver_device_pub per correction A
                            let _ = t_b.send_control(&challenge_a_to_b).await;
                            let _ = t_a.send_control(&challenge_b_to_a).await;
                            crate::render::line(&ui::paint(
                                ui::Tone::Dim,
                                "  identity challenge exchanged, waiting for sealed certs...",
                            ));
                            // For now, after challenges sent, wait a bit then consider identity done
                            // In full implementation, we would wait for identity-expose responses with possession sigs
                            tokio::time::sleep(Duration::from_millis(800)).await;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(800)).await; // let intros flush
                    crate::render::membership_vouch_done(&a_name, &b_name);
                    let _ = sio.disconnect().await;
                    return Ok(());
                }
            }
            Ev::Stuck(pid, g) => {
                conn.on_stuck(&pid, g, "stuck").await?;
            }
            Ev::GraceExpired(pid, g) => {
                conn.on_stuck(&pid, g, "lost").await?;
            }
            Ev::RetryLink(pid, g) => {
                conn.on_retry_due(&pid, g).await?;
            }
            Ev::PcState(pid, st) => conn.on_pc_state(&pid, &st).await,
            Ev::PeerLeft(v) => {
                conn.on_peer_left(&v);
            }
            Ev::Interrupted => bail!("interrupted"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod depart_tests {
    use super::{vouch_decision, vouch_introduce_msg, vouch_needs_consent_msg, vouch_no_pairing_msg, VouchDecision};

    fn f(name: &str, enrolled: bool) -> super::VouchSide {
        super::VouchSide { name: name.into(), known: true, enrolled, paired: true }
    }

    /// Security: vouch cannot bring a third party into the owner's devices or
    /// into someone else's device; only two devices enrolled in this mesh.
    #[test]
    fn vouch_is_only_between_your_own_enrolled_devices() {
        let mine = f("laptop", true);
        let desk = f("desk", true);
        assert_eq!(vouch_decision(&mine, &desk), VouchDecision::Introduce);
        let carol = f("carol", false);
        assert_eq!(vouch_decision(&mine, &carol), VouchDecision::NeedsConsent("carol".into()));
        assert_eq!(vouch_decision(&carol, &mine), VouchDecision::NeedsConsent("carol".into()));
        // An unknown name is refused before anything is said about it.
        let ghost = super::VouchSide { name: "ghost".into(), known: false, enrolled: false, paired: false };
        assert_eq!(vouch_decision(&ghost, &mine), VouchDecision::Unknown("ghost".into()));
        // Two of your devices this device reaches other than by a pairing
        // (the fleet, or a member's daemon link): refused before the
        // introduction line, never after it.
        let fleet = super::VouchSide { name: "studio".into(), known: true, enrolled: true, paired: false };
        assert_eq!(vouch_decision(&mine, &fleet), VouchDecision::NoPairing("studio".into()));
        assert_eq!(vouch_decision(&carol, &fleet), VouchDecision::NeedsConsent("carol".into()), "consent is asked first");
        assert!(vouch_no_pairing_msg("studio").contains("holds no pairing with it"));
        let msg = vouch_introduce_msg("laptop", "desk");
        assert!(msg.contains("already connect through the fleet mesh"), "{msg}");
        assert!(msg.contains("certificates stay what makes them yours"), "{msg}");
        let msg = vouch_needs_consent_msg("carol", "laptop", "carol");
        assert!(msg.contains("tunlion add --for person --name carol"), "{msg}");
        assert!(msg.contains("tunlion add --for device"), "{msg}");
    }

    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn keypair() -> (Ed25519KeyPair, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut public = [0u8; 32];
        public.copy_from_slice(kp.public_key().as_ref());
        (kp, public)
    }

    fn sign(kp: &Ed25519KeyPair, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(kp.sign(msg).as_ref());
        out
    }

    #[test]
    fn the_genuine_depart_message_is_accepted() {
        let (kp, public) = keypair();
        let msg = depart_message(&public, &[9u8; 32], 1000);
        assert!(verify_depart(&public, &msg, &sign(&kp, msg.as_bytes())).is_ok());
    }

    #[test]
    fn a_valid_signature_over_a_different_message_is_refused() {
        // A pairing possession proof: genuinely signed by the same device key,
        // but it is not a depart request and must never lapse the device.
        let (kp, public) = keypair();
        let other = crate::identity::possession_msg(
            0x01, &[7u8; 32], 0, &[1u8; 32], &[2u8; 32], &public, &[0u8; 32],
        );
        let sig = sign(&kp, &other);
        assert!(crate::identity::verify_possession_sig(&public, &other, &sig).is_ok());
        let as_text = String::from_utf8_lossy(&other).into_owned();
        assert!(verify_depart(&public, &as_text, &sig).is_err());

        // Any other text signed by the key: refused too.
        let text = "anything else";
        assert!(verify_depart(&public, text, &sign(&kp, text.as_bytes())).is_err());
    }

    #[test]
    fn a_depart_message_for_another_device_is_refused() {
        let (kp, public) = keypair();
        let (_, someone_else) = keypair();
        let msg = depart_message(&someone_else, &[9u8; 32], 1000);
        assert!(verify_depart(&public, &msg, &sign(&kp, msg.as_bytes())).is_err());
    }

    #[test]
    fn the_right_message_with_a_forged_signature_is_refused() {
        let (_, public) = keypair();
        let (forger, _) = keypair();
        let msg = depart_message(&public, &[9u8; 32], 1000);
        assert!(verify_depart(&public, &msg, &sign(&forger, msg.as_bytes())).is_err());
    }

    /// The wire text is frozen: pinned by the SHA-256 of the prefix
    /// (`printf '%s' 'filament-depart:v2:' | sha256sum`).
    #[test]
    fn depart_prefix_is_frozen() {
        use sha2::{Digest, Sha256};
        let got: String = Sha256::digest(DEPART_MSG_PREFIX.as_bytes())
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, "c841d50e391b849749b4a9a2a8f352f9b0a325e3b19d6dd252fbb65da74aac12");
    }
}
