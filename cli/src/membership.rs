//! Signalling-room membership commands, lifted out of `main.rs`.
//!
//! `tunlion depart` leaves the mesh: a membership operation on the signalling
//! room, using the join-record lookup (`joined_owner_record`).
//!
//! No cfg branches, no test hooks, no dlog, no spawned tasks in its body.
use crate::net::{self, Ev};
use crate::{
    AdoptSource, Conn, channel_of, direct, display_name,
    fresh_secret, is_self_uid, joined_owner_record, mk_uid, session, ui,
};
use anyhow::{Result, anyhow, bail};
use serde_json::json;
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

#[cfg(test)]
mod depart_tests {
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
