//! Join an existing access mesh using a `tlk_` auth key token.
//!
//! Runs the challenge-response redemption over a signaling channel derived
//! solely from the key ID, stores verified signed access objects returned in the
//! ack (excluding history), and activates `<config>/access/`.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use filament_transport::TransportContext;
use filament_transport::clock::Instant;
use filament_transport::net::{Ev, connect_signaling_owned};
use serde_json::json;
use tokio::sync::mpsc;
use tunlion_objects::{DeviceKey, Hash};

use crate::access_store::now_utc_secs;
use crate::authkey_access::{
    AUTHKEY_ACK_TYPE, AUTHKEY_CHALLENGE_TYPE, AUTHKEY_DENY_TYPE, AUTHKEY_PART_TYPE, AuthKeyToken,
    accept_redeem_ack_part, apply_redeem_ack, assemble_redeem_ack, authkey_channel,
    check_challenge, device_proof_bytes, make_hello_msg, make_proof_msg,
};
use crate::conn::Conn;
use crate::host::{HostServices, LogSink};
use crate::session::Session;

const ESTABLISH_BUDGET: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinAuthKeyOutcome {
    pub root: Hash,
    pub groups: Vec<String>,
    pub ephemeral: bool,
    pub admitter: Option<String>,
}

fn join_uid() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    // Keep `cli-e-` prefix so joiner sorts below daemon `cli-r-` in signaling role election.
    let salt = crate::secret::fresh_secret();
    format!(
        "cli-e-{}-{}-{:x}",
        salt.get(..8).unwrap_or("00000000"),
        std::process::id(),
        nanos
    )
}

/// The devices seen on the key's channel: only devices that hold the key's
/// record listen there. `reached` is whether a link to one ever came up.
#[derive(Default)]
struct KeyHolders(std::collections::BTreeMap<String, (String, bool)>);

impl KeyHolders {
    fn seen(&mut self, pid: &str, peer: &serde_json::Value) {
        let name = peer["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("a device").to_string();
        self.0.entry(pid.to_string()).or_insert((name, false));
    }
    fn reached(&mut self, pid: &str) {
        if let Some(h) = self.0.get_mut(pid) {
            h.1 = true;
        }
    }
    /// The names of the holders seen whose link never came up, when every
    /// holder seen is one; empty otherwise.
    fn all_unreachable(&self) -> Vec<String> {
        if self.0.is_empty() || self.0.values().any(|(_, r)| *r) {
            return Vec::new();
        }
        let mut names: Vec<String> = self.0.values().map(|(n, _)| n.clone()).collect();
        names.sort();
        names.dedup();
        names
    }
}

/// THE ONE DECISION on why a key join gave up, from what the join saw: a
/// refusal a holder sent, holders that stayed busy, holders seen on the key's
/// channel whose link never came up (the key's device is there but cannot be
/// reached from here), or no holder at all. Every give-up says one of these.
/// Pure.
fn gave_up_reason(refusal: Option<&str>, busy: bool, unreachable: &[String], timeout_secs: u64) -> String {
    if let Some(r) = refusal {
        return r.to_string();
    }
    if busy {
        return format!("the members that can admit this key stayed busy for {timeout_secs}s; try again shortly");
    }
    match unreachable {
        [] => format!(
            "no member answered for this key within {timeout_secs}s: it may have been revoked, or no member that can admit is online"
        ),
        [one] => format!(
            "the device that holds this key, {one}, can't be reached from here; ask its owner to bring it online or make a new key on a device you can reach"
        ),
        many => format!(
            "the devices that hold this key ({}) can't be reached from here; ask their owner to bring one online or make a new key on a device you can reach",
            many.join(", ")
        ),
    }
}

pub async fn join_with_authkey(
    server: &str,
    token: &AuthKeyToken,
    config_dir: &Path,
    self_key: DeviceKey,
    display_name: &str,
    relay: bool,
    timeout: Duration,
    ctx: TransportContext,
    host: Arc<dyn HostServices>,
    log: Arc<dyn LogSink>,
) -> Result<JoinAuthKeyOutcome> {
    if crate::access_store::PersistentAccessStore::exists(config_dir) {
        bail!("this device already belongs to an initialized access mesh");
    }
    let ak_chan = authkey_channel(&token.key_id, &token.public_key()?);
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let signaling = connect_signaling_owned(&ctx, server, tx.clone())
        .await
        .map_err(|e| anyhow!("signaling connection failed: {e}"))?;
    let sio = signaling.client().clone();

    let mut sess = Session::new(display_name, &join_uid());
    sess.room = Some(format!("akjoin-{}", crate::secret::fresh_secret()));
    sess.channels = vec![ak_chan.clone()];
    let room = sess.room.clone().expect("room set above");
    sess.join(&sio, &room).await;
    sess.emit(&sio, "subscribe", json!({ "channels": [ak_chan] }))
        .await;

    let mut conn = Conn::for_command(
        ctx,
        server,
        sio.clone(),
        tx.clone(),
        sess.uid.clone(),
        relay,
        None,
        false,
        filament_transport::direct::direct_enabled(),
        log.clone(),
        host.clone(),
    );

    let started = Instant::now();
    let mut admitter: Option<String> = None;
    let mut hello_sent_pids = std::collections::HashSet::new();
    // The link we answered a challenge on, and the mesh that challenge named:
    // only that link's ack, for that mesh, is applied.
    let mut answered: Option<(String, Hash)> = None;
    let mut refusal: Option<String> = None;
    let mut holders = KeyHolders::default();
    // Members that answered "busy": ask each again after a growing wait.
    let mut busy_retry: std::collections::HashMap<String, (Instant, u32)> =
        std::collections::HashMap::new();
    let mut busy_tries: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    // Parts of an ack too large for one control message, keyed by `part`.
    let mut ack_parts: std::collections::BTreeMap<u64, serde_json::Value> =
        std::collections::BTreeMap::new();

    loop {
        conn.pump_builds();
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            bail!(
                "{}",
                gave_up_reason(refusal.as_deref(), !busy_tries.is_empty(), &holders.all_unreachable(), timeout.as_secs())
            );
        }
        let now = Instant::now();
        let due: Vec<String> = busy_retry
            .iter()
            .filter(|(_, (at, _))| now >= *at)
            .map(|(p, _)| p.clone())
            .collect();
        for p in due {
            busy_retry.remove(&p);
            if answered.is_none() {
                if let Some(t) = conn.transport_of(&p) {
                    let _ = t.send_control(&make_hello_msg(token, &self_key)?).await;
                }
            }
        }
        let slice = Duration::from_secs(2).min(timeout.saturating_sub(elapsed));
        let event = match tokio::time::timeout(slice, rx.recv()).await {
            Ok(Some(ev)) => Some(ev),
            Ok(None) => bail!("signaling channel closed during key join"),
            Err(_) => None,
        };
        sess.tick(&sio).await;
        let Some(event) = event else { continue };
        let Some((event, _)) = conn.stage_event(event) else {
            continue;
        };

        match event {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                sess.note_issued(&v);
            }
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for peer in &roster.channel_peers {
                        if peer["channel"].as_str() == Some(ak_chan.as_str())
                            && !host.is_self_uid(&conn.my_uid, peer["uid"].as_str())
                        {
                            let pid = peer["id"].as_str().unwrap_or_default().to_string();
                            if !pid.is_empty() {
                                holders.seen(&pid, peer);
                            }
                            if !pid.is_empty()
                                && !conn.links.contains_key(&pid)
                                && !conn.direct_pending.contains_key(&pid)
                            {
                                conn.roster.insert(pid.clone(), peer.clone());
                                let _ = tokio::time::timeout(
                                    ESTABLISH_BUDGET,
                                    conn.establish_as(peer.clone(), Some(false)),
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            Ev::KnownPeer(v) => {
                if !host.is_self_uid(&conn.my_uid, v["uid"].as_str())
                    && v["channel"].as_str() == Some(ak_chan.as_str())
                {
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if !pid.is_empty() {
                        holders.seen(&pid, &v);
                    }
                    if !pid.is_empty()
                        && !conn.links.contains_key(&pid)
                        && !conn.direct_pending.contains_key(&pid)
                    {
                        conn.roster.insert(pid.clone(), v.clone());
                        // A link that does not come up is said once, at the
                        // give-up (`gave_up_reason`), naming the holder.
                        match tokio::time::timeout(ESTABLISH_BUDGET, conn.establish_as(v, Some(false))).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => log.debug(&format!("key join: no link to {pid}: {e}")),
                            Err(_) => log.debug(&format!("key join: the link to {pid} did not come up")),
                        }
                    }
                }
            }
            Ev::Signal(v) => {
                if conn.stage_signal(&v) {
                    continue;
                }
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                conn.ensure_responder(&from, &data).await?;
                conn.deliver_sdp_signal(&v).await;
            }
            Ev::DirectReady(pid, transport, route) => {
                if !matches!(
                    conn.adopt_direct(&pid, transport.clone(), route),
                    crate::conn::DirectAdoption::Adopted { .. }
                ) {
                    continue;
                }
                let _ = tx.send(Ev::sourced_channel_ready(pid, transport));
            }
            Ev::ChannelReady(pid, transport) => {
                holders.reached(&pid);
                conn.mark_ready(&pid, &transport, true);
                if hello_sent_pids.insert(pid.clone()) {
                    let hello = make_hello_msg(token, &self_key)?;
                    let _ = transport.send_control(&hello).await;
                }
            }
            Ev::Control(pid, v) => match v.get("type").and_then(|x| x.as_str()) {
                Some(t) if t == AUTHKEY_CHALLENGE_TYPE => {
                    if answered.is_some() {
                        continue;
                    }
                    let Some(transport) = conn.transport_of(&pid) else {
                        continue;
                    };
                    // Checked before anything is signed: an admitter outside
                    // the key's mesh gets nothing from this device.
                    let (root, nonce, at) = match check_challenge(token, &v) {
                        Ok(c) => c,
                        Err(e) => {
                            log.debug(&format!("join key challenge from {pid} ignored: {e}"));
                            refusal = Some(e.to_string());
                            continue;
                        }
                    };
                    let device_sig = host
                        .device_sign_bytes(&device_proof_bytes(&root, &token.key_id, &self_key, nonce, at))
                        .map_err(|e| anyhow!("sign with this device's key: {e}"))?;
                    let proof = token.sign_redemption(&self_key, nonce, at)?;
                    let msg = make_proof_msg(&token.key_id, nonce, at, &proof, &device_sig);
                    admitter = v.get("admitter").and_then(|x| x.as_str()).map(str::to_string);
                    answered = Some((pid.clone(), root));
                    ack_parts.clear();
                    let _ = transport.send_control(&msg).await;
                }
                Some(t) if t == AUTHKEY_PART_TYPE => {
                    let Some((apid, _)) = answered.as_ref() else {
                        continue;
                    };
                    if *apid != pid {
                        continue;
                    }
                    if !accept_redeem_ack_part(&mut ack_parts, &v) {
                        log.say(&format!(
                            "join key ack part from {pid} rejected; discarding the partial reply"
                        ));
                        ack_parts.clear();
                        continue;
                    }
                    let Some(full) = assemble_redeem_ack(&ack_parts) else {
                        continue;
                    };
                    let Some((_, root)) = answered.as_ref() else {
                        continue;
                    };
                    let (groups, ephemeral) =
                        apply_redeem_ack(config_dir, &self_key, root, &full, now_utc_secs())?;
                    return Ok(JoinAuthKeyOutcome {
                        root: *root,
                        groups,
                        ephemeral,
                        admitter,
                    });
                }
                Some(t) if t == AUTHKEY_ACK_TYPE => {
                    let Some((apid, root)) = answered.as_ref() else {
                        continue;
                    };
                    if *apid != pid {
                        continue;
                    }
                    let (groups, ephemeral) =
                        apply_redeem_ack(config_dir, &self_key, root, &v, now_utc_secs())?;
                    return Ok(JoinAuthKeyOutcome {
                        root: *root,
                        groups,
                        ephemeral,
                        admitter,
                    });
                }
                Some(t) if t == AUTHKEY_DENY_TYPE => {
                    let reason = v
                        .get("reason")
                        .and_then(|x| x.as_str())
                        .unwrap_or("join key redemption refused");
                    // "Busy" is temporary: ask that member again after a
                    // growing wait (2 s, doubling to 16 s), and keep listening
                    // for others until the timeout.
                    if reason == crate::authkey_access::BUSY_REASON && answered.is_none() {
                        let n = busy_tries.entry(pid.clone()).or_insert(0);
                        *n += 1;
                        let wait = Duration::from_secs(2u64 << (*n - 1).min(3));
                        busy_retry.insert(pid.clone(), (Instant::now() + wait, *n));
                        continue;
                    }
                    // Otherwise: only devices enrolled with owner proof listen
                    // on a key's channel, and they all decide from the same
                    // records, so one refusal is the answer.
                    bail!("{reason}");
                }
                _ => {}
            },
            Ev::PeerLeft(v) => {
                // A part buffer is only valid for the link it was answered on.
                if v["id"].as_str().is_some_and(|p| {
                    answered.as_ref().is_some_and(|(a, _)| a.as_str() == p)
                }) {
                    ack_parts.clear();
                }
            }
            Ev::SignalingDown(reason, _) => {
                bail!("signaling connection lost during key join: {reason}");
            }
            Ev::Interrupted => bail!("key join cancelled"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod gave_up_tests {
    use super::*;

    /// Fuzz seed 1587: the key was made on a device the joiner could see on
    /// the key's channel but never reach (it was partitioned). The joiner was
    /// told nothing it could act on: link noise ending in `drop_link`, then a
    /// generic "no member answered". The give-up names the device and says
    /// what to do.
    #[test]
    fn a_key_whose_holder_is_seen_but_unreachable_names_it_and_the_remedy() {
        let mut h = KeyHolders::default();
        h.seen("sid-b", &serde_json::json!({"id": "sid-b", "name": "dev-b"}));
        let said = gave_up_reason(None, false, &h.all_unreachable(), 90);
        assert_eq!(
            said,
            "the device that holds this key, dev-b, can't be reached from here; ask its owner to bring it online or make a new key on a device you can reach"
        );
        // One holder reached: not this answer (it was reached; it did not admit).
        h.seen("sid-c", &serde_json::json!({"id": "sid-c", "name": "dev-c"}));
        h.reached("sid-c");
        assert!(h.all_unreachable().is_empty());
        assert!(gave_up_reason(None, false, &h.all_unreachable(), 90).starts_with("no member answered"));
        // A refusal a holder sent, and busy holders, keep their own words.
        assert_eq!(gave_up_reason(Some("this key has expired"), false, &["dev-b".into()], 90), "this key has expired");
        assert!(gave_up_reason(None, true, &["dev-b".into()], 90).contains("stayed busy"));
        // Nobody seen at all.
        assert!(gave_up_reason(None, false, &[], 90).starts_with("no member answered"));
    }

    /// Every give-up of the join loop is the one decision: no other bail
    /// says why the join ended for want of an answer.
    #[test]
    fn the_join_gives_up_only_through_the_one_decision() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("join_authkey.rs"));
        assert_eq!(src.matches("gave_up_reason(refusal.as_deref()").count(), 1, "the timeout says gave_up_reason");
        assert!(!src.contains("context(\"key join establish timed out\")"), "an establish that does not finish is no early exit");
        assert_eq!(src.matches("no member answered for this key").count(), 1, "said only in gave_up_reason");
    }
}
