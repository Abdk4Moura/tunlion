//! Join an existing access mesh using a `tlk_` auth key token.
//!
//! Runs the challenge-response redemption over a signaling channel derived
//! solely from the key ID, stores verified signed access objects returned in the
//! ack (excluding history), and activates `<config>/access/`.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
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
    sess.emit(
        &sio,
        "join",
        json!({
            "room": sess.room.as_ref().expect("room set above"),
            "name": display_name,
            "uid": sess.uid,
        }),
    )
    .await;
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
            if let Some(r) = refusal {
                bail!("{r}");
            }
            if !busy_tries.is_empty() {
                bail!(
                    "the members that can admit this key stayed busy for {}s; try again shortly",
                    timeout.as_secs()
                );
            }
            bail!(
                "no member answered for this key within {}s: it may have been revoked, or no member that can admit is online",
                timeout.as_secs()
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
            Ok(None) => bail!("signaling channel closed during auth key join"),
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
            }
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for peer in &roster.channel_peers {
                        if peer["channel"].as_str() == Some(ak_chan.as_str())
                            && !host.is_self_uid(&conn.my_uid, peer["uid"].as_str())
                        {
                            let pid = peer["id"].as_str().unwrap_or_default().to_string();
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
                    if !pid.is_empty()
                        && !conn.links.contains_key(&pid)
                        && !conn.direct_pending.contains_key(&pid)
                    {
                        conn.roster.insert(pid.clone(), v.clone());
                        tokio::time::timeout(ESTABLISH_BUDGET, conn.establish_as(v, Some(false)))
                            .await
                            .context("auth key join establish timed out")??;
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
                            log.debug(&format!("auth key challenge from {pid} ignored: {e}"));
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
                            "auth key ack part from {pid} rejected; discarding the partial reply"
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
                        .unwrap_or("auth key redemption refused");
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
                bail!("signaling connection lost during auth key join: {reason}");
            }
            Ev::Interrupted => bail!("auth key join cancelled"),
            _ => {}
        }
    }
}
