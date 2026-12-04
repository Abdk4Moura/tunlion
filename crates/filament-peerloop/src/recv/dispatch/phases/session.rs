//! The signaling session tick and the code ceremony's progression.

use super::*;

impl RecvLoop<'_> {
    /// The signaling session tick and the code ceremony's progression (budget
    /// phase `session-tick`).
    pub(in crate::recv::dispatch) async fn session_tick(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref mut sess,
            ref mut loop_budget,
            claim: CodeClaim {
                recv_code_path,
                ref mut recv_pake_done,
                recv_pake_budget,
                ref mut recv_pake_overall_deadline,
                ref mut recv_pake_heard,
                recv_old_peer,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // C30: converge session state (no-op unless diverged/stale/unconfirmed).
        loop_budget.enter("session-tick");
        sess.tick(&sio).await;

        // L1-a ephemeral PAKE progression (recv code path), PER CANDIDATE PEER.
        // For each candidate's ceremony whose link is up: send our SPAKE2 element,
        // then (once K + both DTLS fingerprints exist) the key-confirmation MAC.
        // Each ceremony is independent, so a decoy peer that never replies just
        // sits until ITS budget expires (dropped below), never blocking the real
        // sender's ceremony. The agreed secret is DISCARDED after auth, never
        // stored. Once one peer authenticates (`recv_pake_done`) we stop driving
        // candidates: the sender is settled.
        if recv_code_path && !*recv_pake_done {
            let pids: Vec<String> = st.recv_cers.keys().cloned().collect();
            for pid in pids {
                let send_msg = st
                    .recv_cers
                    .get_mut(&pid)
                    .and_then(|c| c.take_msg_payload());
                if let Some(data) = send_msg {
                    sio.emit("signal", json!({ "to": pid, "data": data }))
                        .await
                        .ok();
                }
                let has_k = st.recv_cers.get(&pid).map(|c| c.has_k()).unwrap_or(false);
                if has_k {
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    if let Some((my_fp, their_fp)) = fps {
                        let conf = st
                            .recv_cers
                            .get_mut(&pid)
                            .and_then(|c| c.take_confirm_payload(&my_fp, &their_fp));
                        if let Some(data) = conf {
                            sio.emit("signal", json!({ "to": pid, "data": data }))
                                .await
                                .ok();
                        }
                    }
                }
            }
        }
        // Per-peer budgets: a candidate whose ceremony never completes within its
        // own budget is dropped INDIVIDUALLY (an unrelated decoy, or an old peer
        // that won't run v2). Dropping it never bails the receive; the real sender
        // keeps its own live budget. Only relevant before someone authenticates.
        if recv_code_path && !*recv_pake_done {
            let now = Instant::now();
            let expired: Vec<String> = st
                .recv_deadlines
                .iter()
                .filter(|(_, dl)| now > **dl)
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in expired {
                st.recv_deadlines.remove(&pid);
                st.recv_cers.remove(&pid);
                st.recv_pending_offers.remove(&pid);
                log.debug(&format!(
                    "recv: candidate {pid} did not authenticate in budget, dropped"
                ));
            }
        }
        // Overall deadline: the backstop. Once we are matched into the sender's
        // room a candidate channel arms this; if NO peer authenticates within it,
        // fail the whole `recv` loudly (a genuinely absent / old sender, mirroring
        // the previous single-budget intent and TUNLION_PAIR_GRACE_SECS) rather
        // than hanging forever.
        if recv_code_path && !*recv_pake_done {
            if let Some(dl) = *recv_pake_overall_deadline {
                if Instant::now() > dl {
                    if recv_old_peer {
                        bail!("{}. Nothing was received.", crate::recv::ceremony::OLD_PEER);
                    }
                    bail!(recv_pake_expired_message(
                        *recv_pake_heard,
                        recv_pake_budget.as_secs()
                    ));
                }
            }
        }
        Ok(())
    }
}
