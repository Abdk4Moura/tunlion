//! Control messages on a link, dispatched by their `type`.

use super::*;

pub(in crate::recv::dispatch) fn cut_control_refusal_frame(v: &Value) -> Value {
    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None);
    let mut f = match v["type"].as_str() {
        Some("shell-bootstrap") => json!({
            "type": "shell-bootstrap-deny",
            "reason": refusal.reason,
        }),
        Some("identity-cert-renew-request") => json!({
            "type": "identity-cert-renew-error",
            "reason": refusal.reason,
        }),
        Some("identity-auth-key-enroll-request") => json!({
            "type": "identity-auth-key-enroll-error",
            "reason": refusal.reason,
        }),
        Some("l2-open" | "mount-open" | "sync-open" | "ssh-sign-request") => {
            let sid = l2::wire_sid(v).unwrap_or(0);
            json!({
                "type": "l2-close",
                "sid": sid,
                "err": refusal.reason,
            })
        }
        _ => json!({
            "type": "link-revoked",
            "reason": refusal.reason,
        }),
    };
    refusal.annotate(&mut f);
    f
}

impl RecvLoop<'_> {
    /// `Ev::Control`: a control message on a link, by its `type`.
    pub(in crate::recv::dispatch) async fn on_control(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) -> Result<Step> {
        let view = self.conn.store_view();
        if let Some(l) = self.conn.link_mut(&pid) {
            if l.identity_device_pub.is_none() && l.verified_name.is_some() {
                crate::identity::resolve_peer_identity_in(l, view.as_deref());
            }
        }
        if let Some(dk) = self.cut_key(&pid) {
            if let Some(t) = self.conn.transport_of(&pid) {
                let f = cut_control_refusal_frame(&v);
                let _ = t.send_control(&f).await;
            }
            let _ = self.enforce_peer_not_cut(&pid, &dk).await;
            return Ok(Step::NextPass);
        }
        Ok(match {
            // A sender reads these link-wide frames too: copy them to any
            // warm send riding this link (`l2::warm_send`).
            l2::warm_send::copy_link_frame(&pid, &v);
            log_ctl_rx(&pid, v["type"].as_str(), self.log.as_ref())
        } {
            // An answer to a warm send's offer belongs to that send, not to
            // this loop: hand it over and act on nothing.
            Some("file-accept" | "file-decline" | "file-pending" | "delivery-ack")
                if l2::warm_send::route_answer(&pid, &v) => Step::Proceed,
            // Local discovery hello: remember the peer's addresses and key.
            // Only from a link whose identity is proven: by its pair secret,
            // or by its verified fleet-hello (`lan_glue::hello_identity`); a
            // fleet link before its certificate, or a code link, is not.
            // Checking the name against devices.json (a read) and storing
            // the addresses (a write, an fsync and a rename of the LAN
            // peer file) wait for the disk: off the loop, in arrival
            // order (StoreLane). Nothing is answered, so nothing waits.
            Some(tunlion_lan::record::HELLO_TYPE) => {
                self.on_lan_hello(pid, v);
                Step::Proceed
            }
            // The post-PAKE promotion's handoff: the sender asks us to move
            // to the direct link at its frame boundary (crate::handoff).
            Some("path-promote" | "path-promoted" | "path-declined" | "path-stay") => {
                self.on_path_message(pid, v).await;
                Step::Proceed
            }
            #[cfg(any(feature = "mesh", feature = "fleet"))]
            Some("l3-nonce") => {
                self.on_l3_nonce(pid, v).await;
                Step::Proceed
            }
            // Fleet auto-mesh: a same-owner device is presenting its
            // certificate. Three things must hold together (fleet.rs): live
            // possession bound to THIS link, a certificate chaining to OUR
            // owner key, and both naming the same device key. Anything less
            // and the link stays unverified, so it never gains a route.
            #[cfg(feature = "fleet")]
            Some(fleet::HELLO) => {
                self.on_fleet_hello(pid, v, event_source).await;
                Step::Proceed
            }
            // A sibling's daemon brokered a private meeting place for one of
            // its one-shots. Join it, so the one-shot meets exactly us.
            //
            // ONLY from a link whose certificate we already verified. The
            // secret grants a meeting place and, on that place, the ordinary
            // known-device proof, so accepting one from an unverified link
            // would let mere presence on the fleet channel manufacture a
            // trusted-looking peering, which is the one thing this design says
            // presence must never buy.
            #[cfg(feature = "fleet")]
            Some("fleet-rendezvous") if self.fleet.fleet_verified.contains(&pid) => {
                self.on_fleet_rendezvous(pid, v).await;
                Step::Proceed
            }
            #[cfg(feature = "mesh")]
            Some("l3-announce") if self.mesh.l3.is_some() => self.on_l3_announce(pid, v).await?,
            // The peer cannot answer our identity challenge (it holds no
            // certificate for its own key, or the challenge named its own
            // key). Identity will not resolve on this link, so the offer
            // hold that waits for it ends now and the offer goes to the
            // normal gate, the same decision the hold reaches on expiry.
            // Without this every code transfer from a device with no
            // identity sat 20 s (RECV_IDENTITY_HOLD_DEADLINE) before its
            // first byte. Only an answer to OUR outstanding nonce counts.
            Some("identity-unavailable") => {
                self.on_identity_unavailable(pid, v).await;
                Step::Proceed
            }
            // #30: respond to identity nonce challenge by producing a
            // possession_sig (0x02) over the peer-provided nonce. The
            // challenger verifies and upgrades our binding to Proven.
            // Receive identity is not a mesh-only feature: the reduced
            // dispatch profile needs it to settle code-transfer identity.
            Some("identity-nonce-challenge") => {
                self.on_identity_nonce_challenge(pid, v).await;
                Step::Proceed
            }
            // #30: received possession-sig from peer after our challenge.
            // Verify, upgrade binding to Proven so capability gates pass.
            // Needed by the dispatch-only Core profile, not just mesh.
            Some("identity-expose") => self.on_identity_expose(pid, v).await?,
            Some("worker-ports") => {
                self.on_worker_ports(v);
                Step::Proceed
            }
            // The WireGuard key exchange (wg_exchange): the initiator's offer
            // and the responder's answer. It rides the control channel
            // because an out-of-band QUIC stream races with tunlion's own
            // stream acceptor: the first version opened one and both ends
            // hung after creating their interface.
            Some("wg-key") => {
                self.on_wg_key(pid, v).await;
                Step::Proceed
            }
            Some("wg-key-ack") => {
                self.on_wg_key_ack(pid, v).await;
                Step::Proceed
            }
            // Certificate renewal. Expiry is the only bound this system has,
            // so renewal is also how removal works: an owner that stops
            // renewing evicts a device without needing to reach it.
            Some("identity-cert-renew-request") => {
                self.on_identity_cert_renew_request(pid).await;
                Step::Proceed
            }
            Some("identity-cert-renew-ack") => {
                self.on_identity_cert_renew_ack(v);
                Step::Proceed
            }
            Some("identity-cert-renew-error") => {
                self.on_identity_cert_renew_error();
                Step::Proceed
            }
            // Auth key enrollment (challenge/response flow)
            Some("identity-auth-key-enroll-request") => {
                self.on_identity_auth_key_enroll_request(pid, v).await;
                Step::Proceed
            }
            Some("identity-auth-key-enroll-response") => {
                self.on_identity_auth_key_enroll_response(pid, v).await;
                Step::Proceed
            }
            Some("depart") => {
                self.on_depart(pid, v);
                Step::Proceed
            }
            Some("roster") => {
                self.on_roster(v);
                Step::Proceed
            }
            Some(crate::authkey_access::AUTHKEY_HELLO_TYPE)
                if self.conn.links.contains_key(&pid) =>
            {
                self.on_authkey_hello(pid, v);
                Step::Proceed
            }
            Some(crate::authkey_access::AUTHKEY_PROOF_TYPE)
                if self.conn.links.contains_key(&pid) =>
            {
                self.on_authkey_proof(pid, v);
                Step::Proceed
            }
            Some(crate::authkey_access::AUTHKEY_DENY_TYPE)
                if self.conn.links.contains_key(&pid) =>
            {
                // A member ended this device's membership: wait before
                // adopting that member's presence again (doubling, capped).
                if let Some(uid) = self.conn.link(&pid).and_then(|l| l.uid.clone()) {
                    crate::recv::dispatch::note_mesh_backoff(
                        &mut self.reads.mesh_backoff,
                        &uid,
                        Instant::now(),
                    );
                }
                Step::Proceed
            }
            Some(crate::authkey_access::AUTHKEY_DEPART_TYPE)
                if self.conn.links.contains_key(&pid) =>
            {
                self.on_authkey_depart(pid, v);
                Step::Proceed
            }
            Some(crate::own_enrol::ASK_TYPE) if self.conn.links.contains_key(&pid) => {
                self.on_own_ask(pid, v);
                Step::Proceed
            }
            Some(crate::own_enrol::BUNDLE_TYPE) if self.conn.links.contains_key(&pid) => {
                self.on_own_bundle(pid, v);
                Step::Proceed
            }
            Some(
                crate::access_store::GOSSIP_FP_TYPE
                | crate::access_store::GOSSIP_BUCKETS_TYPE
                | crate::access_store::GOSSIP_HASHES_TYPE
                | crate::access_store::GOSSIP_WANT_TYPE
                | crate::access_store::GOSSIP_OBJS_TYPE,
            ) if self.conn.links.contains_key(&pid) => {
                self.on_object_gossip(pid, v);
                Step::Proceed
            }
            _ if !self.conn.links.contains_key(&pid) => Step::Proceed,
            // A peer whose pair-proof FAILED here (forgotten, or never
            // paired) and that has proven no other identity since: refuse
            // every shell-class open with that fact, ahead of the serving
            // and capability arms below. Those would answer "serving is off"
            // or "no grant", and either sends the user to a fix that cannot
            // apply to a device this machine does not know.
            Some(
                ty @ ("exec-open" | "pty-open" | "l2-open" | "mount-open" | "ssh-sign-request"
                | "shell-bootstrap"),
            ) if self.revoke.unrecognized_pids.contains(&pid)
                && self.conn.link(&pid).is_some_and(|l| l.verified_name.is_none()) => self.on_unrecognized_open(ty, pid, &v).await?,
            // Warm-reuse liveness: the acceptor confirmed a stream WE initiated
            // (a warm `open`) is connected end to end. Route it to the mux so
            // verify_first_frame passes even for a client-speaks-first service
            // (HTTP, DB clients) that sends no bytes until we do, instead of the
            // verify window expiring and a HEALTHY link being dropped as a zombie
            // (which made every warm `forward` fall to a cold link). See
            // l2::Mux::on_open_ack.
            // NOT gated on `l2_enabled`, for the reason spelled out on the
            // `l2-close` arm just below: `l2_enabled` answers "will I ACCEPT
            // inbound opens", and an ack is the peer ANSWERING an open WE sent.
            // The gate was applied here anyway, so on a delegate daemon (L2 off
            // unless it serves shells) a warm `forward` to a client-speaks-first
            // service never heard its ack, the verify window expired, and a
            // healthy link was dropped as a zombie and replaced by a cold one.
            // Same defect as the `l2-close` guard in handle_forward_open, one
            // arm away; the mux only acts on an ack for a sid it opened.
            // The peer's receive loop says what its end of this link is:
            // remember whether it is the device's daemon, so warm reuse
            // places requests only on its daemon's link (link_manager::
            // serves_requests). Routing only: it grants nothing.
            Some("caps") => {
                self.conn.note_peer_caps(&pid, &v);
                Step::Proceed
            }
            // `reach` liveness: answer a peer's ping on this link, and wake
            // our own waiting probe when its pong comes back. Not gated on
            // L2: it opens nothing and only proves this end is here.
            Some("reach-ping") => {
                self.on_reach_ping(pid, v, event_source).await;
                Step::Proceed
            }
            // Lockdown across the owner's own devices: a challenge and an
            // approval, answered only to a proven same-owner sibling (even
            // while locked down: they open nothing), its answers handed to the
            // request waiting for them, and a sibling's state, information
            // only.
            Some(crate::lockdown_remote::CHALLENGE_REQ) | Some(crate::lockdown_remote::OFF) => {
                let sibling = self.fleet.fleet_verified.contains(&pid)
                    && self.conn.link(&pid).is_some_and(|l| l.fleet_admitted());
                let device = self.host.device_pubkey_bytes();
                let off = v["type"] == crate::lockdown_remote::OFF;
                let answer = if !off {
                    // Bound to this link; the quota is per proven device
                    // key, not per link: a sibling with several links
                    // counts once.
                    let requester = crate::lockdown_remote::requester(
                        self.conn.link(&pid).and_then(|l| l.identity_device_pub),
                        &pid,
                    );
                    crate::lockdown_remote::challenge_answer(sibling, device, &pid, &requester, &v)
                } else {
                    // The challenge must be one issued to this link: a nonce
                    // another link drew cannot be spent here.
                    let host = self.host.clone();
                    let approval = v.get("approval").cloned();
                    crate::lockdown_remote::off_answer(
                        sibling,
                        device,
                        &v,
                        || host.approve_lockdown_off(approval.as_ref(), Some(&pid)),
                        crate::access_gate::lockdown,
                    )
                };
                if let Some(t) = self.conn.transport_of(&pid) {
                    let _ = t.send_control(&answer).await;
                }
                // Only an answer that says lockdown is off now is an approval.
                if off && answer.get("refused").is_none() && answer["lockdown"] == false {
                    self.log.say("lockdown off: approved by the owner from one of their own devices");
                    crate::lockdown_remote::send_state(&*self.conn, &self.fleet.fleet_verified).await;
                }
                Step::Proceed
            }
            // "Ask my phone": owner asks and their replies, between proven
            // same-owner siblings only, each checked against the link's
            // proven device key (owner_ask/link.rs). They open nothing.
            Some(crate::owner_ask::link::ASK)
            | Some(crate::owner_ask::link::WITHDRAW)
            | Some(crate::owner_ask::link::REPLY)
            | Some(crate::owner_ask::link::ACK) => {
                use crate::owner_ask::link;
                let sibling = self.fleet.fleet_verified.contains(&pid)
                    && self.conn.link(&pid).is_some_and(|l| l.fleet_admitted());
                let peer = self.conn.link(&pid).and_then(crate::access_gate::peer_device_key);
                let (Some(peer), Some(me), true) = (peer, self.host.device_pubkey_bytes(), sibling) else {
                    return Ok(Step::Proceed);
                };
                // A per-link budget, and repeats and floods settled in
                // memory, before any store work; the store work itself runs
                // off this loop.
                if !link::admit_frame(&peer) {
                    return Ok(Step::Proceed);
                }
                let dir = self.host.config_dir();
                let kind = v["type"].as_str().unwrap_or_default().to_string();
                let mut ask_id = None;
                if kind == link::ASK {
                    match link::admit_ask(&peer, &v) {
                        link::Admit::Go(id) => ask_id = Some(id),
                        link::Admit::Drop(_) => return Ok(Step::Proceed),
                        link::Admit::Flood(n) => {
                            let who = self.conn.link_peer_name(&pid).unwrap_or_else(|| "a device".into());
                            self.log.say(&format!("owner asks from {who}: past the bound, counted ({n} more)"));
                            let _ = tokio::task::spawn_blocking(move || link::note_flood(&dir, &peer, n)).await;
                            return Ok(Step::Proceed);
                        }
                    }
                }
                let host = self.host.clone();
                let v = v.clone();
                let work = tokio::task::spawn_blocking(move || -> (Option<Value>, Option<&'static str>) {
                    match kind.as_str() {
                        link::ASK => {
                            let sign = |m: &[u8]| host.device_sign_bytes(m).ok();
                            let title = |a: &tunlion_objects::Signed| {
                                crate::owner_ask::phone_card(&dir, &me, a, 0).ok().map(|c| c.title)
                            };
                            let (back, outcome) = link::on_ask(&dir, &me, &peer, &v, &sign, &title);
                            (back, Some(outcome))
                        }
                        link::WITHDRAW => {
                            link::on_withdraw(&dir, &peer, &v);
                            (None, None)
                        }
                        link::REPLY => (link::on_reply(&dir, &me, &peer, &v), None),
                        _ => {
                            link::on_ack(&dir, &peer, &v);
                            (None, None)
                        }
                    }
                });
                let Ok((back, outcome)) = work.await else { return Ok(Step::Proceed) };
                if let (Some(id), Some(o)) = (ask_id, outcome) {
                    link::settle_ask(&peer, &id, o);
                }
                if let Some(outcome) = outcome.filter(|o| *o != "duplicate") {
                    let who = self.conn.link_peer_name(&pid).unwrap_or_else(|| "a device".into());
                    self.log.say(&format!("owner ask from {who}: {outcome}"));
                }
                if let (Some(frame), Some(t)) = (back, self.conn.transport_of(&pid)) {
                    let _ = t.send_control(&frame).await;
                }
                Step::Proceed
            }
            Some(crate::lockdown_remote::CHALLENGE) => {
                crate::lockdown_remote::complete(&pid, crate::lockdown_remote::CHALLENGE, v);
                Step::Proceed
            }
            Some(crate::lockdown_remote::OFF_RESULT) => {
                crate::lockdown_remote::complete(&pid, crate::lockdown_remote::OFF_RESULT, v);
                Step::Proceed
            }
            // A state only from a proven same-owner sibling: a verified
            // fleet-hello alone is not enough, the link must be admitted too.
            Some(crate::lockdown_remote::STATE)
                if self.fleet.fleet_verified.contains(&pid)
                    && self.conn.link(&pid).is_some_and(|l| l.fleet_admitted()) =>
            {
                if let (Some(name), Some(locked)) = (self.conn.link_peer_name(&pid), v["lockdown"].as_bool()) {
                    crate::lockdown_remote::note_state(&pid, &name, locked);
                }
                Step::Proceed
            }
            Some("reach-pong") => {
                self.on_reach_pong(pid, v).await;
                Step::Proceed
            }
            Some("l2-open-ack") => {
                self.on_l2_open_ack(pid, v).await;
                Step::Proceed
            }
            // The acceptor's answer to a stream a verb opened over this link
            // (`l2::open_member_stream`): delivered to the open's waiter.
            Some("mount-open-ack") | Some("sync-open-ack") => {
                self.on_stream_open_ack(pid, v).await;
                Step::Proceed
            }
            // L2 (ssh/TCP tunnel) acceptor. Opt-in (TUNLION_L2=1). The
            // capability gate is the proof-verified `trusted` flag on this
            // link (placeholder for L1-a caps); localhost-only is enforced in
            // accept_control. A non-trusted or non-loopback open is refused.
            // `l2_enabled` answers "will I ACCEPT inbound stream opens", which
            // is the right gate for `l2-open` and the WRONG one for
            // `l2-close`. A close is the peer answering a stream WE opened, and
            // a node that accepts no inbound opens still opens outbound ones.
            // Gating both on it meant a refusal ("shell capability not
            // granted") was silently discarded by the very client that asked,
            // which then waited out its 2500ms verify window, declared the link
            // a zombie, and fell through to a 45s cold establish that reported
            // "can't reach". The answer had arrived in milliseconds.
            // `l2-open` stays gated; the body already no-ops the authorization
            // check for a close.
            Some("l2-close") | Some("l2-open")
                if self.l2_enabled || v["type"].as_str() == Some("l2-close") => {
                self.on_l2_frame(pid, v).await;
                Step::Proceed
            }
            // ssh bootstrap (acceptor). Opt-in (TUNLION_L2=1).
            // DENY-BY-DEFAULT: report this device's ssh host keys ONLY when
            // the link is proof-verified (`trusted`) AND the proven device
            // holds the `shell` capability, distinct from `transfer`, so
            // pairing for file transfer never yields a shell. Nothing is
            // written on this device.
            // Warm-bootstrap (INITIATOR side): the peer answered a
            // `shell-bootstrap` we relayed over its warm link for a `tunlion
            // ssh`. Complete the stashed reply socket(s) for this pid; the
            // client then pins these host keys and skips the cold establish.
            #[cfg(unix)]
            Some("shell-bootstrap-ack") => {
                self.on_shell_bootstrap_ack(pid, v).await;
                Step::Proceed
            }
            #[cfg(unix)]
            Some("shell-bootstrap-deny") => {
                self.on_shell_bootstrap_deny(pid, v).await;
                Step::Proceed
            }
            // #268: an `l2-open` arriving while L2 is OFF used to fall
            // through and be IGNORED. The initiator has already committed a
            // client to that stream, so it waits for an answer that is never
            // coming: measured cross-machine, curl hung for its full 25s
            // timeout while tunlion printed nothing at either end.
            //
            // `shell-bootstrap` directly below already refuses explicitly in
            // this exact state. The tunnel open, which is the more common
            // path (`forward`, `netcat`, ssh), did not, so the two disagreed
            // about whether "off" is something you say or something you
            // silently do.
            //
            // `on_close` turns this into OpenOutcome::Refused with the reason
            // (#206), so the client gets a clean, immediate, explained close
            // instead of a hang.
            Some("l2-open") if !self.l2_enabled => self.on_l2_open_unserved(pid, v).await?,
            // NOTE: keep this arm ABOVE the `#[cfg(unix)]` comment block
            // below. That attribute belongs to `shell-bootstrap`, and an
            // outer attribute binds to the NEXT arm regardless of any
            // comments in between: inserting here originally compiled this
            // refusal out on Windows AND silently made the shell-bootstrap
            // deny unconditional there. Found in review, not by the compiler,
            // because both outcomes still build.
            // Shell serving is OFF here. Without this arm the message falls
            // through the match and the acceptor says NOTHING, so the caller
            // can only time out: `tunlion shell X --ssh` burned its full
            // bootstrap deadline and then guessed, while plain
            // `tunlion shell X` printed the reason immediately. The refusal
            // exists; only this path failed to send it. Measured across three
            // machines, not inferred.
            #[cfg(unix)]
            Some("shell-bootstrap") if !self.l2_enabled => self.on_shell_bootstrap_unserved(pid, v).await?,
            #[cfg(feature = "ssh-bootstrap")]
            Some("shell-bootstrap") if self.l2_enabled => self.on_shell_bootstrap(pid, v, event_source).await?,
            #[cfg(not(feature = "ssh-bootstrap"))]
            Some("shell-bootstrap") if self.l2_enabled => self.on_shell_bootstrap_unavailable(pid).await?,
            // web-shell (browser terminal): spawn a login shell in a PTY and
            // bridge it to a sid stream. Same deny-by-default gate as
            // shell-bootstrap, a PTY is a superset of ssh-key access, so it
            // reuses the `shell` cap / --shell policy and requires `trusted`.
            Some("pty-open") => {
                self.on_pty_open(pid, v).await;
                Step::Proceed
            }
            // Warm exec, INITIATOR side: the daemon opened an exec over an
            // existing link from a sibling CLI process. Route the answers
            // back by sid to the mux's per-stream waiter, exactly as data
            // frames route to their pipes. A frame for no in-flight warm
            // exec is dropped, never mistaken for a served session's.
            Some("exec-open-ack") | Some("exec-close") | Some("exec-alive-ack") => self.on_exec_ack(pid, v).await?,
            // `link-revoked` names no sid. Tell every in-flight warm exec on
            // THIS link, so each fails loudly instead of waiting for an exit
            // status that will never arrive. Other consumers (send, a served
            // session) keep their existing handling.
            Some("link-revoked") => self.on_link_revoked(pid, v, event_source).await?,
            // Remote command execution: parse, shell-gate, direct-spawn
            // and serve. The module sends its own ack/close/refusal
            // replies; the arm only resolves the transport and the mux.
            // The initiator of a served exec: still there (`exec-alive`),
            // or forwarding its user's Ctrl-C (`exec-signal`). Routed only
            // through THIS peer's mux, by sid, so it can reach nothing but
            // a session this same peer opened.
            Some("exec-alive") | Some("exec-signal") | Some("exec-credit") => self.on_exec_stream_control(pid, v).await?,
            Some("exec-open") => self.on_exec_open(pid, v).await?,
            // Directory sync: admission (bounds + transfer gate) is the
            // peerloop endpoint; the CLI still parks a deny and serves the
            // stateful protocol. Not gated on l2_enabled: it is a transfer,
            // admitted by the same capability a file-offer from this peer
            // would be, and parked on an unproven-identity deny like the
            // shell-class opens.
            Some("sync-open") => self.on_sync_open(pid, v).await?,
            Some("ssh-sign-request") if !self.l2_enabled => self.on_ssh_sign_request_unserved(pid, v).await?,
            // SSH certificate signing was removed (it needed the device's
            // sshd to trust tunlion's CA, which tunlion no longer writes);
            // the host refuses the request by name.
            Some("ssh-sign-request") => self.on_ssh_sign_request(pid, v).await?,
            // `mount-open` is an OPEN, not a capability question. It must
            // be answered even when the L2 acceptor is off; otherwise the
            // initiator waits for a close that never arrives. This arm is
            // deliberately not gated on `l2_enabled`.
            Some("mount-open") if !self.l2_enabled => self.on_mount_open_unserved(pid, v).await?,
            #[cfg(not(feature = "mount-server"))]
            Some("mount-open") => self.on_mount_open_unavailable(pid, v).await?,
            #[cfg(feature = "mount-server")]
            Some("mount-open") if self.l2_enabled => self.on_mount_open(pid, v).await?,
            Some("pty-resize") if self.l2_enabled => self.on_pty_resize(pid, v).await?,
            // #4: explicit end of a persistent PTY session (the ✕ / unmount).
            // Distinct from a bare channel drop, which only DETACHES. Kills the
            // shell and removes the session so a later open spawns fresh.
            Some("pty-close") if self.l2_enabled => {
                self.on_pty_close(pid, v).await;
                Step::Proceed
            }
            // Client confirmed the protocol version advertised in mount-open-ack.
            // The server is already running in that version; this control is
            // received and consumed here to prevent it from hitting the catch-all.
            Some("mount-cap-ack") if self.l2_enabled => Step::Proceed,
            Some("brb") => {
                self.on_brb(pid, v);
                Step::Proceed
            }
            Some("back") => {
                self.on_back(pid);
                Step::Proceed
            }
            // C30 phase 3: a state ping proves the peer is alive, clear
            // any away-mark (the receiver side has no sender corrections).
            Some("state") => {
                self.on_state(pid);
                Step::Proceed
            }
            Some("pair-keep") => {
                self.on_pair_keep(pid, v).await;
                Step::Proceed
            }
            Some("pair-proof") => self.on_pair_proof(pid, v).await?,
            Some("pair-intro") => {
                self.on_pair_intro(pid, v).await;
                Step::Proceed
            }
            Some("file-offer") => self.on_file_offer(pid, v, event_source).await?,
            // The sender stopped streaming this transfer ON THIS LINK and
            // will resume it on another (a warm send that fell back to its
            // own link, `l2::warm_send`). Keep the partial, release the
            // stream: left open, it would make the resume look like a
            // second stream into the same `.part` (C23) and be ignored.
            // Never on a code receive (a warm send is never a code send),
            // and never a `-o -` sink, which continues by transfer id.
            Some("file-park") => self.on_file_park(pid, v)?,
            // The sender could not read its own source part way through: the
            // partial here can never be completed from it, so it is removed,
            // never kept as junk (`unread`, `unread.part`, `unread.part.meta`
            // were left behind before this message existed).
            Some("file-cancel") => self.on_file_cancel(pid, v).await?,
            Some("file-end") => self.on_file_end(pid, v).await?,
            _ => Step::Proceed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_control_refuses_all_message_types_by_default() {
        for (ty, expected_reply) in [
            ("l2-open", "l2-close"),
            ("mount-open", "l2-close"),
            ("sync-open", "l2-close"),
            ("ssh-sign-request", "l2-close"),
            ("shell-bootstrap", "shell-bootstrap-deny"),
            ("identity-cert-renew-request", "identity-cert-renew-error"),
            ("identity-auth-key-enroll-request", "identity-auth-key-enroll-error"),
            ("pair-intro", "link-revoked"),
            ("fleet-rendezvous", "link-revoked"),
            ("wg-key", "link-revoked"),
            ("wg-key-ack", "link-revoked"),
            ("worker-ports", "link-revoked"),
            ("depart", "link-revoked"),
        ] {
            let f = cut_control_refusal_frame(&json!({"type": ty, "sid": 7}));
            assert_eq!(f["type"].as_str(), Some(expected_reply), "for {ty}: {f}");
        }
    }
}
