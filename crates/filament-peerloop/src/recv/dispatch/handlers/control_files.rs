//! File transfer control messages: offers, parks, cancels and ends.

use super::*;

impl RecvLoop<'_> {
    /// `Some("file-offer")`.
    pub(in crate::recv::dispatch) async fn on_file_offer(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) -> Result<Step> {
        let peer_dk = self.peer_device_key(&pid);
        let peer_cut = peer_dk.is_some_and(|dk| {
            super::control_links::check_peer_cut(&self.reads.access_cache, &self.host, &dk)
        });
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref tx,
            run: RunArgs {
                ref mut dir,
                yes,
                ref expect_sha256,
                daemon,
                ref report,
                to_stdout,
                fleet_offer_grace,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ref mut session_parts,
                recv_code_path,
                ref mut identity_nonces,
                ref mut recv_identity_hold,
                ref mut recv_identity_resent,
                ref mut recv_pake_done,
                ref mut recv_code_rebuilt_said,
                ..
            },
            fleet: FleetLinks {
                ref mut fleet_pending,
                ref mut fleet_verified,
                ref mut fleet_deferred_offers,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        let Some(t) = conn.transport_of(&pid) else {
            crate::conn::dropped_no_transport(log.as_ref(), &pid, "file-offer");
            return Ok(Step::NextPass);
        };
        // L1-a (shared-room hardened): on the code path, accept bytes
        // ONLY from the peer whose ephemeral SPAKE2 ceremony confirmed
        // (the authenticated sender). Anything else, a pre-auth offer, a
        // decoy / unrelated room peer, or an offer from a DIFFERENT peer
        // than the one that authenticated, is refused. (Previously this
        // only gated the single latched peer, so a decoy could slip an
        // offer past while we were still authenticating; now it cannot.)
        // If no peer has authenticated yet, the overall watchdog still
        // fails loudly should the real sender never confirm.
        if recv_code_path
            && (!*recv_pake_done || !conn.holds_code_authority(&pid).await)
        {
            // A pre-auth offer from a peer we are STILL authenticating
            // (it has a live ceremony) is buffered, not lost: the offer
            // and the sender's confirm crossed on the wire. If that peer
            // wins auth we replay it; if its ceremony is dropped, the
            // buffered offer dies with it. A confirmed-but-different peer
            // (a decoy that authenticated nothing) is simply ignored.
            if !*recv_pake_done && st.recv_cers.contains_key(&pid) {
                st.recv_pending_offers.insert(
                    pid.clone(),
                    DeferredControl { value: v.clone(), source: event_source },
                );
                log.debug(
                    "buffering a pre-auth file-offer until its ceremony confirms",
                );
            } else {
                log.debug(
                    "ignoring file-offer from a peer that has not authenticated via ephemeral PAKE",
                );
                // The ceremony's own sid on a link the confirmation
                // does not cover: that connection was rebuilt.
                let rebuilt = *recv_pake_done
                    && conn
                        .code_session
                        .as_ref()
                        .is_some_and(|session| session.sid() == pid.as_str());
                if rebuilt && !*recv_code_rebuilt_said {
                    *recv_code_rebuilt_said = true;
                    log.critical(&log.paint(
                        Tone::Warn,
                        "the connection to the sender was rebuilt after the code was confirmed; nothing more is accepted on this code. Ask for a FRESH code.",
                    ));
                }
            }
            return Ok(Step::NextPass);
        }
        // Same race, one layer over: this peer's `fleet-hello` has
        // not landed yet, so its link still reads binding=None and
        // the gate below would decline a peer that is seconds from
        // being Proven. Buffer rather than decide. Bounded by the
        // link: `fleet-hello` either verifies (we replay) or is
        // rejected and the link is dropped (the entry goes with it),
        // so a peer cannot park offers here indefinitely.
        // "Could this link still prove itself?" is the question, and
        // `fleet_pending` alone answers a NARROWER one: "have we already
        // classified it?". The offer can arrive before ChannelReady has
        // run for that pid, so the set is still empty and the gate
        // decides against a peer that is seconds from being Proven,
        // declining with "not in auth key caps" against the empty
        // ceiling an unverified fleet link is born with. Measured as the
        // dominant failure once the active-slot bug was fixed: 3 of 4
        // remaining failures were this decline, not a timeout.
        //
        // `__fleet_waited` marks an offer that has already served its
        // grace, so a peer that never proves itself is decided normally
        // instead of deferred forever.
        // MEASURED, and the wider condition was WORSE. Broadening this
        // to "any untrusted fleet-shaped link could still verify" took
        // sibling sends from 11/15 to 3/15: `fleet_shaped_link` is true
        // for nearly every such link, so offers whose hello had ALREADY
        // been handled were parked too, waited out the full grace, and
        // were then declined anyway. `fleet_pending` is the honest
        // predicate because it means "a hello is actually coming".
        let already_waited = v["__fleet_waited"].as_bool() == Some(true);
        if !already_waited
            && crate::recv::fleet::identity_pending(
                &conn,
                &pid,
                fleet_pending.contains(&pid),
                fleet_verified.contains(&pid),
            )
        {
            log.debug(&format!(
                "deferring file-offer from {pid}: fleet identity still verifying"
            ));
            if cfg!(feature = "fleet") {
                fleet_deferred_offers.push((
                    pid.clone(),
                    DeferredControl { value: v.clone(), source: event_source },
                    Instant::now() + fleet_offer_grace,
                ));
            }
            return Ok(Step::NextPass);
        }
        let id = v["id"].as_str().unwrap_or_default().to_string();
        let sid = v["sid"].as_u64().unwrap_or(0) as u32;
        // Never trust a remote name: reduce it to a safe single path
        // component (basename only, no path separators, no control
        // bytes). See safe_incoming_name.
        let raw = v["name"].as_str().unwrap_or("file.bin");
        let name = filament_transfer::safe_incoming_name(raw);
        let size = v["size"].as_u64().unwrap_or(0);
        let offer_head = v["head"].as_str().map(|s| s.to_string());
        // P4 (GAP-5): the sender's whole-file sha256 (absent for an old
        // peer). Used to verify-on-completion + drive the delivery-ack.
        let offer_full = v["full"].as_str().map(|s| s.to_string());
        let is_resume = v["resume"].as_bool().unwrap_or(false);

        // A retried offer for a file this dispatch already stored is
        // not a new transfer. The sender retries the SAME `{uid}-{sid}`
        // id when its delivery-ack was lost across a link rebuild;
        // accepting it again stored a second copy and doubled the
        // reported byte total. Re-ack with the stored name instead.
        // Only an exact name/size/digest match counts: a reused id
        // for different content falls through to the normal gates.
        // Clone out and drop the guard here: the ack below awaits,
        // and a std MutexGuard must not be held across it.
        let already = ports
            .env
            .delivery
            .lock()
            .ok()
            .and_then(|m| m.get(&id).cloned());
        if let Some(done) = already {
            let same = done.name == name
                && done.size == size
                && match (&done.full, &offer_full) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
            if same {
                if let Some(t) = conn.transport_of(&pid) {
                    let mut ack = protocol::delivery_ack_msg(&id, sid);
                    ack["stored"] = serde_json::json!(done.stored_name);
                    let _ = t.send_control(&ack).await;
                }
                log.say(&log.paint(
                    Tone::Dim,
                    &format!(
                        "  {name}: already delivered here; re-acked the sender's retry"
                    ),
                ));
                return Ok(Step::NextPass);
            }
        }
        // Every byte of this transfer is here and its completion is
        // running off the loop (the sender asked again, say over a
        // rebuilt link). Decide this offer once that completion is
        // answered, not against a partial being verified and
        // renamed; tell the sender it is not forgotten meanwhile.
        if let Some(c) = st.completing_id(&id) {
            c.reoffers.push((
                pid.clone(),
                DeferredControl { value: v.clone(), source: event_source },
            ));
            let _ = t.send_control(&protocol::pending_msg(&id)).await;
            log.debug(&format!(
                "  {name}: offered again while its completion runs; deciding it after"
            ));
            return Ok(Step::NextPass);
        }

        // A pinned receive refuses unverifiable legacy offers and
        // content with a different advertised digest before writing
        // any bytes. For a match, the ordinary completion path still
        // hashes the received file and checks it against `offer_full`.
        if let Some(expected) = expect_sha256.as_deref() {
            if !sha256_matches(expected, offer_full.as_deref()) {
                let reason = if offer_full.is_some() {
                    "offered file SHA-256 does not match --expect-sha256"
                } else {
                    "sender did not provide a whole-file SHA-256 required by --expect-sha256"
                };
                log.critical(&log.paint(
                    Tone::Err,
                    &format!(
                        "  refused {name} from {}: {reason}",
                        conn.link(&pid).map(|l| l.shown()).unwrap_or_default()
                    ),
                ));
                note_refusal(
                    &report,
                    daemon,
                    &name,
                    size,
                    "sha256_mismatch",
                    reason,
                    RefusalClass::Denied,
                );
                let r = t.send_control(&protocol::decline_msg(&id)).await;
                peer_step(daemon, &pid, "digest refusal", r, log.as_ref())?;
                return Ok(Step::NextPass);
            }
        }

        let part_path = dir.join(format!("{name}.part"));
        let meta_path = dir.join(format!("{name}.part.meta"));
        // C7: a partial counts only if size matches AND the
        // content head matches (when both sides have one).
        let mut offset = 0u64;
        // P4: the whole-file digest persisted with the partial, so a
        // resume after a process restart can still verify-on-completion
        // even if this particular re-offer omits `full`.
        let mut prior_full: Option<String> = None;
        // Stdout cannot resume: a same-named partial in the
        // directory is not this stream's.
        if !to_stdout && part_path.is_file() {
            let prior = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
            match PartMeta::load(&meta_path) {
                Some(m) if m.size == size && prior <= size => {
                    let head_ok = match (&m.head, &offer_head) {
                        (Some(a), Some(b)) => a == b,
                        _ => true, // legacy peer, size-only fallback
                    };
                    if head_ok {
                        offset = prior;
                        prior_full = m.full;
                    } else {
                        // DEBUG, resilience internal (resume mismatch, restart).
                        log.debug(&format!(
                            "{name}: same name+size but different content, restarting from 0"
                        ));
                    }
                }
                _ => {}
            }
        }

        // #30 GAP 2 / #161: hold the offer while identity resolution
        // is pending. Do NOT decide the offer with an un-resolved
        // sender.
        //
        // #30 (authoritative): if a possession-sig challenge is still
        // in flight and the binding is not yet Proven, do NOT decide
        // on Inferred now: the identity-expose that flips us to
        // Proven is a SEPARATE event this single-consumer loop must
        // be free to process, so blocking inline would deadlock.
        //
        // #161 (both modes, typed-code path): the buffered offer is
        // replayed at PAKE confirm BEFORE DirectReady issues the 0x02
        // identity challenge, so the first offer always arrives with
        // identity unresolved. Revocation is mode-independent (the
        // #158 absolute Deny fires in both modes), so accepting a
        // legacy-trusted offer with cert_revoked_for(None)=false lets
        // a revoked device push a transfer before its stored revoked
        // cert resolves. Hold the offer while identity is unresolved,
        // bounded by RECV_IDENTITY_HOLD_DEADLINE from first sight.
        //
        // Both self-terminate: the pending_proven entry is removed on
        // Proven OR its 3s deadline; the #161 hold clears at its own
        // deadline and the offer below is then decided.
        //
        // #161 FAIL-CLOSED EXPIRY: if the hold clears with identity
        // STILL unresolved on the typed-code path, DENY rather than
        // proceed. Deciding a legacy-trusted offer with
        // cert_revoked_for(None)=false would admit a device whose
        // revocation cannot bind - #156 makes unidentified read as
        // not-revoked by design, and #161's hold was the only thing
        // standing between them. The operator is present by
        // construction (they typed the code), so the cost of denial
        // is a retry at the terminal, not a lost unattended
        // transfer. A peer whose ceremony cannot resolve within the
        // hold is either revoked or on a link the ceremony does not
        // complete on; both must be refused, not admitted.
        {
            let (proven, link_ready, identity_state) = conn
                .link(&pid)
                .map(|l| {
                    (
                        l.identity_binding == cap::BindingStrength::Proven,
                        l.presence == Presence::Ready,
                        l.identity_state,
                    )
                })
                .unwrap_or((false, false, cap::IdentityState::Pending));
            let challenge_in_flight =
                st.pending_proven.lock().unwrap().contains_key(&pid);
            // A consented transfer may not be decided while its
            // identity is merely Pending. On the code path consent
            // is the ceremony itself; on a room it is -y/daemon plus
            // the active peer selection. Explicit anonymous is a
            // settled fact and skips the hold.
            let consented_peer = consented_identity_peer(
                &conn,
                &pid,
                recv_code_path,
                *recv_pake_done,
                yes,
                daemon,
            ).await;
            let identity_hold = consented_peer
                && identity_state == cap::IdentityState::Pending;
            let expired = if identity_hold && link_ready {
                recv_identity_hold
                    .entry(pid.clone())
                    .or_insert_with(filament_transport::clock::Instant::now)
                    .elapsed()
                    >= RECV_IDENTITY_HOLD_DEADLINE
            } else {
                false
            };
            let hold = if identity_hold {
                if !link_ready {
                    // Transport still establishing (the direct-blocked
                    // fallback brings WebRTC up AFTER PAKE, and the
                    // ChannelReady re-issue delivers the challenge when
                    // it does). Hold without starting the clock.
                    true
                } else {
                    !expired
                }
            } else {
                host.cap_authoritative() && challenge_in_flight && !proven
            };
            if hold {
                if identity_hold {
                    let due = recv_identity_resent
                        .get(&pid)
                        .map(|at| at.elapsed() >= Duration::from_millis(500))
                        .unwrap_or(true);
                    if !identity_nonces.contains_key(&pid) {
                        // The readiness site may have run before this
                        // peer became the consented target (a room
                        // adoption can select it later), so no
                        // challenge exists yet. Issue one now.
                        ports
                            .identity
                            .issue_proven_challenge_and_hold(
                                &conn,
                                &pid,
                                &t,
                                &st.pending_proven,
                                &mut *identity_nonces,
                            )
                            .await;
                        recv_identity_resent.insert(pid.clone(), Instant::now());
                    } else if due
                        && ports
                            .identity
                            .resend_identity_challenge(
                                &t,
                                &pid,
                                &identity_nonces,
                            )
                            .await
                    {
                        recv_identity_resent.insert(pid.clone(), Instant::now());
                    }
                }
                let rtx = tx.clone();
                let rpid = pid.clone();
                let rv = v.clone();
                let rsource = event_source;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = rtx.send(
                        DeferredControl { value: rv, source: rsource }
                            .into_event(&rpid),
                    );
                });
                return Ok(Step::NextPass);
            }
            if identity_hold && expired {
                // #161 FAIL-CLOSED EXPIRY. The consented path held the
                // offer while identity was merely Pending. If that
                // deadline passes without either a certificate
                // (Resolved) or an explicit identity-unavailable
                // (ExplicitlyUnavailableAnonymous), there is no
                // identity fact to decide on. Refuse rather than
                // reach the policy site in the ordering window.
                log.say(
                    "the sender's identity did not settle after consent; refusing the transfer, retry the send",
                );
                let reason =
                    "the sender's identity could not be established; a fresh code is required";
                let r = t
                    .send_control(&policy_decline_msg(&id, Some(reason)))
                    .await;
                peer_step(daemon, &pid, "identity-timeout decline", r, log.as_ref())?;
                return Ok(Step::NextPass);
            }
        }

        // C14/C22: consent. -y accepts everything; a resume of a
        // partial we already said yes to auto-accepts; a verified
        // device auto-accepts; otherwise the question joins the
        // pending queue and the answer arrives via StdinLine, a
        // per-process token marks re-enqueued offers so a remote
        // peer can't forge "already consented".
        //
        // A LAN link is deliberately untrusted/un-Proven, but its
        // local handshake already verified the sender's pair-secret
        // MAC. For the BASELINE transfer capability every paired
        // device holds, an exact authenticated DEVICE reservation
        // that is still the current store's binding is as good as the
        // legacy trust flag. Nothing is set on the link and no
        // owner/worker capability is implied; under authoritative
        // mode the trust floor still refuses it.
        // The store this offer waited for (held_reads.rs): the
        // gate below decides on it, under `with_read_snapshot`.
        let offer_files = conn.store_view().and_then(|v| v.files.clone());
        let lan_sender = conn.authenticated_lan_peer(&pid);
        let sender_name = lan_sender
            .clone()
            .unwrap_or_else(|| conn.link(&pid).map(|l| l.shown().to_string()).unwrap_or_default());
        let link_trusted = conn.link(&pid).map(|l| l.trusted).unwrap_or(false);
        // Consent only; the trust floor below still sees the real flag.
        let consent_trusted = link_trusted || lan_sender.is_some();
        if peer_cut {
            log.say(&log.paint(
                Tone::Dim,
                &format!("  declined {name} from {sender_name} (device access revoked or frozen)"),
            ));
            note_refusal(
                &report,
                daemon,
                &name,
                size,
                "denied",
                &format!("declined {name} from {sender_name} (device access revoked or frozen)"),
                RefusalClass::Denied,
            );
            let mut decline = policy_decline_msg(&id, Some("device access revoked or frozen"));
            crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None)
                .annotate(&mut decline);
            let r = t.send_control(&decline).await;
            peer_step(daemon, &pid, "decline", r, log.as_ref())?;
            if let Some(dk) = peer_dk {
                if consent_trusted
                    && super::control_links::allow_rate_limited(
                        &mut self.reads.denied_history_rate,
                        &pid,
                        Duration::from_secs(10),
                    )
                {
                    self.record_access_history(dk, "files", "denied");
                }
            }
            return Ok(Step::NextPass);
        }
        let consented =
            v["__consent"].as_str() == Some(ports.env.consent_token.as_str());
        // Legacy (pre-capability) decision, per mode.
        // A code is consent: the person typed the code this
        // sender's ceremony was bound to, which is what `receive
        // --help` promises ("`receive <code>` never asks"). It
        // asked `accept? [y/N]` anyway at a terminal. Only the
        // ceremony peer carries that consent, never a bystander.
        let code_consent = recv_code_path
            && *recv_pake_done
            && conn.holds_code_authority(&pid).await;
        let legacy_ok = offer_has_consent(
            daemon,
            yes,
            consented,
            consent_trusted,
            is_resume && offset > 0,
            code_consent,
        );
        // Capability layer evaluated unconditionally (shadow samples the
        // legacy-allowed population); legacy stands in shadow, cap gates
        // under TUNLION_CAP_AUTHORITATIVE.
        let authoritative = match &conn.store_view() {
            Some(v) => v.cap_authoritative,
            None => host.cap_authoritative(),
        };
        // Fleet transfer scope, enforced by construction and VERIFIED
        // here (not hardcoded `true`, which asserted a bound nothing
        // checked). The offered name is basename-only (see ~14095:
        // `Path::new(raw).file_name()`, "never trust a remote name with
        // path separators") and lands in the receiver's OWN drop dir
        // `dir`, which the sender cannot redirect. Assert the landing
        // path is within `dir` so a future regression in the sanitizer
        // or in how `dir` is derived TRIPS the gate (fails closed to
        // grant-only) instead of silently widening scope. NOTE: this is
        // a LEXICAL check; a symlink planted at the final `.part` create
        // could still redirect the write; that is closed separately by the
        // plain-file-only (O_NOFOLLOW/O_EXCL) write hardening tracked as
        // a fleet-trust follow-up.
        let landing = dir.join(&name);
        let landing_in_bounds =
            filament_transfer::path_bounds::path_within(&dir, &landing);
        // Fleet auto-mesh: a sibling (certificate-admitted, never
        // paired) lands a file only with an explicit grant, read
        // before peer_authz resolves anything (see below).
        let gate = |conn: &mut Conn| {
            let sibling =
                crate::shell_gate::sibling_facts(conn, &pid, cap::CAP_TRANSFER);
            file_offer_transfer_gate(
                conn,
                &pid,
                &sibling,
                legacy_ok,
                link_trusted,
                authoritative,
                landing_in_bounds,
                &sender_name,
                log.as_ref(),
            )
        };
        let (ok, xfer_deny_reason, xfer_gate) = match &offer_files {
            Some(files) => crate::recv::store::with_read_snapshot(files, || gate(&mut *conn)),
            None => gate(&mut *conn),
        };
        // Under authoritative, a capability Deny hard-declines
        // immediately: no prompt, skip the accept path entirely.
        if let Some(reason) = cap::transfer_gate_decision(&xfer_gate, authoritative) {
            log.say(&log.paint(
                Tone::Dim,
                &format!("  declined {name} from {sender_name} ({reason})",),
            ));
            if daemon {
                host.enqueue_request_if_requestable(&sender_name, "transfer");
            }
            note_refusal(
                &report,
                daemon,
                &name,
                size,
                "denied",
                &format!("declined {name} from {sender_name} ({reason})"),
                RefusalClass::Denied,
            );
            let r = t
                .send_control(&policy_decline_msg(&id, Some(reason.as_str())))
                .await;
            peer_step(daemon, &pid, "decline", r, log.as_ref())?;
            if let Some(dk) = peer_dk {
                if consent_trusted
                    && super::control_links::allow_rate_limited(
                        &mut self.reads.denied_history_rate,
                        &pid,
                        Duration::from_secs(10),
                    )
                {
                    self.record_access_history(dk, "files", "denied");
                }
            }
            return Ok(Step::NextPass);
        }
        if !ok {
            if !daemon && ports.env.interactive_terminal && xfer_deny_reason.is_none() {
                st.pending.push_back((
                    pid.clone(),
                    DeferredControl { value: v.clone(), source: event_source },
                ));
                // The sender's no-answer timeout must not fire on a
                // person who is still deciding; tell it so.
                let _ = t.send_control(&protocol::pending_msg(&id)).await;
                st.question_open
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if st.pending.len() == 1 {
                    // C25: the question is a PERMANENT line first
                    // (nothing can be asked invisibly), with the
                    // sticky as the live answer tail.
                    let q =
                        offer_question(log.as_ref(), &sender_name, &name, size, *paired);
                    log.say(&q);
                    front_question(conn.present.as_ref(), log.as_ref(), &q, true);
                    st.question_shown = Instant::now();
                }
                return Ok(Step::NextPass); // decision arrives later via StdinLine
            }
            // #213: surface the REAL gate reason. In shadow mode a
            // consent denial returns cap_reason None, so xfer_deny_reason
            // is Some exactly when the gate refused for a real reason
            // (revocation, ceiling, authoritative) - surface it. The tty
            // hint is ONLY for the None case: an unanswered consent
            // prompt on a non-tty, where passing -y genuinely changes the
            // outcome. Telling a user to pass a flag they already passed,
            // for a decision no flag can change, is how a green security
            // property turns unmeasurable.
            log.say(&log.paint(
                Tone::Dim,
                &format!(
                    "  declined {name} from {sender_name} ({})",
                    if daemon {
                        xfer_deny_reason.as_deref().unwrap_or("unverified peer")
                    } else if let Some(reason) = xfer_deny_reason.as_deref() {
                        reason
                    } else {
                        "no tty, use -y to auto-accept"
                    }
                ),
            ));
            match xfer_deny_reason.as_deref() {
                Some(reason) => note_refusal(
                    &report,
                    daemon,
                    &name,
                    size,
                    "denied",
                    &format!("declined {name} from {sender_name} ({reason})"),
                    RefusalClass::Denied,
                ),
                None => note_refusal(
                    &report,
                    daemon,
                    &name,
                    size,
                    "no_tty",
                    &format!(
                        "declined {name} from {sender_name}: no tty to ask on and no -y"
                    ),
                    RefusalClass::Usage,
                ),
            }
            let r = t
                .send_control(&policy_decline_msg(&id, xfer_deny_reason.as_deref()))
                .await;
            peer_step(daemon, &pid, "decline", r, log.as_ref())?;
            return Ok(Step::NextPass);
        }

        // C23: never run two streams into one .part, a rejoin
        // can re-offer a file whose first stream is still live;
        // accepting both corrupted the path and crashed on the
        // second rename. First stream wins.
        //
        // P0 (GAP-1) exception: a STALL repair re-offers the same file
        // (resume:true) on a FRESH transport while the OLD stream's
        // by_sid entry may still linger (its data path went dark). If
        // the existing stream's transport is itself STALLED past the
        // threshold, the "first stream" is the wedged one, flush it to
        // its .part and accept the resume on the live link instead of
        // declining (a decline would mark the SENDER's transfer done
        // and abort the recovery). A genuinely FLOWING duplicate still
        // wins as before.
        let want_part = dir.join(format!("{name}.part"));
        if !to_stdout {
            let dup_keys: Vec<(String, u32)> = st
                .by_sid
                .iter()
                .filter(|(_, inc)| inc.part_path == want_part)
                .map(|(k, _)| k.clone())
                .collect();
            if !dup_keys.is_empty() {
                // Is ANY existing stream for this file still flowing?
                //
                // Not when the same sender re-offers with resume:
                // it only does that once it judged its own stream
                // dead (a channel that died, a stall), and when it
                // re-dialed the same signaling id, `transport_of`
                // here is the FRESH link, idle for milliseconds
                // because the offer just arrived on it. Read as
                // "still flowing", the resume was ignored and the
                // repaired send never moved another byte.
                let same_sender_resume = resume_replaces_own_stream(
                    is_resume,
                    dup_keys.iter().map(|k| {
                        let inc = st.by_sid.get(k);
                        Lingering {
                            pid: k.0.as_str(),
                            id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                            accepted_on: inc.and_then(|i| i.accepted_on),
                        }
                    }),
                    &pid,
                    &id,
                    conn.link(&pid).map(|l| l.source),
                ) || transfer_moved_link(
                    dup_keys.iter().map(|k| {
                        (
                            k.0.as_str(),
                            st.by_sid.get(k).map(|i| i.id.as_str()).unwrap_or_default(),
                            conn.link(&k.0).and_then(|l| l.verified_name.as_deref()),
                        )
                    }),
                    &pid,
                    &id,
                    conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                );
                let any_flowing = !same_sender_resume
                    && dup_keys.iter().any(|(p, _)| {
                        conn.transport_of(p)
                            .map(|t| t.idle_ms() < net::stall_ms())
                            .unwrap_or(false)
                    });
                if any_flowing {
                    // A real concurrent duplicate, first (flowing)
                    // stream wins. Ignore WITHOUT marking the sender
                    // done (a benign skip, not a user decline).
                    log.say(&log.paint(
                        Tone::Dim,
                        &format!(
                            "  (duplicate offer for {name} ignored, already receiving it)"
                        ),
                    ));
                    return Ok(Step::NextPass);
                }
                // The lingering stream(s) are STALLED, flush their
                // partials to disk and drop them so the resume below
                // re-opens the .part from its saved offset. The
                // resume reads the offset the writes left (the
                // file's length and its meta), not what reached the
                // platter, so the fsync is for a crash only and runs
                // on its own task: awaited here it held the loop for
                // as long as the disk took.
                for k in dup_keys {
                    if let Some(inc) = st.by_sid.remove(&k) {
                        st.park(&host, inc);
                    }
                }
            }
        }

        // `-o -` has no `.part` to key the C23 guard above on, so it
        // used to skip it: a re-offer of a transfer whose stream was
        // still open (a path promote mid-transfer, a rebuilt link)
        // opened a SECOND stdout sink, both wrote, and the reader got
        // the file plus the first stream's prefix while the second
        // sink's own digest said "verified". Stdout cannot seek, so a
        // transfer has exactly one sink: the re-offer continues it
        // from what it already wrote, or, while that stream is still
        // flowing, is ignored as the same duplicate a file's is.
        if to_stdout {
            let offering_sender = conn.link(&pid).and_then(|l| l.verified_name.clone());
            let dup_keys = stdout_streams_of_transfer(
                st.by_sid.iter().filter(|(_, inc)| inc.stdout.is_some()).map(|(k, inc)| {
                    (k, inc.id.as_str(), inc.sender.as_deref())
                }),
                &pid,
                &id,
                offering_sender.as_deref(),
            );
            if !dup_keys.is_empty() {
                let same_sender_resume = resume_replaces_own_stream(
                    is_resume,
                    dup_keys.iter().map(|k| {
                        let inc = st.by_sid.get(k);
                        Lingering {
                            pid: k.0.as_str(),
                            id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                            accepted_on: inc.and_then(|i| i.accepted_on),
                        }
                    }),
                    &pid,
                    &id,
                    conn.link(&pid).map(|l| l.source),
                );
                let any_flowing = !same_sender_resume
                    && dup_keys.iter().any(|(p, _)| {
                        conn.transport_of(p)
                            .map(|t| t.idle_ms() < net::stall_ms())
                            .unwrap_or(false)
                    });
                if any_flowing {
                    log.say(&log.paint(
                        Tone::Dim,
                        &format!(
                            "  (duplicate offer for {name} ignored, already receiving it)"
                        ),
                    ));
                    return Ok(Step::NextPass);
                }
                let mut open: Vec<IncomingFile> =
                    dup_keys.iter().filter_map(|k| st.by_sid.remove(k)).collect();
                // One sink per transfer is what this keeps true, so
                // there is at most one; any other would be the bug.
                let inc = open.remove(0);
                let written = inc
                    .stdout
                    .as_ref()
                    .and_then(|s| s.lock().ok().map(|s| s.written()))
                    .unwrap_or(0);
                log.debug(&format!(
                    "{name}: re-offered on a new stream, continuing stdout at {}",
                    crate::present::human(written)
                ));
                // The old stream's writers keep their own counters:
                // whatever they still put lands in the same in-order
                // sink, which skips bytes it already wrote.
                let full = inc.full.clone().or(offer_full.clone());
                st.by_sid.insert(
                    (pid.clone(), sid),
                    IncomingFile {
                        full,
                        inflight: Arc::new(AtomicI64::new(0)),
                        end_seen: Arc::new(AtomicBool::new(false)),
                        completion: Arc::new(crate::recv::CompletionGate::default()),
                        ack_sid: 0,
                        sender: offering_sender,
                        accepted_on: conn.link(&pid).map(|l| l.source),
                        ..inc
                    },
                );
                let mut accept = protocol::accept_msg(&id, written);
                accept["sequential"] = json!(true);
                t.send_control(&accept).await?;
                return Ok(Step::NextPass);
            }
        }

        if to_stdout {
            // Pipe mode: no part files, no resume, pure stream.
            // Write through a dup of fd 1 so dropping the writer
            // never closes the process's real stdout. A dup, not
            // an open of /dev/stdout: that reopen re-checks the
            // pipe's permissions and failed with a bare EACCES
            // under a privilege drop (see `dup_stdout`).
            // (Windows: -o - is not supported yet; see G-e.)
            #[cfg(not(unix))]
            {
                bail!("-o - (stdout streaming) is not supported on this platform yet");
            }
            #[cfg(unix)]
            {
                let out = crate::recv::dup_stdout().context(STDOUT_DUP_FAILED)?;
                let sink_out = out.try_clone().context(STDOUT_DUP_FAILED)?;
                // A pipe cannot seek, so stdout gets an in-order
                // writer (StdoutSink) instead of positional writes,
                // which failed every `-o - | reader` with ESPIPE. It
                // hashes what it writes, so the stream is verified
                // against the offered digest and acked like a file.
                let sink = Arc::new(std::sync::Mutex::new(
                    crate::recv::StdoutSink::sharing(
                        sink_out,
                        crate::recv::process_stdout_ledger(),
                    ),
                ));
                st.by_sid.insert(
                    (pid.clone(), sid),
                    IncomingFile {
                        id: id.clone(),
                        name,
                        size,
                        received: Arc::new(AtomicU64::new(0)),
                        ranges: Arc::new(std::sync::Mutex::new(vec![])),
                        file: Arc::new(out),
                        part_path: PathBuf::new(),
                        full: offer_full.clone(),
                        inflight: Arc::new(AtomicI64::new(0)),
                        end_seen: Arc::new(AtomicBool::new(false)),
                        completion: Arc::new(crate::recv::CompletionGate::default()),
                        ack_sid: 0,
                        last_tick: 0,
                        bar: conn.present.progress("(stdout)", size),
                        write_err: Arc::new(std::sync::Mutex::new(None)),
                        stdout: Some(sink),
                        sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                        accepted_on: conn.link(&pid).map(|l| l.source),
                    },
                );
                // Ask for ONE in-order stream: split across parallel
                // links, the second half would have to be held in
                // memory until the first had been written. An older
                // sender ignores this and the sink holds a bounded
                // amount instead. Stdout cannot resume, so offset 0.
                let mut accept = protocol::accept_msg(&id, 0);
                accept["sequential"] = json!(true);
                t.send_control(&accept).await?;
                return Ok(Step::NextPass);
            }
        }
        // The inbox may have been deleted while this ran: recreate it,
        // or refuse with that reason (not "No such file or directory").
        match crate::recv::files::ensure_inbox(host.as_ref(), &dir) {
            Ok(true) => log.say(&log.paint(
                Tone::Warn,
                &format!("  the inbox {} was missing; recreated it", dir.display()),
            )),
            Ok(false) => {}
            Err(e) => {
                let (token, msg) = crate::recv::files::inbox_refusal(&dir, &name, &e);
                log.critical(&log.paint(
                    Tone::Err,
                    &format!("  refused {name} from {sender_name}: {msg}"),
                ));
                note_refusal(
                    &report,
                    daemon,
                    &name,
                    size,
                    token,
                    &msg,
                    crate::recv::report::storage_kind(token),
                );
                let r = t
                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                    .await;
                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                return Ok(Step::NextPass);
            }
        }
        // Refuse up front what cannot fit. Discovering ENOSPC half way
        // through used to read as a CORRUPT file ("checksum still wrong
        // after 3 re-fetches") on this side and "the receiver may have
        // gotten nothing" on the sender's, when the truth was one line:
        // the disk is full. Unknown free space (a platform that cannot
        // say) accepts, and a write that then fails is caught below.
        let need = size.saturating_sub(offset);
        if let Some(free) = host.free_space(&dir) {
            if free < need {
                let (token, msg) = crate::recv::files::storage_refusal(
                    Some(StorageFailure::NoSpace),
                    &name,
                    "",
                    Some(need),
                    Some(free),
                );
                log.critical(&log.paint(
                    Tone::Err,
                    &format!("  refused {name} from {sender_name}: {msg}"),
                ));
                note_refusal(
                    &report,
                    daemon,
                    &name,
                    size,
                    token,
                    &msg,
                    crate::recv::report::storage_kind(token),
                );
                let r = t
                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                    .await;
                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                return Ok(Step::NextPass);
            }
        }
        // P4: the digest to verify against on completion, the current
        // offer's, else the one persisted with the partial (resume).
        let effective_full = offer_full.clone().or(prior_full);
        // A per-file open failure DECLINES this one file (continue),
        // matching the other offer-accept declines. It must never unwind
        // the receive loop: that would kill every other in-flight transfer.
        let file = if offset > 0 {
            // DEBUG, resilience internal (receiver resuming from offset).
            log.debug(&format!(
                "{name}: resuming at {} ({:.0}%)",
                crate::present::human(offset),
                offset as f64 / size.max(1) as f64 * 100.0
            ));
            // Open with write mode (not append) so we can seek to any
            // position for multi-stream out-of-order writes.
            // safe_resume_part: RESOLVE_BENEATH on Linux, O_NOFOLLOW +
            // fstat regular-file check on other Unix. NO O_EXCL (resume).
            match crate::recv::safe_resume_part(&part_path).await {
                Ok(f) => f,
                Err(e) => {
                    // Typed refusal, never silence: a decline the sender
                    // never hears about is a sender that waits forever.
                    let (token, msg) = crate::recv::files::storage_refusal(
                        host.storage_failure(&e),
                        &name,
                        &e.to_string(),
                        None,
                        None,
                    );
                    log.critical(&log.paint(
                        Tone::Err,
                        &format!("  refused {name} from {sender_name}: {msg}"),
                    ));
                    note_refusal(
                        &report,
                        daemon,
                        &name,
                        size,
                        token,
                        &msg,
                        crate::recv::report::storage_kind(token),
                    );
                    let r = t
                        .send_control(&protocol::refuse_msg(&id, token, &msg))
                        .await;
                    peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                    return Ok(Step::NextPass);
                }
            }
        } else {
            // Restart-from-0: a leftover .part of different content/size
            // (interrupted transfer, or a common filename from another
            // peer) must not block the fresh create. safe_create_part uses
            // O_EXCL to refuse a planted symlink, which EEXISTs on any
            // leftover .part; that Err used to unwind the whole loop. Remove
            // the stale partial first (unlinking a symlink drops the link,
            // not its target); a symlink planted in the gap still trips
            // O_EXCL and is declined below, not followed.
            let _ = std::fs::remove_file(&part_path);
            let created = match (PartMeta {
                size,
                head: offer_head,
                full: effective_full.clone(),
            }
            .store(&meta_path))
            {
                Ok(()) => crate::recv::safe_create_part(&part_path).await,
                Err(e) => Err(e),
            };
            match created {
                Ok(f) => f,
                Err(e) => {
                    // The create failed (disk full, a name the filesystem
                    // refuses, a read-only or unwritable folder). This used
                    // to be a debug line and a silent `continue`, so the
                    // sender re-offered forever. Say why, to both ends.
                    crate::recv::discard_partial(&part_path);
                    let (token, msg) = crate::recv::files::storage_refusal(
                        host.storage_failure(&e),
                        &name,
                        &e.to_string(),
                        None,
                        None,
                    );
                    log.critical(&log.paint(
                        Tone::Err,
                        &format!("  refused {name} from {sender_name}: {msg}"),
                    ));
                    note_refusal(
                        &report,
                        daemon,
                        &name,
                        size,
                        token,
                        &msg,
                        crate::recv::report::storage_kind(token),
                    );
                    let r = t
                        .send_control(&protocol::refuse_msg(&id, token, &msg))
                        .await;
                    peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                    return Ok(Step::NextPass);
                }
            }
        };
        let bar = conn.present.progress(&name, size);
        crate::recv::transfer_truth::note_part(
            &mut *session_parts,
            &name,
            &part_path,
            size,
        );
        let file = Arc::new(file.into_std().await);
        let received = Arc::new(AtomicU64::new(offset));
        let ranges = Arc::new(std::sync::Mutex::new(if offset > 0 {
            vec![(0, offset)]
        } else {
            vec![]
        }));
        st.by_sid.insert(
            (pid.clone(), sid),
            IncomingFile {
                id: id.clone(),
                name,
                size,
                received,
                ranges,
                file,
                part_path,
                full: effective_full,
                inflight: Arc::new(AtomicI64::new(0)),
                end_seen: Arc::new(AtomicBool::new(false)),
                completion: Arc::new(crate::recv::CompletionGate::default()),
                ack_sid: 0,
                last_tick: 0,
                bar,
                write_err: Arc::new(std::sync::Mutex::new(None)),
                stdout: None,
                sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                accepted_on: conn.link(&pid).map(|l| l.source),
            },
        );
        // The accept could not be sent (the link died under us): drop
        // the stream just registered. Its .part stays for the
        // sender's resume on the next link.
        let r = t.send_control(&protocol::accept_msg(&id, offset)).await;
        if peer_step(daemon, &pid, "accept", r, log.as_ref())?.is_none() {
            st.by_sid.remove(&(pid.clone(), sid));
        } else if let Some(dk) = self.peer_device_key(&pid) {
            self.record_access_history(dk, "files", "allowed");
        }
        Ok(Step::Proceed)
    }

    /// `Some("file-park")`.
    pub(in crate::recv::dispatch) fn on_file_park(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut st,
            run: RunArgs {
                to_stdout,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ..
            },
            ..
        } = *self;
        let st = &mut **st;
        if recv_code_path || to_stdout {
            return Ok(Step::NextPass);
        }
        let id = v["id"].as_str().unwrap_or_default();
        let keys: Vec<(String, u32)> = st
            .by_sid
            .iter()
            .filter(|((p, _), inc)| *p == pid && inc.id == id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            if let Some(inc) = st.by_sid.remove(&key) {
                log.debug(&format!(
                    "{}: parked at {} for resume (the sender moved it to another link)",
                    inc.name,
                    crate::present::human(inc.received.load(Ordering::Relaxed))
                ));
                st.park(&host, inc);
            }
        }
        Ok(Step::Proceed)
    }

    /// `Some("file-cancel")`.
    pub(in crate::recv::dispatch) async fn on_file_cancel(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut st,
            run: RunArgs {
                ref mut dir,
                to_stdout,
                ..
            },
            claim: CodeClaim {
                ref mut sender_cancelled,
                recv_code_path,
                ref mut recv_pake_done,
                ref mut code_authority_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        if !admit_code_stream_event(
            &conn,
            &mut *code_authority_cache,
            recv_code_path,
            *recv_pake_done,
            &pid,
            &mut st.by_sid,
            log.as_ref(),
            CodeStreamEvent::Cancel,
        )
        .await?
        {
            return Ok(Step::NextPass);
        }
        let id = v["id"].as_str().unwrap_or_default().to_string();
        let reason: String = v["reason"]
            .as_str()
            .unwrap_or("the sender cancelled it")
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect();
        // Every byte already arrived and the completion is running:
        // its own check decides the file. Removing the partial by
        // name below would pull it from under the completion.
        if st.completing_id(&id).is_some() {
            log.debug(&format!(
                "  file-cancel for {id} after its last byte ({reason}); its completion decides"
            ));
            return Ok(Step::NextPass);
        }
        let keys: Vec<(String, u32)> = st
            .by_sid
            .iter()
            .filter(|((p, _), inc)| *p == pid && inc.id == id)
            .map(|(k, _)| k.clone())
            .collect();
        let remove_part = |part: &Path| {
            let _ = std::fs::remove_file(part);
            let mut meta = part.as_os_str().to_owned();
            meta.push(".meta");
            let _ = std::fs::remove_file(PathBuf::from(meta));
        };
        // The stream may already be parked (the sender's leave can
        // land first and flush it out of the table), so the partial
        // is also found by the name it was offered under.
        let mut names: Vec<String> = Vec::new();
        for k in keys {
            if let Some(inc) = st.by_sid.remove(&k) {
                if !to_stdout {
                    remove_part(inc.part_path.as_path());
                }
                names.push(inc.name.clone());
            }
        }
        if names.is_empty() && !to_stdout {
            if let Some(raw) = v["name"].as_str() {
                let name = filament_transfer::safe_incoming_name(raw);
                let part = dir.join(format!("{name}.part"));
                if part.is_file() {
                    remove_part(part.as_path());
                    names.push(name);
                }
            }
        }
        for name in names {
            log.critical(&log.paint(
                Tone::Warn,
                &format!("  {name}: the sender cancelled it ({reason}); its partial was removed"),
            ));
            *sender_cancelled = Some(format!("{name}: {reason}"));
        }
        Ok(Step::Proceed)
    }

    /// `Some("file-end")`.
    pub(in crate::recv::dispatch) async fn on_file_end(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            run: RunArgs {
                ref mut dir,
                daemon,
                ref output,
                ref report,
                to_stdout,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut recv_pake_done,
                ref mut code_authority_cache,
                ..
            },
            reads: StoreReads {
                ref recv_lane,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Test hook (gate 18 standalone repro): drop the file-end
        // control frame so a fully-received stream is stranded in
        // by_sid, mirrors a sender whose PC tears down before the
        // best-effort file-end is delivered.
        if test_hooks::drop_file_end() {
            return Ok(Step::NextPass);
        }
        if !admit_code_stream_event(
            &conn,
            &mut *code_authority_cache,
            recv_code_path,
            *recv_pake_done,
            &pid,
            &mut st.by_sid,
            log.as_ref(),
            CodeStreamEvent::FileEnd,
        )
        .await?
        {
            return Ok(Step::NextPass);
        }
        let sid = v["sid"].as_u64().unwrap_or(0) as u32;
        // Exactly-once completion: the gate records end_seen and
        // then checks inflight under SeqCst. If a writer drained
        // the stream between those steps, this side claims the
        // completion instead of both sides deferring forever.
        let process_now = {
            match st.by_sid.get_mut(&(pid.clone(), sid)) {
                None => false, // unknown stream
                Some(inc) => {
                    inc.ack_sid = sid;
                    inc.completion.file_end(&inc.inflight, &inc.end_seen)
                }
            }
        };
        if !process_now {
            return Ok(Step::NextPass);
        }
        // No inflight writes: complete now, off the loop.
        let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) else {
            return Ok(Step::NextPass);
        };
        if to_stdout {
            let sender = inc.sender.clone();
            let (f, h) = (inc.file.clone(), host.clone());
            let _ = crate::sim_rt::run_blocking(move || {
                let _ = h.sync_received_file(&f);
            })
            .await;
            stdout_delivered(&inc, &conn, &pid, sid, &report, &ports.env.delivery).await?;
            st.completed += 1;
            conn.note_completed_transfer(&pid, sender.as_deref());
            return Ok(Step::NextPass);
        }
        let from = conn.link(&pid).map(|l| l.shown().to_string()).unwrap_or_default();
        start_completion(
            st,
            &recv_lane,
            &pid,
            sid,
            inc,
            from,
            CompletionCtx {
                dir: &dir,
                output: &output,
                daemon,
                host: &host,
                log: &log,
                report: &report,
                delivery: &ports.env.delivery,
            },
        );
        Ok(Step::Proceed)
    }
}
