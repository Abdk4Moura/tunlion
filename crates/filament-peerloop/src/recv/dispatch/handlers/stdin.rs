//! The terminal: typed lines and the interrupt.

use super::*;

impl RecvLoop<'_> {
    /// `Ev::StdinLine(line)`.
    pub(in crate::recv::dispatch) async fn on_stdin_line(
        &mut self,
        line: String,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref mut sess,
            ref tx,
            ref mut devices,
            run: RunArgs {
                daemon,
                ref report,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ref mut claim_in_flight,
                ref mut claim_held_room,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        let ans = line.to_lowercase();
        if !st.pending.is_empty() {
            // C22/C25: an open question owns stdin, but ONLY explicit
            // answers count. An empty line (stray CR, idle Enter) used
            // to default-decline an offer the user never saw; and any
            // keypress within 300ms of the question appearing is a
            // buffered stroke, not a decision.
            if st.question_shown.elapsed() < Duration::from_millis(300) {
                return Ok(Step::NextPass);
            }
            let mut answered = false;
            if ans == "y" || ans == "yes" {
                answered = true;
                let (qpid, mut qv) = st.pending.pop_front().unwrap();
                conn.present.clear_sticky();
                qv.value["__consent"] = json!(ports.env.consent_token.clone());
                let _ = tx.send(qv.into_event(&qpid)); // re-enter the offer path, consented
            } else if ans == "n" || ans == "no" {
                answered = true;
                let (qpid, qv) = st.pending.pop_front().unwrap();
                conn.present.clear_sticky();
                let qname = filament_transfer::safe_incoming_name(
                    qv.value["name"].as_str().unwrap_or("file"),
                );
                note_refusal(
                    &report,
                    daemon,
                    &qname,
                    qv.value["size"].as_u64().unwrap_or(0),
                    "declined",
                    &format!("declined {qname}"),
                    RefusalClass::Denied,
                );
                log.say(&log.paint(
                    Tone::Dim,
                    &format!(
                        "  declined {}",
                        filament_transfer::safe_incoming_name(
                            qv.value["name"].as_str().unwrap_or("file")
                        )
                    ),
                ));
                if let Some(t) = conn.transport_of(&qpid) {
                    let r = t
                        .send_control(&protocol::decline_msg(
                            qv.value["id"].as_str().unwrap_or_default(),
                        ))
                        .await;
                    peer_step(daemon, &qpid, "decline", r, log.as_ref())?;
                }
            }
            // show the next queued question (or re-show on gibberish)
            if let Some((qpid, qv)) = st.pending.front() {
                let s = conn.link(qpid).map(|l| l.name.clone()).unwrap_or_default();
                let q = offer_question(
                    log.as_ref(),
                    &s,
                    qv.value["name"].as_str().unwrap_or("file"),
                    qv.value["size"].as_u64().unwrap_or(0),
                    *paired,
                );
                if answered {
                    log.say(&q); // a NEW question fronted, permanent line (C25)
                    st.question_shown = Instant::now();
                }
                front_question(conn.present.as_ref(), log.as_ref(), &q, answered);
            } else {
                st.question_open
                    .store(false, std::sync::atomic::Ordering::Relaxed);
            }
        } else if ans == "devices" {
            // C29: session commands, `up` is a place you live in.
            if devices.is_empty() {
                log.say(&log.paint(
                    Tone::Dim,
                    "  no known devices yet, type a code or `pair` to add one",
                ));
            }
            for (n, s) in devices.iter() {
                log.say(&format!(
                    "  {}  {}",
                    log.paint(Tone::Bold, n),
                    log.paint(
                        Tone::Dim,
                        &format!("(channel {})", &host.channel_of(s)[..12])
                    )
                ));
            }
        } else if let Some(n) = ans.strip_prefix("forget ") {
            let n = n.trim();
            if devices.iter().any(|(dn, _)| dn == n) {
                // A typed command that fails is answered, never a
                // reason to stop serving everyone else.
                match ports.store.devices_remove(n) {
                    Ok(()) => {
                        devices.retain(|(dn, _)| dn != n);
                        log.say(&format!(
                            "  {} forgot '{n}', it can no longer find this machine",
                            log.paint(Tone::Ok, log.glyph_ok())
                        ));
                    }
                    Err(e) if daemon => log.say(&format!(
                        "  {} could not forget '{n}': {e:#}; still listening",
                        log.paint(Tone::Err, log.glyph_err())
                    )),
                    Err(e) => return Err(e),
                }
            } else {
                log.say(&log.paint(
                    Tone::Dim,
                    &format!("  no device named '{n}' (try `devices`)"),
                ));
            }
        } else if daemon && (ans == "pair" || ans == "code" || regex_lite_code(&line)) {
            // The console no longer pairs in-session: that ceremony
            // was a v1 code plus a pair secret over a DataChannel the
            // signaling server could MITM. `tunlion add` / `tunlion join` run the
            // SPAKE2 ceremony, and the running daemon picks the new
            // device up from the store.
            log.say(&log.paint(
                Tone::Dim,
                "  to pair a device, run `tunlion add <device>` in another terminal (the other side runs `tunlion join <code>`)",
            ));
        } else if ans == "pair" || ans == "code" {
            sio.emit("pair-create", json!({})).await.ok();
        } else if regex_lite_code(&line) {
            if *claim_in_flight {
                log.say(&log.paint(
                    Tone::Dim,
                    "  (a claim is already in flight, wait for it to resolve)",
                ));
            } else {
                log.say(&format!("  claiming {}...", log.paint(Tone::Brand, &line)));
                *paired = true;
                *claim_in_flight = true;
                // Same race #599 fixed for the `join` claimer: assert
                // no room we are about to leave. A cadence `sync`
                // naming the listening room, handled after the join of
                // the matched room, would move us back out.
                *claim_held_room = sess.release_room_for_claim();
                sio.emit("pair-claim", json!({ "code": line.to_lowercase() }))
                    .await
                    .ok();
            }
        } else if !line.is_empty() {
            log.say(&log.paint(
                Tone::Dim,
                "  (type a code like brave-otter-123 to claim it · `pair` · `devices` · `forget <name>`)",
            ));
        }
        Ok(Step::Proceed)
    }

    /// `Ev::Interrupted`.
    pub(in crate::recv::dispatch) async fn on_interrupted(&mut self) {
        let RecvLoop {
            run: RunArgs {
                stop,
                ..
            },
            ..
        } = *self;
        stop.cancel();
        // Let the supervisor drop this future, then run the SAME
        // cleanup epilogue as ordinary return and setup failure.
        return std::future::pending().await;
    }
}
