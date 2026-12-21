//! Shell-class control messages: L2 streams, PTYs, exec, sync, mounts, ssh signing.

use super::*;

impl RecvLoop<'_> {
    /// `Some( ty @ ("exec-open" | "pty-open" | "l2-open" | "mount-open" | "ssh-sign-request" | "shell-bootstrap"), )`.
    pub(in crate::recv::dispatch) async fn on_unrecognized_open(
        &mut self,
        ty: &str,
        pid: String,
        v: &Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        log.say(&format!(
            "l2: {ty} refused: the peer is not a device recognized here"
        ));
        if let Some(t) = conn.transport_of(&pid) {
            let refusal =
                crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
            if ty == "shell-bootstrap" {
                let mut f = json!({
                    "type": "shell-bootstrap-deny",
                    "reason": refusal.reason,
                });
                refusal.annotate(&mut f);
                let _ = t.send_control(&f).await;
            } else if let Some(sid) = v["sid"].as_u64() {
                let mut f =
                    json!({ "type": "l2-close", "sid": sid, "err": refusal.reason });
                refusal.annotate(&mut f);
                let _ = t.send_control(&f).await;
            }
        }
        Ok(Step::NextPass)
    }

    /// `Some("l2-open-ack")`.
    pub(in crate::recv::dispatch) async fn on_l2_open_ack(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref mut l2_muxes,
            ..
        } = *self;
        if let Some(sid) = l2::wire_sid(&v) {
            if let Some(mux) = l2_muxes.get(&pid) {
                mux.on_open_ack(sid).await;
            }
        }
    }

    /// `Some("mount-open-ack") | Some("sync-open-ack") | Some("pty-open-ack")`.
    pub(in crate::recv::dispatch) async fn on_stream_open_ack(&mut self, pid: String, v: Value) {
        let RecvLoop { ref mut l2_muxes, .. } = *self;
        if let Some(sid) = l2::wire_sid(&v) {
            if let Some(mux) = l2_muxes.get(&pid) {
                mux.on_stream_open_ack(sid, v).await;
            }
        }
    }

    /// `Some("l2-close") | Some("l2-open")`.
    pub(in crate::recv::dispatch) async fn on_l2_frame(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref host,
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut parked_opens,
            ref mut pty_bindings,
            ..
        } = *self;
        let conn = &mut **conn;
        // #927: the initiator closing a PTY stream it opened ends THIS
        // attachment. Resolved BEFORE `on_close` below drops the stream, while
        // its owner can still be checked. Without it the session stayed bound
        // to a sid nobody reads: never detached, so never reaped as idle, and
        // holding its global PTY slot until the 8 h lifetime cap.
        if v["type"].as_str() == Some("l2-close") {
            if let Some(sid) = l2::wire_sid(&v) {
                crate::recv::servers::shell::pty_stream_closed(
                    &ports,
                    &pid,
                    sid,
                    &*l2_muxes,
                    &mut *pty_bindings,
                )
                .await;
            }
        }
        // A warm exec's refusal/expiry arrives as `l2-close` for
        // its sid. Hand the FULL frame to the initiator waiter
        // BEFORE `on_close` retires the stream, so the CLI can
        // render the same code/as/reinvite remedy a cold exec does
        // instead of only the bare reason. Data frames are separate,
        // and a warmer with no waiter ignores this.
        if v["type"].as_str() == Some("l2-close") {
            if let (Some(mux), Some(sid)) =
                (l2_muxes.get(&pid), l2::wire_sid(&v))
            {
                mux.on_exec_initiator_frame(sid, v.clone()).await;
            }
        }
        if let Some(task) = crate::recv::servers::open_forward(
            &ports,
            host.as_ref(),
            &mut *conn,
            pid.clone(),
            &v,
            &mut *l2_muxes,
            *l2_enabled,
            &mut *parked_opens,
        )
        .await
        {
            cleanup.tasks.push(task);
        }
    }

    /// `Some("shell-bootstrap-ack")`.
    #[cfg(unix)]
    pub(in crate::recv::dispatch) async fn on_shell_bootstrap_ack(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        let reply = json!({
            "ok": true,
            "hostkeys": v["hostkeys"].clone(),
            "user": v["user"].clone(),
            "sshd": v["sshd"].clone(),
        });
        ports
            .daemon
            .complete_warm_bootstrap(&conn, &pid, &reply)
            .await;
    }

    /// `Some("shell-bootstrap-deny")`.
    #[cfg(unix)]
    pub(in crate::recv::dispatch) async fn on_shell_bootstrap_deny(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        // The acceptor's refusal, whole: the client shows it, it is not a miss.
        let reply = json!({
            "ok": false,
            "denied": true,
            "err": v["reason"].as_str().unwrap_or("shell bootstrap denied"),
            "reason": v["reason"],
            "code": v["code"],
            "as": v["as"],
        });
        ports
            .daemon
            .complete_warm_bootstrap(&conn, &pid, &reply)
            .await;
    }

    /// `Some("l2-open")`.
    pub(in crate::recv::dispatch) async fn on_l2_open_unserved(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if let (Some(t), Some(sid)) = (conn.transport_of(&pid), l2::wire_sid(&v)) {
            let refusal =
                serving_off_refusal(&conn, &pid, crate::refusal::Code::TunnelOff, None);
            let _ = t.send_control(&refusal.close_frame(sid)).await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("shell-bootstrap")`.
    #[cfg(unix)]
    pub(in crate::recv::dispatch) async fn on_shell_bootstrap_unserved(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if let Some(t) = conn.transport_of(&pid) {
            let refusal =
                serving_off_refusal(&conn, &pid, crate::refusal::Code::ShellOff, Some(&v));
            let mut f = json!({
                "type": "shell-bootstrap-deny",
                "reason": refusal.reason,
            });
            refusal.annotate(&mut f);
            let _ = t.send_control(&f).await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("shell-bootstrap")`.
    #[cfg(feature = "ssh-bootstrap")]
    pub(in crate::recv::dispatch) async fn on_shell_bootstrap(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut st,
            ref tx,
            run: RunArgs { ref shell_user, .. },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        let Some(t) = conn.transport_of(&pid) else {
            crate::conn::dropped_no_transport(log.as_ref(), &pid, "shell-bootstrap");
            return Ok(Step::NextPass);
        };
        // #30 GAP 2 (shell): honor the pending_proven hold. If a
        // possession-sig challenge is still in flight for this peer
        // and the binding is not yet Proven, do NOT refuse on
        // Inferred: the identity-expose that flips us to Proven is a
        // SEPARATE event this single-consumer loop must process, so
        // blocking inline would deadlock. Re-inject the bootstrap
        // shortly and let the loop drain. The hold entry clears on
        // Proven OR at the 3s deadline, so this self-terminates and
        // the re-injected bootstrap is then decided for real.
        {
            let challenge_in_flight =
                st.pending_proven.lock().unwrap().contains_key(&pid);
            let proven = conn
                .link(&pid)
                .map(|l| l.is_proven())
                .unwrap_or(false);
            if challenge_in_flight && !proven {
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
        }
        // Bootstrap asks the same core gate as exec, PTY and the
        // certificate signer, including authenticated legacy pairs.
        let gate = crate::shell_gate::shell_gate(conn, &pid);
        let dev = gate.device.clone();
        if !gate.allowed() {
            let mut refusal = gate.refusal();
            let who = dev.as_deref().unwrap_or("<unverified>");
            log.say(&format!("l2: shell bootstrap refused: {who}: {}", refusal.reason));
            // Filed only when this bootstrap asks; otherwise the newest is reported.
            crate::shell::off::attach_request(host.as_ref(), &mut refusal, gate.device_pub, Some(&v), "shell");
            let mut f = json!({
                "type": "shell-bootstrap-deny",
                "reason": refusal.reason,
            });
            refusal.annotate(&mut f);
            let _ = t.send_control(&f).await;
            return Ok(Step::NextPass);
        }
        // The engine allowed an authenticated device key; name it by the
        // petname this device keeps for it, else by its key.
        let device = dev.unwrap_or_else(|| {
            gate.device_pub.map(|k| hex::encode(&k[..8])).unwrap_or_default()
        });
        // The bootstrap only REPORTS: this device's ssh host keys (read, so the
        // initiator can pin them), the serving account and whether an sshd
        // listens on the port `tunlion ssh` will dial. Nothing is
        // written: tunlion never edits authorized_keys or the sshd config.
        // The initiator's ssh authenticates with the user's own keys.
        let hostkeys = host.ssh_host_pubkeys();
        // The account ssh logs in as is the one resolver's answer, the same
        // as for a shell or exec: refused with the lock named, never guessed.
        let who = host.machine_label();
        let login = match crate::shell::admit::login_for(&host.daemon_account(), v["as"].as_str(), &gate, shell_user, &who) {
            Ok(l) => l.account,
            Err(refusal) => {
                log.say(&format!("l2: shell bootstrap refused: {device}: {}", refusal.reason));
                let mut f = json!({ "type": "shell-bootstrap-deny", "reason": refusal.reason });
                refusal.annotate(&mut f);
                let _ = t.send_control(&f).await;
                return Ok(Step::NextPass);
            }
        };
        let ssh_port = v["ssh_port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(22);
        let sshd = sshd_listening(ssh_port).await;
        log.say(&format!("l2: ssh host keys sent to '{device}'"));
        let _ = t
            .send_control(&json!({
                "type": "shell-bootstrap-ack",
                "hostkeys": hostkeys,
                "user": login,
                "sshd": sshd,
                "ssh_port": ssh_port
            }))
            .await;
        Ok(Step::NextPass)
    }

    /// `Some("shell-bootstrap")`.
    #[cfg(not(feature = "ssh-bootstrap"))]
    pub(in crate::recv::dispatch) async fn on_shell_bootstrap_unavailable(
        &mut self,
        pid: String,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if let Some(t) = conn.transport_of(&pid) {
            let _ = t
                .send_control(&json!({
                    "type": "shell-bootstrap-deny",
                    "reason": "ssh bootstrap is not available in this build",
                }))
                .await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("pty-open")`.
    pub(in crate::recv::dispatch) async fn on_pty_open(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let peer_dk = self.peer_device_key(&pid);
        let sid = l2::wire_sid(&v);
        if let Some(cut) = self.cut_key(&pid) {
            if let (Some(t), Some(sid)) = (self.conn.transport_of(&pid), sid) {
                let refusal =
                    crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None);
                let mut f =
                    json!({ "type": "l2-close", "sid": sid, "err": refusal.reason });
                refusal.annotate(&mut f);
                let _ = t.send_control(&f).await;
            }
            if super::control_links::allow_rate_limited(
                &mut self.reads.denied_history_rate,
                &cut,
                Duration::from_secs(10),
            ) {
                self.record_access_history(cut, "shell", "denied");
            }
            return;
        }
        let parked_before = self.parked_opens.len();
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut pty_bindings,
            ref mut parked_opens,
            run: RunArgs {
                ref mut shell_user,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        crate::recv::servers::shell::open_pty(
            &ports,
            &mut *conn,
            pid.clone(),
            &v,
            &shell_user,
            &mut *l2_muxes,
            &mut *pty_bindings,
            *l2_enabled,
            &mut *parked_opens,
        )
        .await;
        let opened = sid.is_some_and(|s| {
            self.pty_bindings
                .get(&pid)
                .is_some_and(|m| m.contains_key(&s))
        });
        let parked = !opened && self.parked_opens.len() > parked_before;
        if let Some(dk) = peer_dk {
            if opened {
                self.record_access_history(dk, "shell", "allowed");
            } else if !parked
                && super::control_links::allow_rate_limited(
                    &mut self.reads.denied_history_rate,
                    &dk,
                    Duration::from_secs(10),
                )
            {
                self.record_access_history(dk, "shell", "denied");
            }
        }
    }

    /// `Some("exec-open-ack") | Some("exec-close") | Some("exec-alive-ack")`.
    pub(in crate::recv::dispatch) async fn on_exec_ack(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut l2_muxes,
            ..
        } = *self;
        if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
            mux.on_exec_initiator_frame(sid, v.clone()).await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("link-revoked")`.
    pub(in crate::recv::dispatch) async fn on_link_revoked(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) -> Result<Step> {
        #[cfg(feature = "sim")]
        crate::sim::link_trace::record(crate::sim::LinkEvent::CloseReceived {
            at_ms: filament_transport::clock::now_ms(),
            uid: self.conn.my_uid.clone(),
            pid: pid.clone(),
            nonce: v["nonce"].as_str().map(str::to_string),
            reason: crate::conn::PathRefusal::from_frame(&v)
                .map(|r| r.wire().to_string())
                .or_else(|| v["reason"].as_str().map(str::to_string))
                .unwrap_or_else(|| "link-revoked".to_string()),
            source: event_source.map(|s| format!("{s:?}")),
        });
        if let Some(reason) = crate::conn::PathRefusal::from_frame(&v) {
            let answer = l2::mux::answer_link_revoked(
                self.l2_muxes.get(&pid),
                self.conn.reply_transports(&pid, event_source),
                &v,
            ).await;
            self.log.debug(&format!("path refusal from {pid} ({}): {}", reason.wire(), answer.describe()));
            // Acked first, then the link leaves: no work is placed on a link
            // the peer closed, from this frame on.
            if reason.closes() {
                self.conn.on_link_close(&pid, event_source);
            }
            return Ok(Step::NextPass);
        }
        // The refusal carries the signed objects that cut this device, when the
        // peer holds them: record them as gossip from that peer (the same
        // verified insert), so this device knows its own standing and not only
        // that a link closed.
        if let Some(notice) = v.get("notice").filter(|n| n.is_object()) {
            self.on_object_gossip(pid.clone(), notice.clone());
        }
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut l2_muxes,
            ..
        } = *self;
        let conn = &mut **conn;
        // Recorded where every warm exec on this link reads it, and
        // only then acknowledged (see `answer_link_revoked`).
        let answer = l2::mux::answer_link_revoked(
            l2_muxes.get(&pid),
            conn.reply_transports(&pid, event_source),
            &v,
        )
        .await;
        // The peer cut this device and said why: keep it where `status` and the
        // verbs read refusals, so the person is told, not left with a dead link.
        if let Some(why) = v["reason"].as_str().filter(|w| !w.is_empty()) {
            let name = conn
                .link(&pid)
                .map(|l| crate::conn::refused_name(l, &pid))
                .unwrap_or_else(|| pid.clone());
            let key = conn.link(&pid).and_then(crate::access_gate::peer_device_key).map(hex::encode);
            let code = v["code"].as_str().and_then(crate::refusal::Code::from_wire);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            crate::conn::record_refusal(
                &mut conn.refused,
                name,
                crate::conn::HeldRefusal { why: why.to_string(), at: now, code, key },
            );
        }
        log.debug(&format!(
            "link-revoked from {pid}: {} (nonce {})",
            answer.describe(),
            v["nonce"].as_str().unwrap_or("none")
        ));
        Ok(Step::NextPass)
    }

    /// `Some("exec-alive") | Some("exec-signal") | Some("exec-credit")`.
    pub(in crate::recv::dispatch) async fn on_exec_stream_control(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ref mut l2_muxes,
            ..
        } = *self;
        let conn = &mut **conn;
        // Output grants ride `exec-credit` and every heartbeat;
        // they feed the served session's output pumps directly.
        if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
            mux.on_exec_credit(sid, &v).await;
        }
        if let (Some(mux), Some(sid), Some(msg)) = (
            l2_muxes.get(&pid),
            l2::wire_sid(&v),
            crate::l2::mux::ExecCtl::from_frame(&v),
        ) {
            // Answer a heartbeat on the link it came in on: the
            // initiator holds the session to these answers, so a
            // daemon killed outright is noticed within seconds
            // instead of when the transport finally times out.
            let live = mux.exec_control(sid, msg).await;
            if live && msg == crate::l2::mux::ExecCtl::Alive {
                if let Some(t) = conn.transport_of(&pid) {
                    let _ = t
                        .send_control(&json!({ "type": "exec-alive-ack", "sid": sid }))
                        .await;
                }
            }
        }
        Ok(Step::NextPass)
    }

    /// `Some("exec-open")`.
    pub(in crate::recv::dispatch) async fn on_exec_open(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        crate::test_hooks::latmark("exec acceptor-rx");
        crate::test_hooks::exec_open_hold();
        let peer_dk = self.peer_device_key(&pid);
        let sid = l2::wire_sid(&v);
        if let Some(cut) = self.cut_key(&pid) {
            if let (Some(t), Some(sid)) = (self.conn.transport_of(&pid), sid) {
                let refusal =
                    crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None);
                let mut f =
                    json!({ "type": "l2-close", "sid": sid, "err": refusal.reason });
                refusal.annotate(&mut f);
                let _ = t.send_control(&f).await;
            }
            if super::control_links::allow_rate_limited(
                &mut self.reads.denied_history_rate,
                &cut,
                Duration::from_secs(10),
            ) {
                self.record_access_history(cut, "shell", "denied");
            }
            return Ok(Step::NextPass);
        }
        let parked_before = self.parked_opens.len();
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut parked_opens,
            run: RunArgs {
                ref mut shell_user,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let opened = ports
            .servers
            .open_exec(
                &mut *conn,
                pid.clone(),
                &v,
                &shell_user,
                &mut *l2_muxes,
                *l2_enabled,
                &mut *parked_opens,
            )
            .await;
        crate::test_hooks::latmark("exec acceptor-opened");
        let parked = !opened && self.parked_opens.len() > parked_before;
        if let Some(dk) = peer_dk {
            if opened {
                self.record_access_history(dk, "shell", "allowed");
            } else if !parked
                && super::control_links::allow_rate_limited(
                    &mut self.reads.denied_history_rate,
                    &dk,
                    Duration::from_secs(10),
                )
            {
                self.record_access_history(dk, "shell", "denied");
            }
        }
        Ok(Step::NextPass)
    }

    /// `Some("sync-open")`.
    pub(in crate::recv::dispatch) async fn on_sync_open(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref sync_tasks,
            ref mut l2_muxes,
            ref mut parked_opens,
            run: RunArgs {
                ref mut dir,
                stop,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        if stop.is_cancelled() {
            return Ok(Step::NextPass);
        }
        if conn.transport_of(&pid).is_none() {
            crate::conn::dropped_no_transport(log.as_ref(), &pid, "sync-open");
            return Ok(Step::NextPass);
        }
        if let Some((sid, task)) = crate::recv::servers::dispatch_open_sync(
            &ports,
            host.as_ref(),
            &mut *conn,
            &pid,
            &v,
            &mut *l2_muxes,
            &dir,
            &mut *parked_opens,
        )
        .await
        {
            sync_tasks
                .track_sync_task(pid.clone(), sid, task, log.as_ref())
                .await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("ssh-sign-request")`.
    pub(in crate::recv::dispatch) async fn on_ssh_sign_request_unserved(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if let (Some(t), Some(sid)) = (conn.transport_of(&pid), v["sid"].as_u64()) {
            let _ = t
                .send_control(&json!({
                    "type": "l2-close",
                    "sid": sid,
                    "err": crate::refusal::SHELL_OFF_REASON,
                }))
                .await;
        }
        Ok(Step::NextPass)
    }

    /// `Some("ssh-sign-request")`.
    pub(in crate::recv::dispatch) async fn on_ssh_sign_request(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            ref mut parked_opens,
            ..
        } = *self;
        let conn = &mut **conn;
        let Some(t) = conn.transport_of(&pid) else {
            crate::conn::dropped_no_transport(log.as_ref(), &pid, "ssh-sign-request");
            return Ok(Step::NextPass);
        };
        ports
            .servers
            .ssh_sign(&mut *conn, &pid, t, &v, &mut *parked_opens)
            .await;
        Ok(Step::NextPass)
    }

    /// `Some("mount-open")`.
    pub(in crate::recv::dispatch) async fn on_mount_open_unserved(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        refuse_unserved_open(
            &conn,
            &pid,
            &v,
            "mount serving is off in this core profile",
        )
        .await;
        Ok(Step::NextPass)
    }

    /// `Some("mount-open")`.
    #[cfg(not(feature = "mount-server"))]
    pub(in crate::recv::dispatch) async fn on_mount_open_unavailable(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        // The frame vocabulary stays in the common receive loop,
        // but a reduced build has no mount endpoint to admit it.
        refuse_unserved_open(
            &conn,
            &pid,
            &v,
            "mount server is not available in this build",
        )
        .await;
        Ok(Step::NextPass)
    }

    /// `Some("mount-open")`.
    #[cfg(feature = "mount-server")]
    pub(in crate::recv::dispatch) async fn on_mount_open(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut l2_muxes,
            ..
        } = *self;
        let conn = &mut **conn;
        // The endpoint returns the serving task so a future driver
        // can join it; binding and dropping it here is today's
        // detached behaviour, unchanged.
        if let Some(task) = crate::mount::handle_mount_open(
            &mut *conn,
            &pid,
            &v,
            &mut *l2_muxes,
            &ports.daemon.fleet_share_root(),
        )
        .await
        {
            cleanup.tasks.push(task);
        }
        Ok(Step::NextPass)
    }

    /// `Some("pty-resize")`.
    pub(in crate::recv::dispatch) async fn on_pty_resize(
        &mut self,
        // Read only by the PTY server; a build without one answers nothing.
        #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            #[cfg(feature = "pty-server")]
            ref mut ports,
            #[cfg(feature = "pty-server")]
            ref mut l2_muxes,
            #[cfg(feature = "pty-server")]
            ref mut pty_bindings,
            ..
        } = *self;
        let Some(sid) = l2::wire_sid(&v) else {
            return Ok(Step::NextPass);
        };
        let cols = v["cols"].as_u64().unwrap_or(80) as u16;
        let rows = v["rows"].as_u64().unwrap_or(24) as u16;
        // #4: resize the persistent session bound to this sid (not a
        // link-local serve_pty). Falls back to the mux resizer if the
        // sid isn't a known session binding (defensive).
        #[cfg(feature = "pty-server")]
        crate::recv::servers::shell::pty_resize(
            &ports,
            &pid,
            &v,
            &mut *l2_muxes,
            &mut *pty_bindings,
        )
        .await;
        Ok(Step::Proceed)
    }

    /// `Some("pty-close")`.
    pub(in crate::recv::dispatch) async fn on_pty_close(
        &mut self,
        // Read only by the PTY server; a build without one answers nothing.
        #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] pid: String,
        #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] v: Value,
    ) {
        let RecvLoop {
            #[cfg(feature = "pty-server")]
            ref mut ports,
            #[cfg(feature = "pty-server")]
            ref mut l2_muxes,
            #[cfg(feature = "pty-server")]
            ref mut pty_bindings,
            ..
        } = *self;
        #[cfg(feature = "pty-server")]
        crate::recv::servers::shell::pty_close(
            &ports,
            &pid,
            &v,
            &l2_muxes,
            &mut *pty_bindings,
        )
        .await;
    }
}
