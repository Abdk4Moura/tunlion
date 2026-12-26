//! Transfer events: chunks, completions and stalls.

use super::*;

impl RecvLoop<'_> {
    /// `Ev::MaybeComplete(pid, sid)`.
    pub(in crate::recv::dispatch) async fn on_maybe_complete(
        &mut self,
        pid: String,
        sid: u32,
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
        // A background writer task finished and was the last inflight,
        // and end_seen was already set. Complete it (verify + delivery
        // ack), off the loop. Continuation is bound to the
        // code-authorized link; a completion with no link finishes
        // bytes already written.
        if !admit_code_stream_event(
            &conn,
            &mut *code_authority_cache,
            recv_code_path,
            *recv_pake_done,
            &pid,
            &mut st.by_sid,
            log.as_ref(),
            CodeStreamEvent::Completion,
        )
        .await?
        {
            return Ok(Step::NextPass);
        }
        if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
            if to_stdout {
                let sender = inc.sender.clone();
                stdout_delivered(&inc, &conn, &pid, inc.ack_sid, &report, &ports.env.delivery).await?;
                st.completed += 1;
                conn.note_completed_transfer(&pid, sender.as_deref());
                return Ok(Step::NextPass);
            }
            let from = conn.link(&pid).map(|l| l.shown().to_string()).unwrap_or_default();
            let carrier = conn.link(&pid).map(|l| l.carrier());
            start_completion(
                st,
                &recv_lane,
                &pid,
                sid,
                inc,
                from,
                carrier,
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
        }
        Ok(Step::Proceed)
    }

    /// `Ev::Chunk(pid, sid, offset, data)`.
    pub(in crate::recv::dispatch) async fn on_chunk(
        &mut self,
        pid: String,
        sid: u32,
        offset: Option<u64>,
        data: bytes::Bytes,
    ) -> Result<Step> {
        if data.len() <= 4096 {
            crate::test_hooks::latmark(&format!("exec loop-chunk sid={sid} len={}", data.len()));
        }
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref tx,
            ref writer_tasks,
            ref mut l2_muxes,
            run: RunArgs {
                ref mut dir,
                daemon,
                ref report,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut recv_pake_done,
                ref mut code_authority_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Continuation is bound to the code-authorized link.
        if !l2::is_l2_sid(sid)
            && !admit_code_stream_event(
                &conn,
                &mut *code_authority_cache,
                recv_code_path,
                *recv_pake_done,
                &pid,
                &mut st.by_sid,
                log.as_ref(),
                CodeStreamEvent::Chunk,
            )
            .await?
        {
            return Ok(Step::NextPass);
        }
        // L2 streams live in the HIGH half of the sid space, route them
        // to the tunnel mux, never the file-transfer table (the pure
        // high-bit prefix check keeps file send/recv byte-identical).
        // No serving-posture gate here: l2_enabled says whether WE
        // serve L2 opens, but inbound frames also carry replies to
        // streams WE opened (a plain-`up` daemon's warm pty open gets
        // its output dropped as "unknown sid" otherwise, and the
        // verify then misreports a granted session as refused). The
        // mux-map miss below still drops anything truly unknown.
        // A write to this file already failed: stop taking its bytes and
        // tell the sender why, now, instead of letting it stream the rest
        // into a disk that cannot hold it.
        let failed = if l2::is_l2_sid(sid) {
            None
        } else {
            st.by_sid
                .get(&(pid.clone(), sid))
                .and_then(|inc| inc.write_err.lock().unwrap().clone())
        };
        if let Some(wf) = failed {
            if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
                let from = conn.link(&pid).map(|l| l.shown().to_string()).unwrap_or_default();
                st.verify_fails.remove(&inc.id);
                let (fid, token, msg) = refuse_failed_write(
                    inc,
                    &dir,
                    &wf,
                    &from,
                    daemon,
                    &report,
                    log.as_ref(),
                    host.as_ref(),
                );
                if let Some(t) = conn.transport_of(&pid) {
                    let _ = t
                        .send_control(&protocol::refuse_msg(&fid, token, &msg))
                        .await;
                }
            }
            return Ok(Step::NextPass);
        }
        if l2::is_l2_sid(sid) {
            if let Some(mux) = l2_muxes.get(&pid) {
                mux.on_frame(sid, data).await;
            }
        } else if let Some(inc) = st.by_sid.get_mut(&(pid.clone(), sid)) {
            // --- TRACE recv path ---
            let trace = cfg!(feature = "debug-logs") && ports.env.trace_throughput;
            let t_recv_start = if trace {
                Some(filament_transport::clock::Instant::now())
            } else {
                None
            };
            // Determine the write position: absolute offset from the
            // sender. Both QUIC and DataChannel now frame the offset.
            // An offsetless frame is impossible under the new scheme.
            let pos: u64 = match offset {
                Some(off) => off,
                None => {
                    dlog!(
                        "[recv] REFUSING offsetless chunk sid={sid}: transport must frame offset"
                    );
                    return Ok(Step::NextPass);
                }
            };
            // The peer chose both the offset and the length. Nothing it
            // writes may land past the size it offered (a sparse file of
            // any size is otherwise one frame away), and the coverage
            // list must stay bounded (every disjoint chunk adds a range).
            if !chunk_fits_offer(pos, data.len(), inc.size)
                || inc.ranges.lock().map(|r| r.len()).unwrap_or(usize::MAX)
                    >= MAX_RECV_RANGES
            {
                log.debug(&format!(
                    "  refusing chunk for sid {sid} from {pid}: {} bytes at {pos} is outside the offered {} bytes or too fragmented",
                    data.len(),
                    inc.size
                ));
                return Ok(Step::NextPass);
            }
            inc.inflight.fetch_add(1, Ordering::SeqCst);
            let file = Arc::clone(&inc.file);
            let stdout_sink = inc.stdout.clone();
            let inflight = Arc::clone(&inc.inflight);
            let end_seen = Arc::clone(&inc.end_seen);
            let completion = Arc::clone(&inc.completion);
            let ranges = Arc::clone(&inc.ranges);
            let received = Arc::clone(&inc.received);
            let write_err = Arc::clone(&inc.write_err);
            let tx = tx.clone();
            let pid_c = pid.clone();
            let data_len = data.len();
            let trace_inner = trace;
            writer_tasks.spawn(pid.clone(), sid, move || {
                // Own the inflight count before touching the sink: even
                // a panic in the write path must decrement it, and, when
                // this was the last writer, wake the event loop.
                let _inflight = InflightGuard {
                    inflight,
                    end_seen,
                    completion,
                    tx,
                    write_err: Arc::clone(&write_err),
                    pid: pid_c,
                    sid,
                };
                let t_pwrite = if trace_inner {
                    Some(filament_transport::clock::Instant::now())
                } else {
                    None
                };
                // `pwrite_at` reports how many iterations the write took;
                // more than one means a genuine short write. It used to
                // print that itself, which put terminal output inside the
                // byte-writing primitive. The primitive returns the fact
                // now and the decision to report it lives out here.
                // `-o -` writes in order instead: stdout may be a pipe.
                let wrote = match &stdout_sink {
                    Some(sink) => crate::recv::stdout_put(sink, pos, &data),
                    None => filament_transfer::pwrite_at(&file, &data, pos),
                };
                if let Err(e) = &wrote {
                    // Write failed: do NOT record coverage (leaves the gap),
                    // and record WHY, once. A full disk or a filesystem gone
                    // read-only fails every later write too, and the event
                    // loop turns this into a typed refusal instead of three
                    // re-fetches and a false "corrupt file" verdict.
                    {
                        let mut slot = write_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(crate::recv::WriteFailure::from_io(e));
                        }
                    }
                    dlog!("[recv] pwrite_at FAILED at pos={pos} len={data_len}: {e}");
                } else {
                    if let Ok(iters) = &wrote {
                        if *iters > 1 {
                            dlog!(
                                "[recv] short write: {iters} iterations for {data_len} bytes at {pos}"
                            );
                        }
                    }
                    // Write succeeded: record coverage AFTER bytes landed.
                    let mut r = ranges.lock().unwrap();
                    let (_delta, total) = filament_transfer::record_range(&mut *r, pos, data_len);
                    drop(r);
                    // fetch_max, not store: writer tasks run concurrently, so
                    // a task that locked earlier (lower union total) can reach
                    // this line AFTER one that locked later (higher total). The
                    // union total is monotonic, so max() keeps `received` from
                    // regressing to a stale value (which would spuriously trip
                    // the `recvd < size` gate in verify_incoming). Serialized in
                    // the old event-loop path; this race is new to the writer.
                    received.fetch_max(total, Ordering::Relaxed);
                }
                let pwrite_us = t_pwrite.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                if trace_inner && pwrite_us > 1000 {
                    dlog!(
                        "[TRACE recv spawn_blocking] pos={} len={} pwrite={}us",
                        pos,
                        data_len,
                        pwrite_us
                    );
                }
            });
            let recv_us = t_recv_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
            if trace && recv_us > 500 {
                dlog!(
                    "[TRACE recv Ev::Chunk] sid={} offset={:?} len={} dispatch={}us",
                    sid,
                    offset,
                    data_len,
                    recv_us
                );
            }
            let r = inc.received.load(Ordering::Relaxed);
            if r != inc.last_tick {
                inc.bar.tick(r);
                inc.last_tick = r;
            }
        } else {
            // Chunk arrived for unknown (pid, sid). Late chunks from a
            // superseded stream are expected here and drop silently, but a
            // sender streaming into an unregistered sid must learn of it:
            // answer with an explicit close for that sid (throttled per
            // (pid, sid)) so its stall ladder resumes instead of the bytes
            // vanishing until a timeout. Chunks for a stream that is
            // completing off-loop are already fully received; stay silent.
            log.debug(&format!(
                "  dropping chunk for unknown sid {sid} from {pid} ({} bytes)",
                data.len()
            ));
            // The upgrade-verify probe is a reserved sid whose contract is
            // "dropped harmlessly, activity stamped" (see judge_upgrade_standby):
            // answering it with a close would punish the prober for probing.
            if sid != crate::limits::VERIFY_PROBE_SID
                && !st.completing.contains_key(&(pid.clone(), sid))
            {
                let now = Instant::now();
                let due = st
                    .unknown_sid_last_close
                    .get(&(pid.clone(), sid))
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(5));
                if due {
                    st.unknown_sid_last_close.insert((pid.clone(), sid), now);
                    if let Some(t) = conn.transport_of(&pid) {
                        let _ = t
                            .send_control(&json!({
                                "type": "l2-close",
                                "sid": sid,
                                "err": "stream not registered on this link",
                            }))
                            .await;
                    }
                }
            }
        }
        Ok(Step::Proceed)
    }

    /// `Ev::TransferStalled(pid, idle_ms)`.
    pub(in crate::recv::dispatch) async fn on_transfer_stalled(
        &mut self,
        pid: String,
        idle_ms: u64,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut st,
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // DEBUG, resilience internal (inbound stall detection).
        log.debug(&log.paint(
            Tone::Warn,
            &format!("  inbound stall: {idle_ms}ms with no data from peer, parking partial for resume"),
        ));
        // P0 partial-preservation: flush THIS peer's in-flight partials
        // to their `.part` on disk and release the in-memory handles, so
        // the C23 "already receiving" guard doesn't reject the sender's
        // resume-offer on the FRESH repair link. The `.part` + `.meta`
        // stay on disk; the resume re-opens them from the saved offset
        // (no restart-from-zero). Only this peer's streams are dropped,
        // other links keep flowing.
        let had_inbound = st.by_sid.keys().any(|(p, _)| *p == pid);
        let stale: Vec<(String, u32)> = st
            .by_sid
            .keys()
            .filter(|(p, _)| *p == pid)
            .cloned()
            .collect();
        for key in stale {
            if let Some(inc) = st.by_sid.remove(&key) {
                log.debug(&format!(
                    "{}: parked at {} for resume",
                    inc.name,
                    crate::present::human(inc.received.load(Ordering::Relaxed))
                ));
                st.park(&host, inc);
            }
        }
        // Two-party path switch: with an inbound transfer in flight this
        // side is the receiver: park and stay put (no unilateral re-dial
        // or relay escalate); the sender holds the transfer state and
        // proposes the switch, this side answers as responder and accepts
        // the resume only when identity proves on the new path. Data the
        // sender keeps streaming into the parked sid is refused explicitly
        // by the unknown-sid close. With NO inbound transfer in flight this
        // side is the sender (verdict-edge emission): propose via the ladder.
        // A peer with no link has nothing to propose on (a repeat of the
        // orphaned-transfer park finds its streams already parked).
        if !had_inbound && conn.links.contains_key(&pid) {
            let rung = conn.correct_stall(&pid).await;
            log.debug(&format!("  outbound stall proposal for {pid}: rung {rung:?}"));
        }
    }
}
