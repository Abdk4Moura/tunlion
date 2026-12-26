//! Receive completions run off the loop on the completion lane: the
//! fsync, whole-file check and rename, and the answers the loop sends after.

use super::*;

/// What a receive completion came to (`run_completion`).
pub(super) enum Completion {
    /// A write had already failed: the partial was dropped, and this is the
    /// typed refusal for the sender (`refuse_failed_write`).
    Refused { fid: String, token: &'static str, msg: String },
    /// The whole-file digest matched and the file was stored.
    Verified { name: String },
    /// No digest was offered; the file was stored by size (no ack).
    Unverified,
    /// Stored by an earlier completion of the same stream (duplicate).
    NotPlaced,
    /// The digest is still wrong after `MAX_VERIFY_FAILS` re-fetches: the
    /// partial is kept and the transfer fails.
    GaveUp { name: String },
    /// The digest did not match: re-fetch from `req_offset` (0 when the
    /// bytes were corrupt). The stream goes back into `by_sid`.
    Refetch { inc: Box<IncomingFile>, req_offset: u64, restart_from_zero: bool },
    /// Placing the file failed; the loop fails as it did when this ran inline.
    Failed(anyhow::Error),
}

/// `receive -o -`: the sender said the stream ended. Every byte written in
/// order and the digest of what was written matching the offered one is a
/// delivery like a file's, and is acked the same way, so the sender can report
/// it verified. Anything else ends the receive with the reason: the bytes are
/// already out and stdout cannot be rewound to re-fetch them.
pub(super) async fn stdout_delivered(
    inc: &IncomingFile,
    conn: &Conn,
    pid: &str,
    sid: u32,
    report: &RecvReport,
    delivery: &Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
) -> Result<()> {
    let Some(sink) = &inc.stdout else {
        return Ok(());
    };
    let (verdict, written) = {
        let s = sink
            .lock()
            .map_err(|_| anyhow::anyhow!("the stdout writer for {} failed", inc.name))?;
        (s.verdict(inc.size, inc.full.as_deref()), s.written())
    };
    if let Err(why) = verdict {
        bail!("{}: {why}", inc.name);
    }
    inc.bar.done(written);
    let carrier = conn.link(pid).map(|l| l.carrier());
    report.note_stored(&inc.name, written, inc.full.as_deref(), "-", carrier.as_deref());
    // A retry of this transfer (its ack lost across a rebuilt link) is then
    // re-acked by the offer path instead of opening a fresh sink that would
    // write the whole file to stdout a second time.
    if let Ok(mut m) = delivery.lock() {
        m.insert(
            inc.id.clone(),
            crate::recv::ports::DeliveredFile {
                name: inc.name.clone(),
                size: inc.size,
                full: inc.full.clone(),
                stored_name: "-".to_string(),
            },
        );
    }
    if inc.full.is_some() {
        if let Some(t) = conn.transport_of(pid) {
            let _ = t
                .send_control(&protocol::delivery_ack_msg(&inc.id, sid))
                .await;
            let _ = t.flush().await;
        }
    }
    Ok(())
}

/// Finalize streams whose bytes are complete but whose sender left before
/// `file-end` (`files::take_swept_streams`). The finalize (fsync, rename,
/// record) runs on the receive lane, OFF the loop; each stream is held in
/// `completing` until it is answered (`StoreDone::Swept`), so the one-shot
/// exits wait for it. `-o -` keeps its inline path: it is one-shot only.
///
/// Returns the senders whose stdout transfer completed here.
pub(super) async fn sweep_completed_streams(
    st: &mut RecvState,
    lane: &StoreLane,
    conn: &Conn,
    to_stdout: bool,
    cx: CompletionCtx<'_>,
) -> Result<Vec<String>> {
    let mut senders: Vec<String> = Vec::new();
    for ((pid, sid), inc) in crate::recv::files::take_swept_streams(&mut st.by_sid, conn) {
        if to_stdout {
            crate::recv::files::finish_swept_stdout(cx.host, &inc).await?;
            st.completed += 1;
            senders.extend(inc.sender.clone());
            continue;
        }
        cx.log.say(&cx.log.paint(
            Tone::Dim,
            &format!(
                "  ({} fully received, sender left before file-end; finalizing)",
                inc.name
            ),
        ));
        // `-o NAME` names the first file stored, as in `start_completion`.
        let rename_to = if st.completed == 0 && st.completing.is_empty() {
            cx.output.clone()
        } else {
            None
        };
        st.completing.insert(
            (pid.clone(), sid),
            CompletionInFlight { id: inc.id.clone(), reoffers: Vec::new() },
        );
        let sender = inc.sender.clone();
        let carrier = conn.link(&pid).map(|l| l.carrier());
        let (host, log, report, delivery) =
            (cx.host.clone(), cx.log.clone(), cx.report.clone(), cx.delivery.clone());
        let (dir, daemon) = (cx.dir.to_path_buf(), cx.daemon);
        lane.run("completion sweep", async move {
            let placed = crate::recv::files::finalize_incoming(
                &host,
                log.as_ref(),
                inc,
                &dir,
                rename_to.as_deref(),
                daemon,
                "",
                carrier.as_deref(),
                &report,
                &delivery,
            )
            .await;
            StoreDone::Swept { pid, sid, sender, placed }
        });
    }
    Ok(senders)
}

/// The invocation-wide inputs of a receive completion.
pub(super) struct CompletionCtx<'a> {
    pub(super) dir: &'a Path,
    pub(super) output: &'a Option<String>,
    pub(super) daemon: bool,
    pub(super) host: &'a Arc<dyn HostServices>,
    pub(super) log: &'a Arc<dyn LogSink>,
    pub(super) report: &'a RecvReport,
    pub(super) delivery: &'a Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
}

/// Queue the completion of stream (`pid`, `sid`), whose bytes have all
/// arrived, on the receive lane. The stream has left `by_sid`; it is held in
/// `completing` until the result is applied (`StoreDone::RecvCompleted`), so
/// the one-shot exits, which wait for an empty table, wait for it too. The
/// lane runs completions one at a time in the order queued.
pub(super) fn start_completion(
    st: &mut RecvState,
    lane: &StoreLane,
    pid: &str,
    sid: u32,
    inc: IncomingFile,
    from: String,
    carrier: Option<String>,
    cx: CompletionCtx<'_>,
) {
    let id = inc.id.clone();
    let ack_sid = inc.ack_sid;
    let sender = inc.sender.clone();
    // `-o NAME` names the first file stored: the first one queued while
    // nothing is stored or completing.
    let rename_to = if st.completed == 0 && st.completing.is_empty() {
        cx.output.clone()
    } else {
        None
    };
    let prior_fails = st.verify_fails.get(&id).copied().unwrap_or(0);
    st.completing.insert(
        (pid.to_string(), sid),
        CompletionInFlight { id: id.clone(), reoffers: Vec::new() },
    );
    let job = CompletionJob {
        inc,
        dir: cx.dir.to_path_buf(),
        rename_to,
        from,
        carrier,
        daemon: cx.daemon,
        prior_fails,
        host: cx.host.clone(),
        log: cx.log.clone(),
        report: cx.report.clone(),
        delivery: cx.delivery.clone(),
    };
    let pid = pid.to_string();
    lane.run("receive completion", async move {
        let outcome = run_completion(job).await;
        StoreDone::RecvCompleted { pid, sid, ack_sid, id, sender, outcome }
    });
}

/// Everything a receive completion needs, owned, so it can run off the loop.
pub(super) struct CompletionJob {
    pub(super) inc: IncomingFile,
    pub(super) dir: PathBuf,
    pub(super) rename_to: Option<String>,
    pub(super) from: String,
    /// What carried the stream's last byte (`Link::carrier`), read on the loop.
    pub(super) carrier: Option<String>,
    pub(super) daemon: bool,
    /// Failed whole-file checks of this transfer so far (`verify_fails`).
    pub(super) prior_fails: u32,
    pub(super) host: Arc<dyn HostServices>,
    pub(super) log: Arc<dyn LogSink>,
    pub(super) report: RecvReport,
    pub(super) delivery: Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
}

/// The disk side of a receive completion, run on the receive lane, never on
/// the loop: the fsync, the whole-file check, and the rename and record (or
/// the refusal, or the reset for a re-fetch). It decides exactly what the
/// inline handler decided; the loop only sends the answer.
pub(super) async fn run_completion(job: CompletionJob) -> Completion {
    let CompletionJob { mut inc, dir, rename_to, from, carrier, daemon, prior_fails, host, log, report, delivery } = job;
    let (f, h) = (inc.file.clone(), host.clone());
    let _ = crate::sim_rt::run_blocking(move || {
        let _ = h.sync_received_file(&f);
    })
    .await;
    // A write already failed (disk full, read-only): that is the answer, not
    // a checksum mismatch to re-fetch three times.
    let failed = inc.write_err.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(wf) = failed {
        let (fid, token, msg) =
            refuse_failed_write(inc, &dir, &wf, &from, daemon, &report, log.as_ref(), host.as_ref());
        return Completion::Refused { fid, token, msg };
    }
    let verified = inc.full.is_some();
    if verified {
        if let protocol::VerifyResult::Mismatch { restart_from_zero } =
            crate::recv::verify_incoming(&inc).await
        {
            if prior_fails + 1 > MAX_VERIFY_FAILS {
                return Completion::GaveUp { name: inc.name.clone() };
            }
            let mut req_offset = inc.received.load(Ordering::Relaxed);
            if restart_from_zero {
                let _ = crate::recv::safe_create_part(&inc.part_path).await;
                if let Ok(f) = crate::recv::safe_resume_part(&inc.part_path).await {
                    inc.file = Arc::new(f.into_std().await);
                }
                inc.received.store(0, Ordering::Relaxed);
                inc.ranges.lock().unwrap_or_else(|e| e.into_inner()).clear();
                req_offset = 0;
            }
            let (f, h) = (inc.file.clone(), host.clone());
            let _ = crate::sim_rt::run_blocking(move || {
                let _ = h.sync_received_file(&f);
            })
            .await;
            return Completion::Refetch { inc: Box::new(inc), req_offset, restart_from_zero };
        }
    }
    let name = inc.name.clone();
    match crate::recv::files::finalize_incoming(
        &host,
        log.as_ref(),
        inc,
        &dir,
        rename_to.as_deref(),
        daemon,
        &from,
        carrier.as_deref(),
        &report,
        &delivery,
    )
    .await
    {
        Ok(true) if verified => Completion::Verified { name },
        Ok(true) => Completion::Unverified,
        Ok(false) => Completion::NotPlaced,
        Err(e) => Completion::Failed(e),
    }
}

/// A write to an incoming file failed. Report it on this side (must-see), drop
/// the partial, and return the typed refusal (`id`, token, sentence) for the
/// sender. `need` is what was still to come and `free` what the disk has now,
/// so a full disk says by how much instead of calling the file corrupt.
pub(super) fn refuse_failed_write(
    inc: IncomingFile,
    dir: &Path,
    wf: &crate::recv::WriteFailure,
    from: &str,
    daemon: bool,
    report: &RecvReport,
    log: &dyn LogSink,
    host: &dyn HostServices,
) -> (String, &'static str, String) {
    let need = inc
        .size
        .saturating_sub(inc.received.load(Ordering::Relaxed));
    let free = host.free_space(dir);
    let (token, msg) =
        crate::recv::files::storage_refusal(wf.kind, &inc.name, &wf.detail, Some(need), free);
    let from = if from.is_empty() { "the sender" } else { from };
    log.critical(&log.paint(
        Tone::Err,
        &format!("  refused {} from {from}: {msg}", inc.name),
    ));
    note_refusal(
        report,
        daemon,
        &inc.name,
        inc.size,
        token,
        &msg,
        crate::recv::report::storage_kind(token),
    );
    let id = inc.id.clone();
    let part = inc.part_path.clone();
    drop(inc);
    crate::recv::discard_partial(&part);
    (id, token, msg)
}

/// Record a refusal for a one-shot receive's outcome (`recv_report`). The
/// daemon serves many senders and ends with none of them, so it keeps no list.
pub(super) fn note_refusal(
    report: &RecvReport,
    daemon: bool,
    name: &str,
    size: u64,
    token: &str,
    msg: &str,
    class: RefusalClass,
) {
    if !daemon {
        report.note_refused(name, size, token, msg, class);
    }
}
