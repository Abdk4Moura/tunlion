//! What a dispatch owns off the loop and the cleanup that ends it: the
//! blocking writers, served sync tasks, the C30 state ping, and the
//! cancellation-safe `RecvCleanup`.

use super::*;

/// Resources retained when the inline driver is cancelled at ANY yielding
/// await, including setup/maintenance (not just next_ev). This is deliberately
/// not an owner of all lower-layer tasks or a durable/no-thread stop promise.
/// `watchdog` owns one diagnostic OS thread plus its stop handle; it does not
/// own receive-driver work. `writers` owns the blocking writes admitted by
/// `Ev::Chunk` and joins (never aborts) them before `state` is flushed.
#[derive(Default)]
pub struct RecvCleanup {
    pub(super) state: Option<RecvState>,
    pub(super) conn: Option<Conn>,
    pub(super) signaling: Option<filament_signal::Client>,
    pub(super) tasks: crate::recv::lifecycle::Tasks,
    pub(super) writers: WriterTasks,
    pub(super) watchdog: crate::recv::lifecycle::LoopWatchdog,
    pub(super) stdin: Option<Box<dyn crate::recv::ports::StdinOwner>>,
    pub(super) stdin_outcome: crate::recv::ports::StdinOutcome,
    pub(super) sync_tasks: SyncTasks,
    /// Test-only observation of the cleanup order (`finish` also records the
    /// static phases used by the older tests). A gated writer pushes into the
    /// same trace, so ordering is observable across the blocking-pool thread.
    #[cfg(test)]
    pub(super) trace: Option<Arc<Mutex<Vec<&'static str>>>>,
}

/// How long one C30 state ping may take before it is abandoned.
pub(super) const STATE_PING_BOUND: Duration = Duration::from_secs(2);

/// Send one link's C30 state ping off the event loop. The ping is a
/// best-effort snapshot, refreshed every ~10 s, and a control write on a link
/// whose peer is frozen, half-open or behind a partition blocks on flow
/// control. Awaited inline, even under its 2 s bound, it held the daemon loop
/// once per such link in the `reap` phase (chaos finding b5980957f8: all three
/// daemons 1.4 to 2.0 s in reap/none in the same tick). A link whose previous
/// ping is still in flight gets no second one, so a wedged link holds at most
/// one task.
pub(super) fn spawn_state_ping(
    inflight: &mut HashMap<String, tokio::task::JoinHandle<()>>,
    pid: &str,
    t: Arc<dyn Transport>,
    msg: Value,
) {
    if inflight.get(pid).is_some_and(|h| !h.is_finished()) {
        return;
    }
    let task = tokio::spawn(async move {
        let _ = tokio::time::timeout(STATE_PING_BOUND, t.send_control(&msg)).await;
    });
    inflight.insert(pid.to_string(), task);
}

/// How long one owner-ask push (the book read and its sends) may take
/// before it is abandoned; the next tick pushes again.
pub(super) const OWNER_ASK_PUSH_BOUND: Duration = Duration::from_secs(10);

/// Push the owner-ask frames due on `links` (device key, link id, transport)
/// off the event loop: the ask book is read and written on a blocking worker
/// (`owner_ask::link::due_frames` takes the book's file lock and fsyncs), and
/// each frame is sent from this task, never from the loop.
pub(super) fn spawn_owner_ask_push(
    dir: std::path::PathBuf,
    links: Vec<([u8; 32], String, Arc<dyn Transport>)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let push = async move {
            let keys: Vec<([u8; 32], String)> = links.iter().map(|(d, pid, _)| (*d, pid.clone())).collect();
            let Ok(frames) =
                tokio::task::spawn_blocking(move || crate::owner_ask::link::due_frames(&dir, &keys)).await
            else {
                return;
            };
            for (pid, frame) in frames {
                if let Some((_, _, t)) = links.iter().find(|(_, p, _)| *p == pid) {
                    let _ = t.send_control(&frame).await;
                }
            }
        };
        let _ = tokio::time::timeout(OWNER_ASK_PUSH_BOUND, push).await;
    })
}

/// What one inbound owner-ask frame asks of the ask book.
pub(super) enum OwnerAskWork {
    /// `owner-ask`, `-withdraw`, `-reply` or `-ack`; `ask_id` is an admitted
    /// ask's id, to settle in memory once its outcome is known.
    Frame { kind: String, frame: Value, ask_id: Option<tunlion_objects::Hash> },
    /// `n` more asks over the per-asker bound, for the flood row.
    Flood(usize),
}

/// An inbound owner-ask frame's work, with what it needs off the loop.
pub(super) struct OwnerAskJob {
    pub(super) dir: std::path::PathBuf,
    pub(super) host: Arc<dyn HostServices>,
    pub(super) me: [u8; 32],
    pub(super) peer: [u8; 32],
    /// The link's peer, as the log names it.
    pub(super) who: String,
    /// The link the frame came on: the answer goes back on it.
    pub(super) transport: Option<Arc<dyn Transport>>,
    pub(super) log: Arc<dyn LogSink>,
    pub(super) work: OwnerAskWork,
}

/// How long the answer to one owner-ask frame may take to send before it is
/// abandoned (a control write blocks on a frozen peer's flow control).
pub(super) const OWNER_ASK_SEND_BOUND: Duration = Duration::from_secs(10);

/// Do one inbound owner-ask frame's book work off the event loop: the ask
/// book (`access/owner-asks.json`) is locked, read and written back fsynced
/// on a blocking worker, and the answer is sent from this task. The jobs run
/// in the order the frames came (`prev`, the job before this one, finishes
/// first), as they did on the loop: an ask and its withdraw are taken in
/// that order.
pub(super) fn spawn_owner_ask_frame(prev: Option<tokio::task::JoinHandle<()>>, job: OwnerAskJob) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(prev) = prev {
            let _ = prev.await;
        }
        use crate::owner_ask::link;
        let OwnerAskJob { dir, host, me, peer, who, transport, log, work } = job;
        let (kind, frame, ask_id) = match work {
            OwnerAskWork::Flood(n) => {
                let _ = tokio::task::spawn_blocking(move || link::note_flood(&dir, &peer, n)).await;
                return;
            }
            OwnerAskWork::Frame { kind, frame, ask_id } => (kind, frame, ask_id),
        };
        let work = tokio::task::spawn_blocking(move || -> (Option<Value>, Option<&'static str>) {
            match kind.as_str() {
                link::ASK => {
                    let sign = |m: &[u8]| host.device_sign_bytes(m).ok();
                    let title = |a: &tunlion_objects::Signed| crate::owner_ask::phone_card(&dir, &me, a, 0).ok().map(|c| c.title);
                    let (back, outcome) = link::on_ask(&dir, &me, &peer, &frame, &sign, &title);
                    (back, Some(outcome))
                }
                link::WITHDRAW => {
                    link::on_withdraw(&dir, &peer, &frame);
                    (None, None)
                }
                link::REPLY => (link::on_reply(&dir, &me, &peer, &frame), None),
                _ => {
                    link::on_ack(&dir, &peer, &frame);
                    (None, None)
                }
            }
        });
        let Ok((back, outcome)) = work.await else { return };
        if let (Some(id), Some(o)) = (ask_id, outcome) {
            link::settle_ask(&peer, &id, o);
        }
        if let Some(outcome) = outcome.filter(|o| *o != "duplicate") {
            log.say(&format!("owner ask from {who}: {outcome}"));
        }
        if let (Some(frame), Some(t)) = (back, transport) {
            let _ = tokio::time::timeout(OWNER_ASK_SEND_BOUND, t.send_control(&frame)).await;
        }
    })
}

/// One served sync task. In a reduced profile the type is inert so the loop's
/// ownership methods stay unconditional.
#[cfg(feature = "mount-server")]
pub(crate) struct SyncTask(pub(crate) crate::sync::serving::SyncServeTask);
#[cfg(not(feature = "mount-server"))]
pub(crate) struct SyncTask;

impl SyncTask {
    #[cfg(feature = "mount-server")]
    pub(super) fn cancel(&self) {
        self.0.cancel();
    }
    #[cfg(not(feature = "mount-server"))]
    pub(super) fn cancel(&self) {}

    /// Join this task, but never past `deadline`: a task still running then
    /// is aborted and reported as an error, so the owning event loop cannot
    /// park on a served sync stuck somewhere cancellation does not reach.
    #[cfg(feature = "mount-server")]
    pub(super) async fn join(self, deadline: tokio::time::Instant) -> Result<(), String> {
        let bound = deadline.saturating_duration_since(tokio::time::Instant::now());
        match self.0.join_within(bound).await {
            crate::sync::BoundedJoin::Joined(Ok(result)) => result,
            crate::sync::BoundedJoin::Joined(Err(error)) => Err(error.to_string()),
            crate::sync::BoundedJoin::Aborted => Err(format!(
                "did not stop within {}s of cancel; aborted",
                crate::sync::SYNC_JOIN_BOUND.as_secs()
            )),
        }
    }
    #[cfg(not(feature = "mount-server"))]
    pub(super) async fn join(self, _deadline: tokio::time::Instant) -> Result<(), String> {
        Ok(())
    }

    #[cfg(feature = "mount-server")]
    pub(super) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
    #[cfg(not(feature = "mount-server"))]
    pub(super) fn is_finished(&self) -> bool {
        true
    }
}

#[derive(Clone, Default)]
pub(super) struct SyncTasks(pub(super) Arc<Mutex<HashMap<(String, u32), SyncTask>>>);

/// Owns the blocking `pwrite_at`/stdout writers admitted by this invocation.
///
/// This is deliberately separate from [`crate::recv::lifecycle::Tasks`]: that
/// owner aborts on stop, and aborting a `spawn_blocking` task does not stop the
/// OS write it is running. A write admitted by `Ev::Chunk` must therefore be
/// joined, never aborted, before its `.part` is flushed or stdout is called
/// delivered. Completed handles are reaped during the event loop so a daemon
/// does not accumulate one handle per chunk for its whole life.
#[derive(Clone, Default)]
pub(super) struct WriterTasks {
    pub(super) next: Arc<AtomicU64>,
    pub(super) tasks: Arc<Mutex<HashMap<u64, WriterTask>>>,
}

pub(super) struct WriterTask {
    pub(super) pid: String,
    pub(super) sid: u32,
    pub(super) handle: tokio::task::JoinHandle<()>,
}

impl WriterTasks {
    /// Register a write at spawn time. There is no await between the spawn and
    /// the registration, so a cancelled dispatch cannot drop the handle before
    /// the invocation's cleanup owns it.
    pub(super) fn spawn<F>(&self, pid: String, sid: u32, write: F)
    where
        F: FnOnce() + Send + 'static,
    {
        #[cfg(not(feature = "sim"))]
        let handle = tokio::task::spawn_blocking(write);
        #[cfg(feature = "sim")]
        let handle = if crate::sim_rt::is_sim_blocking_inline() {
            write();
            tokio::spawn(std::future::ready(()))
        } else {
            tokio::task::spawn_blocking(write)
        };
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.tasks
            .lock()
            .unwrap()
            .insert(id, WriterTask { pid, sid, handle });
    }

    /// Join writers that already finished, releasing their handles. A running
    /// write stays owned; a panic is reported here instead of being lost with
    /// the detached handle.
    pub(super) async fn reap(&self, log: &dyn LogSink) {
        let finished: Vec<u64> = self
            .tasks
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.handle.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in finished {
            // Drop the guard before the await: see SyncTasks::reap_sync_tasks.
            let task = self.tasks.lock().unwrap().remove(&id);
            if let Some(task) = task {
                report_writer_join(log, &task.pid, task.sid, task.handle.await);
            }
        }
    }

    /// Join this stream's writers before a verify re-request re-arms its
    /// completion gate. A post-decrement writer that has not yet reached its
    /// claim would otherwise be able to claim the next generation. At an
    /// inflight==0 retry point these writers have finished their bytes and are
    /// only returning, so this is bounded.
    pub(super) async fn join_sid(&self, pid: &str, sid: u32, log: &dyn LogSink) {
        let ids: Vec<u64> = self
            .tasks
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.pid == pid && task.sid == sid)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let task = self.tasks.lock().unwrap().remove(&id);
            if let Some(task) = task {
                report_writer_join(log, &task.pid, task.sid, task.handle.await);
            }
        }
    }

    /// Await every remaining write. Never aborts: the write was admitted and
    /// must finish (or panic) before the caller flushes or finalizes its state.
    pub(super) async fn join_all(&self, log: &dyn LogSink) {
        let mut joining: Vec<WriterTask> = std::mem::take(&mut *self.tasks.lock().unwrap())
            .into_values()
            .collect();
        for task in joining.drain(..) {
            report_writer_join(log, &task.pid, task.sid, task.handle.await);
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.tasks.lock().unwrap().is_empty()
    }
}

pub(super) fn report_writer_join(
    log: &dyn LogSink,
    pid: &str,
    sid: u32,
    result: std::result::Result<(), tokio::task::JoinError>,
) {
    if let Err(error) = result {
        log.say(&format!(
            "recv: {pid}/{sid} blocking write task failed: {error}"
        ));
    }
}

/// Publishes the end of one admitted write. It runs on the normal return path
/// and on panic, so a poisoned lock or a panicking sink cannot leave `inflight`
/// permanently above zero and strand the stream. `WriterTasks` joins the
/// handle and reports the join error separately.
pub(super) struct InflightGuard {
    pub(super) inflight: Arc<AtomicI64>,
    pub(super) end_seen: Arc<AtomicBool>,
    pub(super) completion: Arc<crate::recv::CompletionGate>,
    pub(super) tx: mpsc::UnboundedSender<Ev>,
    pub(super) write_err: Arc<Mutex<Option<crate::recv::WriteFailure>>>,
    pub(super) pid: String,
    pub(super) sid: u32,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        // A panic is a failed write, not an acceptable hole: record it once so
        // the event loop refuses with a reason instead of finalizing (or
        // re-fetching forever). The lock is not unwrapped: the panic may have
        // poisoned it, and panicking again in a destructor would abort.
        if std::thread::panicking() {
            let mut slot = self.write_err.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(crate::recv::WriteFailure {
                    kind: None,
                    detail: "the blocking write task panicked".to_string(),
                });
            }
        }
        // SeqCst pairs with CompletionGate::file_end's store/load order so the
        // file-end and this last writer cannot both miss the other.
        let prev = self.inflight.fetch_sub(1, Ordering::SeqCst);
        if self.completion.last_writer(prev, &self.end_seen) {
            let _ = self.tx.send(Ev::MaybeComplete(self.pid.clone(), self.sid));
        }
    }
}

/// Test-only observation of the production cleanup order. The no-op in normal
/// builds keeps `finish` honest: tests assert what it actually awaits.
#[cfg(test)]
thread_local! {
    pub(super) static CLEANUP_PHASES: std::cell::RefCell<Vec<&'static str>> =
        std::cell::RefCell::new(Vec::new());
}

#[cfg(test)]
pub(super) fn note_cleanup_phase(phase: &'static str) {
    CLEANUP_PHASES.with(|phases| phases.borrow_mut().push(phase));
}

#[cfg(not(test))]
pub(super) fn note_cleanup_phase(_phase: &'static str) {}

impl SyncTasks {
    pub(super) async fn track_sync_task(&self, pid: String, sid: u32, task: SyncTask, log: &dyn LogSink) {
        let key = (pid, sid);
        // A live SID collision is rejected during admission. A finished entry
        // can remain until the next reap tick; join it before replacing it.
        // Remove into a binding so the guard drops before the await: a guard
        // held across `join().await` would make the whole receive dispatch
        // non-`Send` and is no longer needed once the task is taken.
        let previous = self.0.lock().unwrap().remove(&key);
        if let Some(previous) = previous {
            previous.cancel();
            report_sync_join(log, &key.0, key.1, previous.join(sync_join_deadline()).await);
        }
        self.0.lock().unwrap().insert(key, task);
    }

    pub(super) async fn reap_sync_tasks(&self, log: &dyn LogSink) {
        let finished: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.is_finished())
            .map(|(key, _)| key.clone())
            .collect();
        for (pid, sid) in finished {
            // Take the task out first; drop the guard before the await.
            let removed = self.0.lock().unwrap().remove(&(pid.clone(), sid));
            if let Some(task) = removed {
                report_sync_join(log, &pid, sid, task.join(sync_join_deadline()).await);
            }
        }
    }

    /// Cancel and join every served sync task for `pid`. Call this AFTER the
    /// peer's link is dropped: cancellation is only seen at a record boundary,
    /// and a task parked in a transport write is released by that link's
    /// close, not by the cancel. The joins share one [`crate::sync::SYNC_JOIN_BOUND`]
    /// deadline (the tasks run concurrently), and a task still running at the
    /// deadline is aborted, so this never wedges the event loop.
    pub(super) async fn cancel_sync_for_pid(&self, pid: &str, log: &dyn LogSink) {
        let keys: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|(task_pid, _)| task_pid == pid)
            .cloned()
            .collect();
        let mut joining = Vec::with_capacity(keys.len());
        for key in keys {
            let removed = self.0.lock().unwrap().remove(&key);
            if let Some(task) = removed {
                task.cancel();
                joining.push((key, task));
            }
        }
        let deadline = sync_join_deadline();
        for ((task_pid, sid), task) in joining {
            report_sync_join(log, &task_pid, sid, task.join(deadline).await);
        }
    }

    /// [`Self::cancel_sync_for_pid`] for a whole set of peers under ONE shared
    /// deadline: every task is cancelled first, then all are joined against
    /// the same [`crate::sync::SYNC_JOIN_BOUND`]. N revoked peers therefore
    /// hold the loop for at most one bound, not one bound each.
    pub(super) async fn cancel_sync_for_pids(&self, pids: &[&str], log: &dyn LogSink) {
        let keys: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|(task_pid, _)| pids.contains(&task_pid.as_str()))
            .cloned()
            .collect();
        let mut joining = Vec::with_capacity(keys.len());
        for key in keys {
            let removed = self.0.lock().unwrap().remove(&key);
            if let Some(task) = removed {
                task.cancel();
                joining.push((key, task));
            }
        }
        let deadline = sync_join_deadline();
        for ((task_pid, sid), task) in joining {
            report_sync_join(log, &task_pid, sid, task.join(deadline).await);
        }
    }

    pub(super) async fn stop_sync_tasks(&self, log: &dyn LogSink) {
        let mut joining = std::mem::take(&mut *self.0.lock().unwrap())
            .into_iter()
            .collect::<Vec<_>>();
        for (_, task) in &joining {
            task.cancel();
        }
        let deadline = sync_join_deadline();
        for ((pid, sid), task) in joining.drain(..) {
            report_sync_join(log, &pid, sid, task.join(deadline).await);
        }
    }
}

/// One shared deadline for a batch of sync joins: the tasks were cancelled
/// together and run concurrently, so a batch waits at most one bound in total.
pub(super) fn sync_join_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + crate::sync::SYNC_JOIN_BOUND
}

impl RecvCleanup {
    pub(super) fn note_phase(&self, phase: &'static str) {
        note_cleanup_phase(phase);
        #[cfg(test)]
        {
            if let Some(trace) = &self.trace {
                trace.lock().unwrap().push(phase);
            }
        }
    }

    pub(super) async fn finish(&mut self, log: &dyn LogSink) {
        // The stdin reader is an owned CLI resource when the adapter could
        // join it. A platform that cannot do so returns false and says so.
        self.stdin_outcome = match self.stdin.take() {
            None => crate::recv::ports::StdinOutcome::NotStarted,
            Some(mut stdin) => {
                stdin.stop();
                let outcome = stdin.join();
                match outcome {
                    crate::recv::ports::StdinOutcome::Detached(reason) => log.critical(&format!(
                        "recv: stdin reader detached: {reason}; cleanup continues but the reader may still live"
                    )),
                    crate::recv::ports::StdinOutcome::External(reason) => log.debug(&format!(
                        "recv: stdin uses the CLI process-lifetime reader: {reason}"
                    )),
                    _ => {}
                }
                outcome
            }
        };
        // The loop is intentionally no longer turning. Ask its stall observer
        // to stop before the (possibly slow) flush, so cleanup cannot be
        // reported as a live-loop stall. This is a best-effort one-second
        // join: a `Detached` outcome leaves the observer and its blocking
        // waiter alive (still holding the log sink) until they finish.
        let _ = self.watchdog.stop().await;
        self.note_phase("watchdog");
        // Writers admitted by Ev::Chunk are blocking OS writes, not aborted
        // tasks: join them before any by_sid entry is synced or drained. A
        // dispatch must not return (or report Stopped) while one is running.
        self.writers.join_all(log).await;
        self.note_phase("writers");
        // Close every link before joining the served sync tasks: a sync task
        // parked in a transport write sees its cancel only at a record
        // boundary, and only this close releases the write. Joining first
        // waited on that write forever. The joins are bounded as well.
        if let Some(conn) = &mut self.conn {
            conn.cancel_builds();
            conn.close_links_for_exit();
        }
        self.sync_tasks.stop_sync_tasks(log).await;
        self.note_phase("sync_tasks");
        // Joining aborted tasks ensures their listener futures are dropped
        // before we return.
        self.tasks.stop().await;
        self.note_phase("tasks");
        let had_state = self.state.is_some();
        if let Some(st) = &mut self.state {
            for h in st.parking.drain(..) {
                let _ = h.await;
            }
            crate::recv::files::flush_inflight(&mut st.by_sid).await;
        }
        if had_state {
            self.note_phase("flush");
        }
        tokio::task::yield_now().await;
        if let Some(sio) = self.signaling.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), sio.disconnect()).await;
        }
        self.conn.take();
        self.state.take();
    }
}

pub fn report_sync_join(log: &dyn LogSink, pid: &str, sid: u32, result: Result<(), String>) {
    match result {
        Ok(()) => {}
        Err(error) => log.say(&format!("sync: {pid}/{sid} ended: {error}")),
    }
}
