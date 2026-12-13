use super::*;
use crate::driver::{Cancellation, DriverOutcome, Readiness};
use crate::host::{NoHost, NoLog};
use crate::recv::ports::RecvEnv;

async fn invalid_receive_with(
    stop: &Cancellation,
    cleanup: &mut RecvCleanup,
) -> DriverOutcome<Result<()>> {
    // Validation precedes filesystem/network/UI setup, so this exercises
    // the actual return seam without a backend or process signal adapter.
    let (readiness, _watch) = Readiness::new();
    let mut env = RecvEnv::default();
    env.interactive_terminal = false;
    let ports = crate::recv::ports::test_support::ports(env);
    drive(
        "https://unused.invalid",
        None,
        PathBuf::new(),
        false,
        None,
        None,
        false,
        None,
        Some("invalid".into()),
        false,
        None,
        false,
        None,
        None,
        false,
        filament_transport::TransportContext::default(),
        Arc::new(NoLog),
        Arc::new(NoHost),
        ports,
        RecvReport::new(),
        stop,
        &readiness,
        cleanup,
    )
    .await
}

async fn invalid_receive(stop: &Cancellation) -> DriverOutcome<Result<()>> {
    let mut cleanup = RecvCleanup::default();
    invalid_receive_with(stop, &mut cleanup).await
}

#[tokio::test]
async fn driver_setup_failure_returns_without_a_process_exit() {
    match invalid_receive(&Cancellation::default()).await {
        DriverOutcome::Returned(Err(error)) => {
            assert!(error.to_string().contains("--expect-sha256"));
        }
        other => panic!("expected validation failure, got {other:?}"),
    }
}

#[tokio::test]
async fn the_library_engine_drives_the_real_receive_dispatch() {
    use crate::driver::Engine;
    let stop = Cancellation::default();
    let engine = Engine::start(stop.clone(), |stop, _readiness| async move {
        let mut cleanup = RecvCleanup::default();
        invalid_receive_with(&stop, &mut cleanup).await
    });
    match engine.wait().await.expect("engine task") {
        DriverOutcome::Returned(Err(error)) => {
            assert!(error.to_string().contains("--expect-sha256"));
        }
        other => panic!("expected validation failure, got {other:?}"),
    }
}

#[tokio::test]
async fn driver_pre_cancel_is_local_and_returns_after_cleanup() {
    let first = Cancellation::default();
    first.cancel();
    assert!(matches!(
        invalid_receive(&first).await,
        DriverOutcome::Cancelled
    ));
    // Another invocation still runs validation, not cancellation.
    assert!(matches!(
        invalid_receive(&Cancellation::default()).await,
        DriverOutcome::Returned(Err(_))
    ));
}

fn empty_recv_state() -> RecvState {
    RecvState {
        unknown_sid_last_close: HashMap::new(),
        verdict_bad: Default::default(),
        by_sid: HashMap::new(),
        completing: HashMap::new(),
        verify_fails: HashMap::new(),
        completed: 0,
        ever_received: false,
        pending: Default::default(),
        pending_proven: Arc::new(Mutex::new(HashMap::new())),
        ready_withheld: Default::default(),
        question_open: Arc::new(AtomicBool::new(false)),
        question_shown: Instant::now(),
        recv_pending_offers: HashMap::new(),
        recv_cers: HashMap::new(),
        recv_deadlines: HashMap::new(),
        parking: Vec::new(),
    }
}

/// Records the task destructor inside the cleanup order vector.
struct PhaseDrop;
impl Drop for PhaseDrop {
    fn drop(&mut self) {
        super::note_cleanup_phase("task_drop");
    }
}

#[tokio::test]
async fn cleanup_stops_a_started_watchdog_before_tasks_and_flush() {
    super::CLEANUP_PHASES.with(|phases| phases.borrow_mut().clear());
    let mut cleanup = RecvCleanup {
        watchdog: crate::recv::lifecycle::LoopWatchdog::for_test(),
        ..RecvCleanup::default()
    };
    cleanup.watchdog.tick(Arc::new(NoLog));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    cleanup.tasks.push(tokio::spawn(async move {
        let _guard = PhaseDrop;
        let _ = entered_tx.send(());
        std::future::pending::<()>().await;
    }));
    entered_rx.await.unwrap();
    // `Some` makes finish enter the flush stage (an empty map parks nothing).
    cleanup.state = Some(empty_recv_state());
    cleanup.finish(&NoLog).await;
    assert_eq!(
        super::CLEANUP_PHASES.with(|phases| phases.borrow().clone()),
        vec![
            "watchdog",
            "writers",
            "sync_tasks",
            "task_drop",
            "tasks",
            "flush",
        ]
    );
}

#[tokio::test]
async fn cancellation_then_cleanup_stops_a_started_watchdog() {
    super::CLEANUP_PHASES.with(|phases| phases.borrow_mut().clear());
    let mut cleanup = RecvCleanup {
        watchdog: crate::recv::lifecycle::LoopWatchdog::for_test(),
        ..RecvCleanup::default()
    };
    let log = Arc::new(NoLog);
    let weak = Arc::downgrade(&log);
    cleanup.watchdog.tick(log);
    let stop = Cancellation::default();
    stop.cancel();
    // The real driver seam: cancellation resolves, then its cleanup runs.
    assert!(matches!(
        invalid_receive_with(&stop, &mut cleanup).await,
        DriverOutcome::Cancelled
    ));
    assert!(
        weak.upgrade().is_none(),
        "cleanup joined the started watchdog and released its sink"
    );
    assert_eq!(
        super::CLEANUP_PHASES.with(|phases| phases.borrow().clone()),
        vec!["watchdog", "writers", "sync_tasks", "tasks"]
    );
}

/// A blocking writer is admitted work, not an abortable task: cleanup must
/// wait for it before flushing, and must not report a finished epilogue
/// while it still runs.
#[tokio::test]
async fn cleanup_awaits_a_gated_blocking_writer_before_flush() {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let cleanup = RecvCleanup {
        state: Some(empty_recv_state()),
        trace: Some(Arc::clone(&trace)),
        ..RecvCleanup::default()
    };
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let writer_trace = Arc::clone(&trace);
    let writers = cleanup.writers.clone();
    cleanup.writers.spawn("peer-gated".into(), 1, move || {
        let _ = started_tx.send(());
        let _ = release_rx.recv();
        writer_trace.lock().unwrap().push("writer");
    });
    let (finished_tx, mut finished_rx) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(async move {
        let mut cleanup = cleanup;
        cleanup.finish(&NoLog).await;
        let _ = finished_tx.send(());
        cleanup
    });
    started_rx.await.unwrap();
    // join_all takes every handle before awaiting, so an empty group while
    // the writer is still gated proves cleanup reached the writer join.
    tokio::time::timeout(Duration::from_secs(1), async {
        while !writers.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cleanup reached the writer join");
    // The writer is provably still inside its blocking call, and cleanup
    // has recorded only the pre-writer stage, never the flush.
    let phases = trace.lock().unwrap().clone();
    assert_eq!(
        phases,
        vec!["watchdog"],
        "cleanup advanced past the writer join"
    );
    assert!(
        finished_rx.try_recv().is_err(),
        "finish returned while an admitted write was still running"
    );
    release_tx.send(()).unwrap();
    let cleanup = running.await.expect("cleanup task");
    finished_rx.await.expect("cleanup completion");
    let phases = trace.lock().unwrap().clone();
    assert_eq!(
        phases,
        vec![
            "watchdog",
            "writer",
            "writers",
            "sync_tasks",
            "tasks",
            "flush",
        ],
        "the admitted write completed before the flush stage"
    );
    assert!(cleanup.writers.is_empty(), "cleanup drained every writer");
}

#[tokio::test]
async fn writer_reaping_joins_finished_tasks_and_keeps_running_ones() {
    let writers = WriterTasks::default();
    let (running_started_tx, running_started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (running_done_tx, running_done_rx) = tokio::sync::oneshot::channel();
    writers.spawn("peer-running".into(), 7, move || {
        let _ = running_started_tx.send(());
        let _ = release_rx.recv();
        let _ = running_done_tx.send(());
    });
    running_started_rx.await.unwrap();

    let (quick_done_tx, quick_done_rx) = tokio::sync::oneshot::channel();
    writers.spawn("peer-quick".into(), 8, move || {
        let _ = quick_done_tx.send(());
    });
    quick_done_rx.await.unwrap();
    // Reap by observing completion, not by sleeping: the running writer
    // must survive, the finished one must be joined and released.
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            writers.reap(&NoLog).await;
            let tasks = writers.tasks.lock().unwrap();
            if tasks.len() == 1 && tasks.values().all(|task| task.sid == 7) {
                break;
            }
            drop(tasks);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("finished writer handle is reaped");

    release_tx.send(()).unwrap();
    running_done_rx.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !writers.is_empty() {
            writers.reap(&NoLog).await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("completed running writer is reaped");
}

/// A verify re-request must join this stream's writers before re-arming
/// its completion gate; otherwise a post-decrement writer could claim the
/// next generation.
#[tokio::test]
async fn verify_retry_joins_stream_writers_before_reset() {
    let writers = WriterTasks::default();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    writers.spawn("peer".into(), 7, move || {
        let _ = started_tx.send(());
        let _ = release_rx.recv();
    });
    started_rx.await.unwrap();

    let joiner = {
        let writers = writers.clone();
        tokio::spawn(async move {
            writers.join_sid("peer", 7, &NoLog).await;
            writers
        })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !writers.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("join_sid took the stream's writer handle");
    assert!(
        !joiner.is_finished(),
        "join_sid must wait for the stream's writer"
    );
    release_tx.send(()).unwrap();
    let writers = joiner.await.expect("join task");
    assert!(
        writers.is_empty(),
        "the stream's writer is joined and drained"
    );
}

fn completion_writer(
    inflight: &Arc<AtomicI64>,
    end_seen: &Arc<AtomicBool>,
    completion: &Arc<crate::recv::CompletionGate>,
    tx: mpsc::UnboundedSender<Ev>,
) -> InflightGuard {
    InflightGuard {
        inflight: Arc::clone(inflight),
        end_seen: Arc::clone(end_seen),
        completion: Arc::clone(completion),
        tx,
        write_err: Arc::new(Mutex::new(None)),
        pid: "peer".into(),
        sid: 7,
    }
}

/// Write-before-end: the last writer drains completely before file-end
/// arrives. File-end must take the inline fast path and publish end_seen.
/// (The old read-then-store window itself is forced inside
/// `CompletionGate::file_end` by the library regression test.)
#[test]
fn file_end_claims_after_the_last_writer_drained_first() {
    let inflight = Arc::new(AtomicI64::new(1));
    let end_seen = Arc::new(AtomicBool::new(false));
    let completion = Arc::new(crate::recv::CompletionGate::default());
    let (tx, mut rx) = mpsc::unbounded_channel();

    drop(completion_writer(&inflight, &end_seen, &completion, tx));
    assert!(rx.try_recv().is_err(), "writer saw no end yet");
    assert!(
        completion.file_end(&inflight, &end_seen),
        "file-end claims inline after the writer drained first"
    );
    assert!(end_seen.load(Ordering::SeqCst), "end_seen is published");
    assert!(
        rx.try_recv().is_err(),
        "an inline completion needs no MaybeComplete event"
    );
    assert!(
        !completion.last_writer(1, &end_seen),
        "the writer cannot claim a second completion"
    );
}

/// The ordinary deferred path: file-end arrives while a writer is still in
/// flight, so the last writer emits the one MaybeComplete.
#[test]
fn file_end_defers_to_the_last_writer_and_it_emits_once() {
    let inflight = Arc::new(AtomicI64::new(1));
    let end_seen = Arc::new(AtomicBool::new(false));
    let completion = Arc::new(crate::recv::CompletionGate::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    assert!(!completion.file_end(&inflight, &end_seen));
    drop(completion_writer(&inflight, &end_seen, &completion, tx));
    match rx.try_recv() {
        Ok(Ev::MaybeComplete(pid, sid)) => {
            assert_eq!((pid.as_str(), sid), ("peer", 7));
        }
        Ok(other) => panic!("unexpected event: {other:?}"),
        Err(error) => panic!("the last writer must emit MaybeComplete: {error}"),
    }
    assert!(rx.try_recv().is_err(), "exactly one MaybeComplete");
}

/// A verify re-request re-inserts the stream: the gate must be re-armed so
/// the next last writer can complete it again exactly once.
#[test]
fn completion_gate_rearms_after_a_verify_retry() {
    let inflight = Arc::new(AtomicI64::new(0));
    let end_seen = Arc::new(AtomicBool::new(false));
    let completion = Arc::new(crate::recv::CompletionGate::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    assert!(completion.file_end(&inflight, &end_seen));
    completion.reset(&end_seen);
    assert!(!end_seen.load(Ordering::SeqCst));

    inflight.store(1, Ordering::SeqCst);
    assert!(!completion.file_end(&inflight, &end_seen));
    drop(completion_writer(&inflight, &end_seen, &completion, tx));
    match rx.try_recv() {
        Ok(Ev::MaybeComplete(pid, sid)) => {
            assert_eq!((pid.as_str(), sid), ("peer", 7));
        }
        Ok(other) => panic!("unexpected event: {other:?}"),
        Err(error) => panic!("the re-armed last writer must emit MaybeComplete: {error}"),
    }
    assert!(
        rx.try_recv().is_err(),
        "exactly one MaybeComplete after reset"
    );
}

/// Both sides observe the completed state (file-end stored end_seen, then
/// the last writer drained and read it, then file-end read zero inflight).
/// Only the claim CAS may emit MaybeComplete.
#[test]
fn file_end_and_last_writer_emit_one_maybe_complete_when_both_see_zero() {
    let inflight = Arc::new(AtomicI64::new(1));
    let end_seen = Arc::new(AtomicBool::new(false));
    let completion = Arc::new(crate::recv::CompletionGate::default());
    let (tx, mut rx) = mpsc::unbounded_channel();

    // File-end's store half lands, but its inflight load has not run yet.
    end_seen.store(true, Ordering::SeqCst);
    // The last writer drains and sees end_seen: it claims the one event.
    drop(completion_writer(&inflight, &end_seen, &completion, tx));
    match rx.try_recv() {
        Ok(Ev::MaybeComplete(pid, sid)) => {
            assert_eq!((pid.as_str(), sid), ("peer", 7));
        }
        Ok(other) => panic!("unexpected event: {other:?}"),
        Err(error) => panic!("the last writer must emit MaybeComplete: {error}"),
    }
    assert!(rx.try_recv().is_err(), "exactly one MaybeComplete");
    // File-end's load half now observes zero too; the claim CAS must make
    // it defer instead of processing a second completion.
    assert!(!completion.file_end(&inflight, &end_seen));
    assert!(rx.try_recv().is_err(), "the late file-end cannot duplicate");
}

#[derive(Default)]
struct SyncTestTransport;

#[async_trait::async_trait]
impl filament_transport::net::Transport for SyncTestTransport {
    async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    async fn flush(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        64 * 1024
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(feature = "mount-server")]
fn sync_server(
    stream: tokio::sync::mpsc::Receiver<Option<bytes::Bytes>>,
) -> crate::sync::serving::SyncServeTask {
    let transport: Arc<dyn filament_transport::net::Transport> = Arc::new(SyncTestTransport);
    let mux = crate::l2::Mux::new(transport.clone(), Arc::new(NoHost));
    crate::sync::serving::spawn_sync_server(crate::sync::serving::SyncServeConfig {
        transport,
        mux,
        sid: 0x8000_0101,
        root: std::env::temp_dir(),
        pin: crate::sync::RootPin::path_only(&std::env::temp_dir()),
        delete: false,
        dry_run: false,
        stream,
        max_record_bytes: crate::sync::MAX_SYNC_RECORD_BYTES,
        recheck: None,
        finalization_gate: None,
        staging_gate: None,
    })
}

#[tokio::test]
async fn finished_per_open_tasks_are_reaped_while_live_ones_stay_owned() {
    let mut tasks = crate::recv::lifecycle::Tasks::default();
    for _ in 0..32 {
        tasks.push(tokio::spawn(async {}));
    }
    let (live_tx, live_rx) = tokio::sync::oneshot::channel::<()>();
    tasks.push(tokio::spawn(async move {
        let _ = live_rx.await;
    }));
    let _keep_live = live_tx;
    tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.len() > 1 {
            tasks.reap(&NoLog).await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("finished tasks are reaped");
    assert_eq!(tasks.len(), 1);
    tasks.stop().await;
    assert_eq!(tasks.len(), 0);
}

struct FakeStdin {
    stopped: Arc<AtomicBool>,
    joined: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}
impl crate::recv::ports::StdinOwner for FakeStdin {
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
    fn join(&mut self) -> crate::recv::ports::StdinOutcome {
        self.joined.store(true, Ordering::SeqCst);
        match self.handle.take().map(|h| h.join()) {
            Some(Ok(())) => crate::recv::ports::StdinOutcome::Joined,
            Some(Err(_)) => crate::recv::ports::StdinOutcome::Detached("fake panic"),
            None => crate::recv::ports::StdinOutcome::NotStarted,
        }
    }
}

#[tokio::test]
async fn cleanup_stops_and_joins_an_active_stdin_sender() {
    let stopped = Arc::new(AtomicBool::new(false));
    let joined = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let stop_thread = stopped.clone();
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            if tx.send(Ev::StdinLine("tick".into())).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    // The sender is provably active before cleanup starts.
    tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("active sender")
        .expect("an event");
    let mut cleanup = RecvCleanup {
        stdin: Some(Box::new(FakeStdin {
            stopped: stopped.clone(),
            joined: joined.clone(),
            handle: Some(handle),
        })),
        ..RecvCleanup::default()
    };
    cleanup.finish(&NoLog).await;
    assert!(stopped.load(Ordering::SeqCst), "stop before join");
    assert!(joined.load(Ordering::SeqCst), "join completed");
    assert_eq!(
        cleanup.stdin_outcome,
        crate::recv::ports::StdinOutcome::Joined
    );
    while rx.try_recv().is_ok() {}
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(rx.try_recv().is_err(), "no StdinLine after stop+join");
}

#[cfg(feature = "mount-server")]
#[tokio::test]
async fn sync_task_reaping_and_cleanup_join_owned_servers() {
    let (finished_tx, finished_rx) = tokio::sync::mpsc::channel(1);
    drop(finished_tx);
    let mut cleanup = RecvCleanup::default();
    let sync_tasks = cleanup.sync_tasks.clone();
    sync_tasks
        .track_sync_task(
            "peer-finished".into(),
            0x8000_0101,
            SyncTask(sync_server(finished_rx)),
            &NoLog,
        )
        .await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while !sync_tasks
            .0
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .is_finished()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closed sync stream completes its server");
    sync_tasks.reap_sync_tasks(&NoLog).await;
    assert!(
        sync_tasks.0.lock().unwrap().is_empty(),
        "completed owner is joined and removed"
    );

    let (_cancel_tx, cancel_rx) = tokio::sync::mpsc::channel(1);
    sync_tasks
        .track_sync_task(
            "peer-revoked".into(),
            0x8000_0102,
            SyncTask(sync_server(cancel_rx)),
            &NoLog,
        )
        .await;
    let (_survivor_tx, survivor_rx) = tokio::sync::mpsc::channel(1);
    sync_tasks
        .track_sync_task(
            "peer-live".into(),
            0x8000_0103,
            SyncTask(sync_server(survivor_rx)),
            &NoLog,
        )
        .await;
    sync_tasks.cancel_sync_for_pid("peer-revoked", &NoLog).await;
    assert!(
        sync_tasks
            .0
            .lock()
            .unwrap()
            .contains_key(&("peer-live".into(), 0x8000_0103)),
        "peer teardown must not cancel another peer's stream"
    );
    sync_tasks.stop_sync_tasks(&NoLog).await;
    assert!(
        sync_tasks.0.lock().unwrap().is_empty(),
        "shutdown cancels, joins, and drains owners"
    );
}

/// A revocation that dooms several peers cancels all their served syncs
/// first and joins them under ONE shared deadline, so the loop is held
/// for at most one SYNC_JOIN_BOUND for the whole set (not one per peer),
/// and a peer outside the set keeps its stream.
#[cfg(feature = "mount-server")]
#[tokio::test]
async fn a_doomed_set_cancels_its_syncs_under_one_shared_deadline() {
    let cleanup = RecvCleanup::default();
    let sync_tasks = cleanup.sync_tasks.clone();
    let mut keep = Vec::new();
    for (i, pid) in ["doomed-a", "doomed-b", "doomed-c", "survivor"].iter().enumerate() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        keep.push(tx);
        sync_tasks
            .track_sync_task(
                (*pid).into(),
                0x8000_0200 + i as u32,
                SyncTask(sync_server(rx)),
                &NoLog,
            )
            .await;
    }
    let start = filament_transport::clock::Instant::now();
    sync_tasks
        .cancel_sync_for_pids(&["doomed-a", "doomed-b", "doomed-c"], &NoLog)
        .await;
    assert!(
        start.elapsed() < crate::sync::SYNC_JOIN_BOUND,
        "the set was joined one bound per peer ({:?})",
        start.elapsed()
    );
    let left: Vec<String> =
        sync_tasks.0.lock().unwrap().keys().map(|(p, _)| p.clone()).collect();
    assert_eq!(left, vec!["survivor".to_string()], "the doomed set was not fully cancelled");
    sync_tasks.stop_sync_tasks(&NoLog).await;
    drop(keep);
}
