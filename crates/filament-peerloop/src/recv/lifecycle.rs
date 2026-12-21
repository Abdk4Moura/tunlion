//! Invocation-owned task set and loop-stall watchdog for the library dispatch.

#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};

use crate::host::LogSink;

#[derive(Debug, PartialEq, Eq)]
pub enum ControlReadyError {
    SenderDropped,
    TimedOut,
}

/// This checks only the existing CLI control-listener edge, not driver readiness.
pub async fn control_ready(
    ready: tokio::sync::oneshot::Receiver<()>,
    timeout: std::time::Duration,
) -> Result<(), ControlReadyError> {
    match tokio::time::timeout(timeout, ready).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(ControlReadyError::SenderDropped),
        Err(_) => Err(ControlReadyError::TimedOut),
    }
}

#[derive(Default)]
pub struct Tasks(Vec<tokio::task::JoinHandle<()>>);

impl Tasks {
    pub fn push(&mut self, task: tokio::task::JoinHandle<()>) {
        self.0.push(task);
    }

    /// Join tasks that already finished, keeping live ones owned. Called on
    /// loop ticks and before admitting a new per-open task, so a daemon does
    /// not accumulate one handle per forwarded/mounted session for its life.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub async fn reap(&mut self, log: &dyn LogSink) {
        let (done, live): (Vec<_>, Vec<_>) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|task| task.is_finished());
        self.0 = live;
        for task in done {
            if let Err(error) = task.await {
                log.say(&format!("recv: per-open task failed: {error}"));
            }
        }
    }

    pub async fn stop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in self.0.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// How often an idle watchdog observes the loop's heartbeat.
const WATCHDOG_OBSERVE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);
/// Best-effort bound on the normal cleanup join. Dropping the stop sender wakes
/// a sleeping observer at once; the bound only matters when the observer is
/// already inside a blocking `LogSink` call.
const WATCHDOG_STOP_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the daemon loop may go without an iteration before the process
/// gives up and exits. The warning threshold (`RecvEnv::loop_stall_secs`, 20 s)
/// only logs; a loop that is still wedged here is not coming back on its own
/// (a Windows peer stayed "alive" for ~33 h serving nothing, so peers saw it
/// offline and `up` attached to it). Exiting hands the restart to whatever
/// supervises the daemon, and frees the instance lock for the next `up`.
pub const LOOP_STALL_EXIT_SECS: u64 = 120;

/// A whole-process pause (laptop sleep, SIGSTOP, a VM freeze) stops the
/// observer thread too. When its own wake-up comes this much later than
/// scheduled, the gap is a pause, not a loop stall, and the stall window
/// restarts from the resume. Without this a laptop would exit on every wake.
const PAUSE_SLACK_MS: u64 = 5_000;

/// What the daemon does once a stall reaches its hard limit.
///
/// The library only decides WHEN; the adapter decides HOW to leave (it owns the
/// pidfile and the exit-code taxonomy). `on_stall` receives the stall length in
/// seconds and is expected not to return; if it does, the observer stops.
#[derive(Clone)]
pub struct StallExit {
    /// Hard limit in seconds; `0` disables the exit (warnings only).
    pub after_secs: u64,
    pub on_stall: Arc<dyn Fn(u64) + Send + Sync>,
}

impl std::fmt::Debug for StallExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StallExit").field("after_secs", &self.after_secs).finish_non_exhaustive()
    }
}

/// What happened when an owner asked the observer to stop.
///
/// `Detached` is a real outcome, not success: the observer thread and the
/// blocking waiter joining it may still be alive. The observer retains the
/// `LogSink` Arc until it finally returns from the blocking call and exits;
/// the waiter stays registered until that join completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogStop {
    /// The observer was never started; no thread or waiter exists.
    NotStarted,
    /// The observer thread was joined.
    Joined,
    /// The join bound expired (or the blocking waiter could not run). The
    /// observer was asked to stop but its thread and waiter were detached.
    Detached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Running,
    Stopped,
    Detached,
}

/// The daemon loop's stall watchdog: one OS thread plus its stop handle.
///
/// This is a diagnostic thread started by the receive loop, not an owner of
/// receive-driver work. A plain OS thread is deliberate: a runtime task cannot
/// run while the loop it watches is wedged. `tick` stamps the heartbeat and
/// starts the observer once. `stop` drops a wake channel and makes a
/// best-effort bounded join; a timeout detaches the thread and its blocking
/// waiter and retains the `LogSink` Arc until the thread exits. `Drop` asks the
/// observer to exit by disconnecting the channel but never joins it.
pub struct LoopWatchdog {
    phase: Phase,
    last_tick_ms: Arc<AtomicU64>,
    tick_count: Arc<AtomicU64>,
    wake_seen: Arc<AtomicBool>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    observe_every: std::time::Duration,
    threshold_secs: u64,
    join_bound: std::time::Duration,
    exit: Option<StallExit>,
    #[cfg(test)]
    join_waiters: Arc<AtomicUsize>,
}

impl Default for LoopWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopWatchdog {
    pub fn new() -> Self {
        // Pure default; the dispatch replaces it with the invocation's
        // `RecvEnv::loop_stall_secs` before the loop starts.
        Self::with_stall(20)
    }

    /// Production constructor with the invocation's configured threshold.
    pub fn with_stall(threshold_secs: u64) -> Self {
        Self::with_limits(WATCHDOG_OBSERVE_EVERY, threshold_secs, WATCHDOG_STOP_BOUND)
    }

    /// Test seam: production uses one second, the env threshold, and a
    /// one-second join bound.
    fn with_limits(
        observe_every: std::time::Duration,
        threshold_secs: u64,
        join_bound: std::time::Duration,
    ) -> Self {
        Self {
            phase: Phase::Idle,
            last_tick_ms: Arc::new(AtomicU64::new(0)),
            tick_count: Arc::new(AtomicU64::new(0)),
            wake_seen: Arc::new(AtomicBool::new(false)),
            stop: None,
            thread: None,
            observe_every,
            threshold_secs,
            join_bound,
            exit: None,
            #[cfg(test)]
            join_waiters: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Exit (through `exit.on_stall`) once a stall reaches `exit.after_secs`.
    /// Must be set before the first `tick` starts the observer.
    pub fn with_exit(mut self, exit: Option<StallExit>) -> Self {
        self.exit = exit.filter(|e| e.after_secs > 0);
        self
    }

    /// A generous join bound for cleanup-order tests, where the point is that
    /// cleanup awaited the stop rather than racing the production 1 s budget.
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::with_limits(
            std::time::Duration::from_secs(30),
            20,
            std::time::Duration::from_secs(5),
        )
    }

    /// Monotonic event-loop iteration counter.
    pub fn tick_count(&self) -> u64 {
        self.tick_count.load(Ordering::Relaxed)
    }

    /// True once after the observer saw the whole process pause, so the loop
    /// re-checks what the OS kept across the wake.
    pub(crate) fn take_wake(&self) -> bool {
        self.wake_seen.swap(false, Ordering::AcqRel)
    }

    /// Stamp this iteration. The first call starts the observer; later calls
    /// only move the heartbeat. Once stopped, this is a no-op: a stale tick
    /// must not start a second observer.
    pub fn tick(&mut self, log: Arc<dyn LogSink>) {
        if !matches!(self.phase, Phase::Idle | Phase::Running) {
            return;
        }
        self.tick_count.fetch_add(1, Ordering::Relaxed);
        if crate::sim_rt::is_sim_watchdog_disabled() {
            self.last_tick_ms
                .store(filament_transport::clock::now_ms(), Ordering::Relaxed);
            self.phase = Phase::Running;
            return;
        }
        self.last_tick_ms.store(now_ms(), Ordering::Relaxed);
        if self.phase == Phase::Running {
            return;
        }
        let (stop, stopped) = mpsc::channel();
        let last_tick_ms = Arc::clone(&self.last_tick_ms);
        let wake_seen = Arc::clone(&self.wake_seen);
        let observe_every = self.observe_every;
        let threshold_secs = self.threshold_secs;
        let exit = self.exit.clone();
        #[cfg(tunlion_taskdump)]
        let dump = tokio::runtime::Handle::try_current().ok();
        let spawned = std::thread::Builder::new()
            .name("loop-watchdog".into())
            .spawn(move || {
                #[cfg(tunlion_taskdump)]
                let dump_on_stall = |log: &dyn LogSink| {
                    if let Some(handle) = dump.as_ref() {
                        dump_tasks(handle, log);
                    }
                };
                #[cfg(not(tunlion_taskdump))]
                let dump_on_stall = |_: &dyn LogSink| {};
                observe(
                    last_tick_ms,
                    wake_seen,
                    stopped,
                    observe_every,
                    threshold_secs,
                    exit,
                    log,
                    dump_on_stall,
                );
            });
        if let Ok(thread) = spawned {
            self.stop = Some(stop);
            self.thread = Some(thread);
            self.phase = Phase::Running;
        }
        // A failed spawn leaves the heartbeat stamped but no observer, as
        // before: this is a diagnostic, not a serving guarantee.
    }

    /// Ask the observer to exit and make one bounded join attempt.
    ///
    /// Returns `Detached` when the join bound expires: the observer thread and
    /// the `spawn_blocking` waiter joining it are left to finish on their own.
    /// The observer still retains the log sink and the waiter stays registered
    /// until the observer exits. Repeated calls do not register another waiter.
    pub async fn stop(&mut self) -> WatchdogStop {
        match self.phase {
            Phase::Idle => {
                self.phase = Phase::Stopped;
                return WatchdogStop::NotStarted;
            }
            Phase::Stopped => return WatchdogStop::Joined,
            Phase::Detached => return WatchdogStop::Detached,
            Phase::Running => {}
        }
        // Dropping the sender disconnects the receiver, so a sleeping observer
        // wakes at once instead of waiting out `observe_every`.
        self.stop.take();
        let Some(thread) = self.thread.take() else {
            self.phase = Phase::Stopped;
            return WatchdogStop::Joined;
        };
        #[cfg(test)]
        self.join_waiters.fetch_add(1, Ordering::Relaxed);
        let joined = tokio::time::timeout(
            self.join_bound,
            tokio::task::spawn_blocking(move || thread.join()),
        )
        .await;
        match joined {
            Ok(Ok(_)) => {
                self.phase = Phase::Stopped;
                WatchdogStop::Joined
            }
            // Timeout, or the blocking waiter itself could not run: either way
            // the thread handle was moved into detached work. Say so.
            Err(_) | Ok(Err(_)) => {
                self.phase = Phase::Detached;
                WatchdogStop::Detached
            }
        }
    }

    #[cfg(test)]
    fn join_waiters(&self) -> usize {
        self.join_waiters.load(Ordering::Relaxed)
    }
}

impl Drop for LoopWatchdog {
    fn drop(&mut self) {
        // Non-blocking fallback: disconnect-wake the observer and detach both
        // handles. `stop` is the only path that attempts a join; an outer drop
        // or a panic never reaches `RecvCleanup::finish`.
        self.stop.take();
        self.thread.take();
    }
}

fn observe(
    last_tick_ms: Arc<AtomicU64>,
    wake_seen: Arc<AtomicBool>,
    stopped: mpsc::Receiver<()>,
    observe_every: std::time::Duration,
    threshold_secs: u64,
    exit: Option<StallExit>,
    log: Arc<dyn LogSink>,
    dump_on_stall: impl Fn(&dyn LogSink),
) {
    let mut reported = false;
    let mut woke_ms = now_ms();
    let mut resumed_ms = 0u64;
    loop {
        match stopped.recv_timeout(observe_every) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let now = now_ms();
        if paused(woke_ms, now, observe_every) {
            // The whole process was paused (this thread overslept by far more
            // than scheduling jitter). The loop never had a chance to run, so
            // the window restarts here and the loop re-checks the overlay.
            resumed_ms = now;
            wake_seen.store(true, Ordering::Release);
        }
        woke_ms = now;
        let last = last_tick_ms.load(Ordering::Relaxed).max(resumed_ms);
        let stalled = now.saturating_sub(last) / 1000;
        if let Some(exit) = exit.as_ref().filter(|e| stalled >= e.after_secs) {
            log.critical(&format!(
                "event loop stalled for {stalled}s, past the {}s limit: the daemon is exiting so it can be restarted",
                exit.after_secs
            ));
            (exit.on_stall)(stalled);
            return;
        }
        if stalled >= threshold_secs && !reported {
            let limit = exit
                .as_ref()
                .map(|e| format!("; it exits if this lasts {}s", e.after_secs))
                .unwrap_or_default();
            log.critical(&format!(
                "event loop stalled: no iteration for {stalled}s (an await inside the daemon loop never completed); the daemon is not serving until it recovers{limit}"
            ));
            reported = true;
            // Once per stall episode: each one may be parked on a different
            // await.
            dump_on_stall(&*log);
        } else if stalled < threshold_secs && reported {
            log.critical("event loop recovered");
            reported = false;
        }
    }
}

/// Diagnostic build only (`--cfg tunlion_taskdump`, see the peerloop
/// Cargo.toml for the build line; Linux): print every runtime task's async backtrace, so a
/// stalled loop names the await it is parked on. The workers are idle while the
/// loop task waits on a pending future, so they can answer the trace request;
/// the bound covers a worker that is itself blocked.
#[cfg(tunlion_taskdump)]
fn dump_tasks(handle: &tokio::runtime::Handle, log: &dyn LogSink) {
    let dumped = handle.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), handle.dump()).await
    });
    let Ok(dump) = dumped else {
        log.critical("taskdump: the runtime did not answer the trace request within 10s");
        return;
    };
    let tasks = dump.tasks();
    let count = tasks.iter().count();
    log.critical(&format!("taskdump: {count} tasks"));
    for (i, task) in tasks.iter().enumerate() {
        log.critical(&format!("taskdump: task {i} id={}:\n{}", task.id(), task.trace()));
    }
    log.critical("taskdump: end");
}

/// Did the observer itself oversleep by more than scheduling jitter? Then the
/// process, not the loop, was paused.
fn paused(woke_ms: u64, now_ms: u64, observe_every: std::time::Duration) -> bool {
    let scheduled = observe_every.as_millis() as u64;
    now_ms.saturating_sub(woke_ms) > scheduled.saturating_add(PAUSE_SLACK_MS)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
fn threshold_secs() -> u64 {
    20
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{Cancellation, DriverOutcome};
    use std::time::Duration;

    #[tokio::test]
    async fn control_readiness_requires_success_not_drop_or_timeout() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(()).unwrap();
        assert_eq!(control_ready(rx, Duration::from_secs(1)).await, Ok(()));
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(tx);
        assert_eq!(
            control_ready(rx, Duration::from_secs(1)).await,
            Err(ControlReadyError::SenderDropped)
        );
        let (_tx, rx) = tokio::sync::oneshot::channel();
        assert_eq!(
            control_ready(rx, Duration::ZERO).await,
            Err(ControlReadyError::TimedOut)
        );
    }

    struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for OnDrop {
        fn drop(&mut self) {
            let _ = self.0.take().unwrap().send(());
        }
    }

    #[tokio::test]
    async fn completion_waits_for_owned_task_cleanup_after_cancellation() {
        let stop = Cancellation::default();
        let request = stop.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let invocation = tokio::spawn(async move {
            let mut tasks = Tasks::default();
            tasks.push(tokio::spawn(async move {
                let _guard = OnDrop(Some(dropped_tx));
                entered_tx.send(()).unwrap();
                std::future::pending::<()>().await;
            }));
            let outcome = stop.run(std::future::pending::<()>()).await;
            tasks.stop().await;
            outcome
        });
        entered_rx.await.unwrap();
        request.cancel();
        assert_eq!(invocation.await.unwrap(), DriverOutcome::Cancelled);
        // try_recv (not await): completion already guarantees the destructor ran.
        let mut dropped_rx = dropped_rx;
        assert_eq!(dropped_rx.try_recv(), Ok(()));
    }

    struct BlockingSink {
        entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
    }

    impl BlockingSink {
        fn new() -> (
            Arc<Self>,
            tokio::sync::oneshot::Receiver<()>,
            mpsc::Sender<()>,
        ) {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = mpsc::channel();
            (
                Arc::new(Self {
                    entered: std::sync::Mutex::new(Some(entered_tx)),
                    release: std::sync::Mutex::new(release_rx),
                }),
                entered_rx,
                release_tx,
            )
        }
    }

    impl LogSink for BlockingSink {
        fn debug(&self, _line: &str) {}
        fn trace(&self, _line: &str) {}
        fn say(&self, _line: &str) {}
        fn critical(&self, _line: &str) {
            if let Some(tx) = self
                .entered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
            // Deliberately block: this is the one case the bounded join cannot
            // complete, so tests do not have to race a slow machine.
            let _ = self
                .release
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv();
        }
        fn paint(&self, _tone: crate::host::Tone, s: &str) -> String {
            s.to_string()
        }
        fn glyph_ok(&self) -> &'static str {
            "ok"
        }
        fn glyph_warn(&self) -> &'static str {
            "!"
        }
        fn enabled(&self, _level: crate::host::Level) -> bool {
            true
        }
    }

    async fn wait_until_sink_dropped(weak: std::sync::Weak<BlockingSink>) {
        for _ in 0..200 {
            if weak.upgrade().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("blocked observer did not exit after its log sink was released");
    }

    #[tokio::test]
    async fn watchdog_stop_wakes_and_joins_its_observer() {
        use crate::host::NoLog;
        // A 30 s observation interval makes the join meaningful: only the
        // disconnect wake can let stop return before the generous 5 s test
        // bound (production uses 1 s; the forced-block test covers timeout).
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_secs(30), 20, Duration::from_secs(5));
        let log = Arc::new(NoLog);
        let weak = Arc::downgrade(&log);
        watchdog.tick(log);
        assert_eq!(watchdog.stop().await, WatchdogStop::Joined);
        assert_eq!(watchdog.join_waiters(), 1);
        // Repeated stop shares the completion and registers no second waiter.
        assert_eq!(watchdog.stop().await, WatchdogStop::Joined);
        assert_eq!(watchdog.join_waiters(), 1);
        assert_eq!(watchdog.phase, Phase::Stopped);
        assert!(
            weak.upgrade().is_none(),
            "joined observer released its sink"
        );
    }

    #[tokio::test]
    async fn watchdog_stop_before_first_tick_is_thread_free_and_terminal() {
        let mut watchdog = LoopWatchdog::new();
        assert_eq!(watchdog.stop().await, WatchdogStop::NotStarted);
        assert_eq!(watchdog.join_waiters(), 0);
        // A late tick must not create an observer after the terminal stop.
        watchdog.tick(Arc::new(crate::host::NoLog));
        assert_eq!(watchdog.phase, Phase::Stopped);
        assert!(watchdog.thread.is_none());
    }

    #[tokio::test]
    async fn watchdog_tick_after_stop_does_not_restart_the_observer() {
        use crate::host::NoLog;
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_secs(30), 20, Duration::from_secs(5));
        watchdog.tick(Arc::new(NoLog));
        assert_eq!(watchdog.stop().await, WatchdogStop::Joined);
        watchdog.tick(Arc::new(NoLog));
        watchdog.tick(Arc::new(NoLog));
        assert_eq!(watchdog.phase, Phase::Stopped);
        assert!(watchdog.thread.is_none());
        assert_eq!(watchdog.join_waiters(), 1);
    }

    #[tokio::test]
    async fn watchdog_drop_wakes_but_does_not_join_a_blocked_observer() {
        let (sink, entered, release) = BlockingSink::new();
        let weak = Arc::downgrade(&sink);
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_millis(1), 0, Duration::from_secs(1));
        watchdog.tick(sink);
        entered.await.unwrap();
        // Drop from a blocking worker: joining the blocked observer here would
        // hang the test, proving Drop did not wait.
        let dropped = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || drop(watchdog)),
        )
        .await;
        if dropped.is_err() {
            // Let a regressed, joining Drop unblock before panicking so the
            // blocking worker cannot keep the test runtime alive.
            release.send(()).unwrap();
        }
        assert!(dropped.is_ok(), "Drop must not join a blocked observer");
        assert!(
            weak.upgrade().is_some(),
            "detached observer still retains the log sink"
        );
        release.send(()).unwrap();
        wait_until_sink_dropped(weak).await;
    }

    #[tokio::test]
    async fn watchdog_timeout_detaches_and_does_not_register_another_waiter() {
        let (sink, entered, release) = BlockingSink::new();
        let weak = Arc::downgrade(&sink);
        // The observer is provably inside a blocking sink call, so the 50 ms
        // join bound cannot succeed; no wall-clock race is involved.
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_millis(1), 0, Duration::from_millis(50));
        watchdog.tick(sink);
        entered.await.unwrap();
        assert_eq!(watchdog.stop().await, WatchdogStop::Detached);
        assert_eq!(watchdog.phase, Phase::Detached);
        assert_eq!(watchdog.join_waiters(), 1);
        assert!(
            weak.upgrade().is_some(),
            "timed-out stop retains the sink until the observer exits"
        );
        // Repeated stop must not register a second blocking waiter.
        assert_eq!(watchdog.stop().await, WatchdogStop::Detached);
        assert_eq!(watchdog.join_waiters(), 1);
        release.send(()).unwrap();
        wait_until_sink_dropped(weak).await;
        assert_eq!(watchdog.stop().await, WatchdogStop::Detached);
        assert_eq!(watchdog.join_waiters(), 1);
    }

    fn exit_probe(after_secs: u64) -> (StallExit, std::sync::mpsc::Receiver<u64>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let exit = StallExit {
            after_secs,
            on_stall: Arc::new(move |secs| {
                let _ = tx.lock().unwrap().send(secs);
            }),
        };
        (exit, rx)
    }

    #[tokio::test]
    async fn a_stall_past_the_hard_limit_calls_the_exit() {
        let (exit, fired) = exit_probe(1);
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_millis(20), 20, Duration::from_secs(1))
                .with_exit(Some(exit));
        watchdog.tick(Arc::new(crate::host::NoLog));
        // No further tick: the loop is wedged.
        let secs = tokio::task::spawn_blocking(move || fired.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the hard limit never fired");
        assert!(secs >= 1, "fired early, at {secs}s");
        let _ = watchdog.stop().await;
    }

    #[tokio::test]
    async fn a_loop_that_keeps_ticking_never_exits() {
        let (exit, fired) = exit_probe(1);
        let mut watchdog =
            LoopWatchdog::with_limits(Duration::from_millis(20), 0, Duration::from_secs(1))
                .with_exit(Some(exit));
        let log: Arc<dyn LogSink> = Arc::new(crate::host::NoLog);
        for _ in 0..50 {
            watchdog.tick(log.clone());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(watchdog.stop().await, WatchdogStop::Joined);
        assert!(fired.try_recv().is_err(), "exited although the loop kept ticking");
    }

    #[test]
    fn a_zero_limit_disables_the_exit() {
        let (exit, _fired) = exit_probe(0);
        let watchdog = LoopWatchdog::new().with_exit(Some(exit));
        assert!(watchdog.exit.is_none());
    }

    #[test]
    fn an_oversleeping_observer_means_the_process_was_paused() {
        let every = Duration::from_secs(1);
        assert!(!paused(10_000, 11_000, every));
        assert!(!paused(10_000, 10_000 + 1_000 + PAUSE_SLACK_MS, every));
        assert!(paused(10_000, 10_000 + 1_001 + PAUSE_SLACK_MS, every));
        // Wall time advancing across a suspend is a pause even when the
        // observer wakes on time.
        assert!(paused(10_000, 70_000, every));
        // A clock stepped backwards is not a pause.
        assert!(!paused(10_000, 5_000, every));
    }

    #[test]
    fn an_observed_pause_is_handed_to_the_loop_once() {
        let watchdog = LoopWatchdog::new();
        assert!(!watchdog.take_wake());
        watchdog.wake_seen.store(true, Ordering::Release);
        assert!(watchdog.take_wake(), "the loop must see a detected pause");
        assert!(!watchdog.take_wake(), "one pause is checked once");
    }

    #[test]
    fn the_hard_limit_is_well_past_the_warning() {
        assert!(LOOP_STALL_EXIT_SECS >= 6 * threshold_secs());
    }
}
