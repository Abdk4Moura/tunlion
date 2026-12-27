//! Fault-injection hooks for the peer-loop paths, env-gated exactly as they were
//! in `cli/src/main.rs`. Compiled in ONLY under `--features test-hooks`; the
//! production twin returns the no-hook value for every one, so the surrounding
//! logic compiles and behaves as if the hook were absent.

#[cfg(feature = "test-hooks")]
mod on {
    /// Hold the loop in the exec-open handler, for the gate that tells the
    /// loop's own work from waiting: `TUNLION_TEST_EXEC_OPEN_SPIN_MS` spins
    /// the thread (work), `TUNLION_TEST_EXEC_OPEN_BLOCK_MS` blocks it (no
    /// work).
    pub fn exec_open_hold() {
        let ms = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let spin = ms("TUNLION_TEST_EXEC_OPEN_SPIN_MS");
        if spin > 0 {
            // That much of the thread's own CPU time, however long it takes.
            let cpu = crate::recv::loop_budget::thread_cpu;
            if let Some(start) = cpu() {
                let mut n = 0u64;
                while cpu().unwrap_or(start).saturating_sub(start) < std::time::Duration::from_millis(spin) {
                    n = std::hint::black_box(n.wrapping_add(1));
                }
            }
        }
        let block = ms("TUNLION_TEST_EXEC_OPEN_BLOCK_MS");
        if block > 0 {
            let (_keep, rx) = std::sync::mpsc::channel::<()>();
            let _ = rx.recv_timeout(std::time::Duration::from_millis(block));
        }
    }
    /// `TUNLION_TEST_LATMARK=1`: print `LATMARK <unix us> <pid> <what>` to
    /// stderr at a moment of a served command, so a gate can name the phase
    /// a slow call spent its time in, across the client and both daemons.
    /// A slow disk, on demand: every fsync of the access store first waits
    /// the milliseconds written in the file `TUNLION_TEST_DISK_STALL_FILE`
    /// names, while that file exists (read at each fsync, so a gate turns
    /// the stall on and off under running daemons). The writer stalls where
    /// a real one does: holding the store's lock, mid-write.
    pub fn disk_stall() {
        let Some(path) = std::env::var_os("TUNLION_TEST_DISK_STALL_FILE") else { return };
        let ms = std::fs::read_to_string(path).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        if ms > 0 {
            if std::env::var_os("TUNLION_TEST_STALL_BT").is_some() {
                let bt = std::backtrace::Backtrace::force_capture().to_string();
                let on = if bt.contains("runtime::blocking::pool") {
                    "blocking"
                } else if bt.contains("scheduler::multi_thread::worker") || bt.contains("scheduler::current_thread") {
                    "WORKER"
                } else {
                    "other"
                };
                let frames: Vec<&str> = bt
                    .lines()
                    .map(str::trim)
                    .filter(|l| l.contains(": filament_peerloop") || l.contains(": tunlion"))
                    .filter(|l| !l.contains("test_hooks"))
                    .take(14)
                    .collect();
                latmark(&format!("exec disk-stall on={on} {}", frames.join(" <- ")));
            }
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
    pub fn latmark(what: &str) {
        if std::env::var_os("TUNLION_TEST_LATMARK").is_none() {
            return;
        }
        let us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros()).unwrap_or(0);
        filament_transport::hooks::mark(&format!("LATMARK {us} {} {what}", std::process::id()));
    }
    /// How often the loop's store facts are rebuilt with nothing due: the
    /// gate stretches it so a change another process made is seen only if
    /// that process told the daemon (`access-sync`), not because a periodic
    /// rebuild happened to fall in between.
    pub fn facts_every(real: std::time::Duration) -> std::time::Duration {
        std::env::var("TUNLION_TEST_FACTS_EVERY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(std::time::Duration::from_millis)
            .unwrap_or(real)
    }
    /// Shorten the "unheard before a member records a departure" window, so a
    /// two-machine arm that needs a departure does not have to wait half an
    /// hour per arm. Test-only: the production twin returns the real const.
    pub fn ephemeral_unheard_secs() -> u64 {
        std::env::var("TUNLION_TEST_EPHEMERAL_UNHEARD_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v >= 1)
            .unwrap_or(crate::authkey_access::EPHEMERAL_UNHEARD_SECS)
    }
    /// P1: force every WebRTC link relay-only (models a hard-NAT peer).
    pub fn webrtc_relay_only() -> bool {
        std::env::var("TUNLION_TEST_WEBRTC_RELAY_ONLY")
            .map(|v| v == "1")
            .unwrap_or(false)
    }
    /// Suppress the Mode-B drop on recorder completion.
    pub fn disable_modeb_drop() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_MODEB_DROP").is_ok()
    }
    /// Revert arm: the stuck-link ladder rebuilds a sid that left signaling.
    pub fn disable_departed_stop() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_DEPARTED_STOP").is_ok()
    }
    /// Revert arm: the stuck-link ladder rebuilds an answering link that
    /// never heard an offer.
    pub fn disable_no_offer_stop() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_NO_OFFER_STOP").is_ok()
    }
    /// Revert arm: a transport's end is not a retire edge, so a link whose
    /// transport ended stays held until a replacement or the upkeep sweep
    /// (gate 18b's baseline, the reconnect-always ladder).
    pub fn disable_end_retire() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_END_RETIRE").is_ok()
    }
    /// Two-machine rig: the digest reconcile keeps a departed sid's link, so
    /// the stuck-link ladder is what ends it (the production shape).
    pub fn keep_digest_absent_links() -> bool {
        std::env::var("TUNLION_TEST_KEEP_DIGEST_ABSENT_LINKS").is_ok()
    }
    /// Revert arm: a pending direct attempt declines the stuck ladder's
    /// WebRTC rebuild, as before.
    pub fn disable_rebuild_beside_direct() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_REBUILD_BESIDE_DIRECT").is_ok()
    }
    /// Two-machine rig: buffer a peer's transport-offer instead of arming
    /// direct for it, so the stuck ladder's direct detour has an offer.
    pub fn hold_transport_offers() -> bool {
        std::env::var("TUNLION_TEST_HOLD_TRANSPORT_OFFERS").is_ok()
    }
    /// Disable the deferred-link grace window.
    pub fn no_defer() -> bool {
        std::env::var("TUNLION_TEST_NO_DEFER").is_ok()
    }
    /// gate 11b: hold each chunk briefly so a transfer is still flowing when
    /// the gate's second receiver rejoins.
    pub fn transfer_stall_ms() -> u64 {
        std::env::var("TUNLION_TEST_TRANSFER_STALL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
    /// #28: synthesize a peer-left for the active sid once N file-data bytes
    /// have been sent.
    pub fn inject_peer_left_at() -> Option<u64> {
        std::env::var("TUNLION_TEST_INJECT_PEER_LEFT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
    }
    /// Daemon-survival gate (14c): make the first `n` peer adoptions fail the
    /// way an ICE-config timeout does. The count is a process-global latch,
    /// exactly as it was in `cli/src/main.rs`.
    static FAIL_ADOPT_USED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    pub fn fail_adopt() -> bool {
        let Some(n) = std::env::var("TUNLION_TEST_FAIL_ADOPT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            return false;
        };
        FAIL_ADOPT_USED
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |used| (used < n).then_some(used + 1),
            )
            .is_ok()
    }

    /// Truncation/ack gate corruption injector. `TUNLION_TEST_CORRUPT_RECV=<id>`
    /// flips the last on-disk byte of the matching transfer; `_CORRUPT_ONCE=1`
    /// fires exactly once (proving auto-recovery). The "already fired" latch is a
    /// process-global AtomicBool, no env mutation. Moved here with the receive
    /// verify (`recv::verify_incoming`), whose only reader they are.
    static CORRUPT_FIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// The configured corrupt-recv target id, if any.
    pub fn corrupt_recv_target() -> Option<String> {
        std::env::var("TUNLION_TEST_CORRUPT_RECV").ok()
    }
    pub fn corrupt_recv_once() -> bool {
        std::env::var("TUNLION_TEST_CORRUPT_ONCE")
            .map(|v| v == "1")
            .unwrap_or(false)
    }
    pub fn corrupt_already_fired() -> bool {
        CORRUPT_FIRED.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn corrupt_mark_fired() {
        CORRUPT_FIRED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Signaling self-heal gate: revert to the no-reconnect baseline.
    pub fn no_signaling_reconnect() -> bool {
        std::env::var("TUNLION_TEST_NO_SIGNALING_RECONNECT").is_ok()
    }
    /// Shutdown-hang gate: wedge the event loop forever.
    pub fn wedge_loop_on_shutdown() -> bool {
        std::env::var("TUNLION_TEST_WEDGE_LOOP").is_ok()
    }
    /// Warm-standby gate: churn surviving links after completion.
    pub fn churn_after_complete() -> bool {
        std::env::var("TUNLION_TEST_CHURN_AFTER_COMPLETE").is_ok()
    }
    /// Gate 18: drop the file-end control frame.
    pub fn drop_file_end() -> bool {
        std::env::var("TUNLION_TEST_DROP_FILE_END").is_ok()
    }
    /// Gate 18: drop a peer-left event.
    pub fn drop_peer_left() -> bool {
        std::env::var("TUNLION_TEST_DROP_PEER_LEFT").is_ok()
    }
    /// Suppress the delivery ack for an ack-loss gate.
    pub fn suppress_delivery_ack() -> bool {
        std::env::var("TUNLION_TEST_SUPPRESS_ACK").is_ok()
    }
    static PREMATURE_FIRED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub fn premature_close_after_ack() -> bool {
        std::env::var("TUNLION_TEST_PREMATURE_CLOSE").as_deref() == Ok("1")
    }
    pub fn premature_close_once() -> bool {
        std::env::var("TUNLION_TEST_PREMATURE_CLOSE").as_deref() == Ok("once")
    }
    pub fn premature_already_fired() -> bool {
        PREMATURE_FIRED.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn premature_mark_fired() {
        PREMATURE_FIRED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Real-loop latency gate: log the wall gap between daemon-loop iterations
    /// so the worker gate can measure the maximum heartbeat gap, not just the
    /// watchdog's one report. Test-only; the production build has no call.
    pub fn loop_beat() {
        if std::env::var("TUNLION_TEST_LOOP_BEAT").as_deref() != Ok("1") {
            return;
        }
        static LAST: std::sync::Mutex<Option<std::time::Instant>> =
            std::sync::Mutex::new(None);
        let now = std::time::Instant::now();
        let mut last = LAST.lock().unwrap();
        let gap_ms = (*last).map(|at| now.duration_since(at).as_millis()).unwrap_or(0);
        *last = Some(now);
        filament_transport::hooks::mark(&format!("LOOP-BEAT gap_ms={gap_ms}"));
    }

    /// Real-loop latency gate: hold every WebRTC establish for this many
    /// milliseconds, modelling a slow establish without changing production
    /// timing. `0` (the default) is a no-op.
    pub fn establish_delay_ms() -> u64 {
        std::env::var("TUNLION_TEST_ESTABLISH_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// Real-loop latency gate: restore the old whole-batch drain of expired
    /// direct attempts, so one binary can prove the before/after difference.
    pub fn expired_direct_batch() -> bool {
        std::env::var("TUNLION_TEST_EXPIRED_DIRECT_BATCH").as_deref() == Ok("1")
    }

    /// Real-loop publication gate: hold a built candidate before it is reported,
    /// so the gate can forget/revoke/stop its peer while the candidate exists.
    /// When TUNLION_TEST_BUILD_HOLD_PID is set, only that sid is held; an unset
    /// PID keeps the original global behavior.
    pub fn build_hold_ms(pid: &str) -> u64 {
        let only = std::env::var("TUNLION_TEST_BUILD_HOLD_PID").ok();
        if only.as_deref().is_some_and(|only| only != pid) {
            return 0;
        }
        std::env::var("TUNLION_TEST_BUILD_HOLD_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// Loop-stall exit gate: hold the daemon loop ONCE for this many
    /// milliseconds, after the daemon is serving (TUNLION_TEST_STALL_LOOP_MS).
    pub fn stall_loop_once_ms() -> u64 {
        static FIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let ms: u64 = std::env::var("TUNLION_TEST_STALL_LOOP_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if ms == 0 || FIRED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        ms
    }

    /// Raw offer-first gate: suppress the automatic KnownPeer adoption that
    /// normally races ahead of the browser's SDP, so the gate can prove the
    /// responder path from a bare offer. Test-only; release builds never read it.
    pub fn suppress_known_peer() -> bool {
        std::env::var("TUNLION_TEST_SUPPRESS_KNOWN_PEER").as_deref() == Ok("1")
    }
    /// Slow device store: every read of devices.json sleeps this long first
    /// (TUNLION_TEST_STORE_READ_DELAY_MS), the cost of a read on a loaded
    /// disk. On the daemon loop it trips the busy budget wherever a pass
    /// reads the store inline; off the loop it only delays the job.
    pub fn store_read_delay_ms() -> u64 {
        std::env::var("TUNLION_TEST_STORE_READ_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
    /// Store-read tracer (TUNLION_TEST_STORE_READ_TRACE=1): a store read
    /// whose call stack runs through the receive loop (`recv_run`) prints
    /// `STORE-READ-ON-LOOP <what> <frames>` to stderr, once per distinct
    /// stack. Diagnostic only: it finds which pass reads the store inline.
    /// Capturing a stack costs time, so an A/B run never sets it.
    /// The loop pass the tracer names: the budget's phase and event.
    static TRACE_PASS: std::sync::Mutex<(&str, &str)> = std::sync::Mutex::new(("", ""));
    pub fn trace_pass(phase: Option<&'static str>, event: Option<&'static str>) {
        let mut g = TRACE_PASS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = phase {
            g.0 = p;
        }
        if let Some(e) = event {
            g.1 = e;
        }
    }

    pub fn trace_store_read(what: &str) {
        // The loop's store reads are answered from its facts (recv/store/
        // loop_facts.rs): a method asking is not a read. Only a read the facts
        // do not hold (`MISS path`, on the loop) is reported.
        if !what.starts_with("MISS ") {
            return;
        }
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if !*ON.get_or_init(|| std::env::var("TUNLION_TEST_STORE_READ_TRACE").as_deref() == Ok("1")) {
            return;
        }
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        if !bt.contains("recv_run") {
            return;
        }
        // This crate's frames with their source lines, innermost first, up
        // to the loop's own frame and its line. A task the loop spawned (its
        // future is polled by the runtime, `poll<...recv_run...>`) runs off
        // the loop and is not reported.
        let mut frames: Vec<String> = Vec::new();
        let mut keep_next = false;
        let mut at_loop = false;
        for line in bt.lines() {
            let t = line.trim();
            if keep_next && t.starts_with("at ") {
                if let Some(last) = frames.last_mut() {
                    let at = t.trim_start_matches("at ");
                    let short = at.rsplit("/src/").next().unwrap_or(at);
                    last.push_str(&format!(" ({short})"));
                }
                keep_next = false;
                if at_loop {
                    break;
                }
                continue;
            }
            keep_next = false;
            if at_loop {
                break;
            }
            // A frame's first symbol is numbered (`12: sym`); the symbols
            // inlined into it are not.
            let sym = match t.split_once(": ") {
                Some((n, rest)) if n.chars().all(|c| c.is_ascii_digit()) => rest,
                _ => t,
            };
            if sym.contains("recv_run") {
                if sym.starts_with("poll<") || sym.contains("BlockingTask") {
                    return;
                }
                at_loop = true;
            }
            let ours = sym.contains("filament_peerloop::")
                || sym.contains("tunlion_core::")
                || sym.starts_with("tunlion::")
                || sym.contains("<tunlion::");
            if (ours || at_loop) && !sym.contains("test_hooks") && !t.starts_with("at ") {
                frames.push(sym.to_string());
                keep_next = true;
            }
        }
        let (phase, event) = *TRACE_PASS.lock().unwrap_or_else(|e| e.into_inner());
        let key = format!("{what} @{phase}/{event} {}", frames.join(" <- "));
        static SEEN: std::sync::Mutex<Option<std::collections::HashSet<String>>> = std::sync::Mutex::new(None);
        let mut g = SEEN.lock().unwrap();
        if g.get_or_insert_with(Default::default).insert(key.clone()) {
            filament_transport::hooks::mark(&format!("STORE-READ-ON-LOOP {key}"));
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
mod off {
    #[inline]
    pub fn facts_every(real: std::time::Duration) -> std::time::Duration {
        real
    }
    #[inline]
    pub fn latmark(_what: &str) {}
    #[inline]
    pub fn disk_stall() {}
    #[inline]
    pub fn exec_open_hold() {}
    /// No hook in a release build: the env is NEVER read, so setting it there
    /// changes nothing (pinned by `the_unheard_hook_is_inert_without_the_feature`).
    #[inline]
    pub fn ephemeral_unheard_secs() -> u64 {
        crate::authkey_access::EPHEMERAL_UNHEARD_SECS
    }
    #[inline]
    pub fn webrtc_relay_only() -> bool {
        false
    }
    #[inline]
    pub fn disable_modeb_drop() -> bool {
        false
    }
    #[inline]
    pub fn disable_departed_stop() -> bool {
        false
    }
    #[inline]
    pub fn disable_no_offer_stop() -> bool {
        false
    }
    #[inline]
    pub fn disable_end_retire() -> bool {
        false
    }
    #[inline]
    pub fn keep_digest_absent_links() -> bool {
        false
    }
    #[inline]
    pub fn disable_rebuild_beside_direct() -> bool {
        false
    }
    #[inline]
    pub fn hold_transport_offers() -> bool {
        false
    }
    #[inline]
    pub fn no_defer() -> bool {
        false
    }
    #[inline]
    pub fn transfer_stall_ms() -> u64 {
        0
    }
    #[inline]
    pub fn inject_peer_left_at() -> Option<u64> {
        None
    }
    #[inline]
    pub fn fail_adopt() -> bool {
        false
    }
    #[inline]
    pub fn corrupt_recv_target() -> Option<String> {
        None
    }
    #[inline]
    pub fn corrupt_recv_once() -> bool {
        false
    }
    #[inline]
    pub fn corrupt_already_fired() -> bool {
        false
    }
    #[inline]
    pub fn corrupt_mark_fired() {}

    #[inline]
    pub fn no_signaling_reconnect() -> bool {
        false
    }
    #[inline]
    pub fn wedge_loop_on_shutdown() -> bool {
        false
    }
    #[inline]
    pub fn churn_after_complete() -> bool {
        false
    }
    #[inline]
    pub fn drop_file_end() -> bool {
        false
    }
    #[inline]
    pub fn drop_peer_left() -> bool {
        false
    }
    #[inline]
    pub fn suppress_delivery_ack() -> bool {
        false
    }
    #[inline]
    pub fn premature_close_after_ack() -> bool {
        false
    }
    #[inline]
    pub fn premature_close_once() -> bool {
        false
    }
    #[inline]
    pub fn premature_already_fired() -> bool {
        false
    }
    #[inline]
    pub fn premature_mark_fired() {}

    #[inline]
    pub fn loop_beat() {}

    #[inline]
    pub fn establish_delay_ms() -> u64 {
        0
    }

    #[inline]
    pub fn expired_direct_batch() -> bool {
        false
    }

    #[inline]
    pub fn build_hold_ms(_pid: &str) -> u64 {
        0
    }

    #[inline]
    pub fn suppress_known_peer() -> bool {
        false
    }

    #[inline]
    pub fn stall_loop_once_ms() -> u64 {
        0
    }
    #[inline]
    pub fn store_read_delay_ms() -> u64 {
        0
    }
    #[inline]
    pub fn trace_store_read(_what: &str) {}
    #[inline]
    pub fn trace_pass(_phase: Option<&'static str>, _event: Option<&'static str>) {}
}

#[cfg(any(feature = "test-hooks", feature = "sim"))]
mod budget_on {
    /// Per-iteration busy budget of the daemon loop (`recv::loop_budget`):
    /// reports an iteration busy for a second or more, fatal under
    /// TUNLION_TEST_LOOP_BUDGET_PANIC=1. Active in test-hooks and sim builds.
    pub struct LoopBudget(Option<crate::recv::loop_budget::IterationBudget>);

    impl LoopBudget {
        pub fn new(daemon: bool) -> Self {
            Self(daemon.then(crate::recv::loop_budget::IterationBudget::from_env))
        }
        pub fn enter(&mut self, phase: &'static str) {
            crate::test_hooks::trace_pass(Some(phase), None);
            if let Some(b) = self.0.as_mut() {
                b.enter(phase);
            }
        }
        pub fn idle(&mut self) {
            crate::test_hooks::trace_pass(Some("idle"), Some("none"));
            if let Some(b) = self.0.as_mut() {
                b.idle();
            }
        }
        pub fn event(&mut self, event: &'static str) {
            crate::test_hooks::trace_pass(None, Some(event));
            if let Some(b) = self.0.as_mut() {
                b.event(event);
            }
        }
        /// `detail` runs only in a measuring build.
        pub fn detail(&mut self, detail: impl FnOnce() -> Option<String>) {
            if let Some(b) = self.0.as_mut() {
                b.detail(detail());
            }
        }
        pub fn finish(&mut self, log: &dyn crate::host::LogSink) {
            if let Some(b) = self.0.as_mut() {
                b.finish_and_report(log);
            }
        }
    }
}

#[cfg(not(any(feature = "test-hooks", feature = "sim")))]
mod budget_off {
    /// The production twin of the loop budget: no state, no clock, no call.
    pub struct LoopBudget;

    impl LoopBudget {
        #[inline]
        pub fn new(_daemon: bool) -> Self {
            LoopBudget
        }
        #[inline]
        pub fn enter(&mut self, _phase: &'static str) {}
        #[inline]
        pub fn idle(&mut self) {}
        #[inline]
        pub fn event(&mut self, _event: &'static str) {}
        #[inline]
        pub fn detail(&mut self, _detail: impl FnOnce() -> Option<String>) {}
        #[inline]
        pub fn finish(&mut self, _log: &dyn crate::host::LogSink) {}
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) use off::*;
#[cfg(feature = "test-hooks")]
pub(crate) use on::*;
#[cfg(not(any(feature = "test-hooks", feature = "sim")))]
pub(crate) use budget_off::LoopBudget;
#[cfg(any(feature = "test-hooks", feature = "sim"))]
pub(crate) use budget_on::LoopBudget;

#[cfg(all(test, not(feature = "test-hooks")))]
mod hook_inertness {
    /// A release build must ignore the test env var completely: this test only
    /// exists where the hook is compiled out.
    #[test]
    fn the_unheard_hook_is_inert_without_the_feature() {
        std::env::set_var("TUNLION_TEST_EPHEMERAL_UNHEARD_SECS", "5");
        assert_eq!(super::ephemeral_unheard_secs(), crate::authkey_access::EPHEMERAL_UNHEARD_SECS);
        std::env::remove_var("TUNLION_TEST_EPHEMERAL_UNHEARD_SECS");
    }
}
