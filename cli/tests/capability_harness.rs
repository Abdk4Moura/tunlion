//! Per-OS capability CI harmer (docs/contributing/testing/per-os-ci.md steps 1-2).
//!
//! Integration test that starts a local tunlion backend + two tunlion
//! daemons, pairs them, and runs smoke tests. Needs the tunlion binary
//! pre-built with `cargo build --features test-hooks`.
//!
//! COMPILE GATE: this entire file is `#[cfg(feature = "test-hooks")]`.
//! The compiler strips it from default/release builds, so the signaling-bypass
//! path can NEVER end up in a published binary (security gate per Claude).
//!
//! ACCESS: every daemon decision is the access engine's (docs/design/access.md).
//! A cell that opens a shell on a peer grants it there first through the
//! owner-proof CLI (`setup`, `enrol`, `grant`, `pending confirm`), in
//! `access_allow` below; a cell that cuts a device freezes it the same way.

#![cfg(feature = "test-hooks")]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

const CODE_WORD: &str = "gigantic-element-tango";
const BUILD_PROFILE: &str = env!("TUNLION_BUILD_PROFILE");
/// How long `direct_blocked_falls_back_to_webrtc_promptly` may take from
/// starting the receive to its result object, with direct blocked. Derived
/// before the blocked runs, from the same test with the block off (build-1,
/// release, on 886694266's deferred-offer fix): 3.64 s, 1.60 s, 1.21 s and
/// 4.69 s, every one stored over direct-quic. With the block on, WebRTC
/// carries the transfer from the start and the blocked race costs it nothing,
/// so the bound is the slowest no-block time plus about a second of WebRTC
/// setup (CI links came up in ~1 s): 6 s. A transfer that waited for the
/// direct race before going over WebRTC takes at least the fastest no-block
/// time plus `DIRECT_BUDGET` (1.2 s + 5 s), so the bound stays under it.
const FALLBACK_COMPLETION_BOUND: Duration = Duration::from_secs(6);

/// Result of waiting for a captured child. Timeout is deliberately distinct
/// from an ordinary non-zero exit: a stalled transfer is a different finding
/// from a process that failed cleanly.
#[derive(Debug)]
enum ChildOutcome {
    ExitedSuccess(ExitStatus),
    ExitedFailure(ExitStatus),
    TimedOut,
    SpawnFailed(String),
}

#[derive(Debug)]
struct CapturedChild {
    outcome: ChildOutcome,
    stdout: String,
    stderr: String,
    events: Vec<CapturedChunk>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone)]
struct CapturedChunk {
    at: Instant,
    stream: ChildStream,
    bytes: Vec<u8>,
}

/// A spawned child whose stdout and stderr are drained continuously. Keeping
/// the buffers shared makes diagnostics available before the child exits.
struct LiveChild {
    child: Child,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    events: Arc<Mutex<Vec<CapturedChunk>>>,
    /// Signalled whenever a pipe delivers bytes (waits on the stdout lock).
    arrived: Arc<std::sync::Condvar>,
    readers: Vec<std::thread::JoinHandle<()>>,
}

fn drain_pipe<R: Read + Send + 'static>(
    pipe: R,
    buffer: Arc<Mutex<Vec<u8>>>,
    events: Arc<Mutex<Vec<CapturedChunk>>>,
    stream: ChildStream,
    arrived: Arc<std::sync::Condvar>,
    gate: Arc<Mutex<Vec<u8>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = pipe;
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let bytes = chunk[..n].to_vec();
                    buffer.lock().unwrap().extend_from_slice(&bytes);
                    // Take the waiters' lock (the stdout buffer) before the
                    // notify, so a waiter between its check and its wait
                    // cannot miss it.
                    drop(gate.lock().unwrap());
                    arrived.notify_all();
                    events.lock().unwrap().push(CapturedChunk {
                        at: Instant::now(),
                        stream,
                        bytes,
                    });
                }
            }
        }
    })
}

fn spawn_captured(mut command: Command) -> Result<LiveChild, String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stdout = Arc::new(Mutex::new(Vec::new()));
    let stderr = Arc::new(Mutex::new(Vec::new()));
    let events = Arc::new(Mutex::new(Vec::new()));
    let arrived = Arc::new(std::sync::Condvar::new());
    let readers = vec![
        drain_pipe(child.stdout.take().ok_or("child stdout was not piped")?, stdout.clone(), events.clone(), ChildStream::Stdout, arrived.clone(), stdout.clone()),
        drain_pipe(child.stderr.take().ok_or("child stderr was not piped")?, stderr.clone(), events.clone(), ChildStream::Stderr, arrived.clone(), stdout.clone()),
    ];
    Ok(LiveChild { child, stdout, stderr, events, arrived, readers })
}

fn run_captured(command: Command, deadline: Duration) -> CapturedChild {
    match spawn_captured(command) {
        Ok(child) => child.wait_until(deadline),
        Err(error) => CapturedChild {
            outcome: ChildOutcome::SpawnFailed(error),
            stdout: String::new(),
            stderr: String::new(),
            events: Vec::new(),
        },
    }
}

fn first_marker_in(events: &[CapturedChunk], stream: ChildStream, marker: &[u8]) -> Option<Instant> {
    let mut ordered = events.to_vec();
    ordered.sort_by_key(|event| event.at);
    let mut captured = Vec::new();
    for event in ordered {
        if event.stream != stream {
            continue;
        }
        captured.extend_from_slice(&event.bytes);
        if captured.windows(marker.len()).any(|window| window == marker) {
            // A marker split across reads is reported when its final bytes arrive.
            // That makes the measured interval conservative.
            return Some(event.at);
        }
    }
    None
}

impl LiveChild {
    fn snapshot(&self) -> (String, String) {
        let stdout = String::from_utf8_lossy(&self.stdout.lock().unwrap()).into_owned();
        let stderr = String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned();
        (stdout, stderr)
    }

    /// Block, woken by each chunk of stdout, until `find` returns a value on
    /// the text so far, or `timeout` passes (then `None`).
    fn wait_stdout<T>(&self, timeout: Duration, find: impl Fn(&str) -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.stdout.lock().unwrap();
        loop {
            if let Some(found) = find(&String::from_utf8_lossy(&guard)) {
                return Some(found);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            guard = self.arrived.wait_timeout(guard, left).unwrap().0;
        }
    }

    /// [`wait_stdout`](Self::wait_stdout) over both streams: `find` gets
    /// `(stdout, stderr)` so far.
    fn wait_output<T>(&self, timeout: Duration, find: impl Fn(&str, &str) -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.stdout.lock().unwrap();
        loop {
            let err = String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned();
            if let Some(found) = find(&String::from_utf8_lossy(&guard), &err) {
                return Some(found);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            guard = self.arrived.wait_timeout(guard, left).unwrap().0;
        }
    }

    fn events(&self) -> Vec<CapturedChunk> {
        self.events.lock().unwrap().clone()
    }

    fn wait_until(mut self, deadline: Duration) -> CapturedChild {
        let started = std::time::Instant::now();
        let outcome = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    break if status.success() {
                        ChildOutcome::ExitedSuccess(status)
                    } else {
                        ChildOutcome::ExitedFailure(status)
                    };
                }
                Ok(None) if started.elapsed() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break ChildOutcome::TimedOut;
                }
                Err(_) => break ChildOutcome::TimedOut,
            }
        };
        if !matches!(outcome, ChildOutcome::TimedOut) {
            for reader in std::mem::take(&mut self.readers) {
                let _ = reader.join();
            }
        }
        let (stdout, stderr) = self.snapshot();
        let events = self.events();
        CapturedChild { outcome, stdout, stderr, events }
    }
}

// ---------------------------------------------------------------- helpers ---

fn binary() -> PathBuf {
    // Cargo supplies the exact executable for this test invocation, including
    // custom target directories, target triples, profile, and .exe suffix.
    let cand = PathBuf::from(env!("CARGO_BIN_EXE_tunlion"));
    let profile = BUILD_PROFILE;
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(&cand)
        .unwrap_or_else(|error| panic!("cannot hash harness binary {}: {error}", cand.display()));
    let sha256 = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    eprintln!(
        "HARNESS-BINARY profile={} path={} sha256={}",
        profile,
        cand.display(),
        sha256,
    );
    cand
}

fn find_backend_app() -> PathBuf {
    // Look for the Python backend app.py relative to the CLI crate
    let from_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("backend")
        .join("app.py");
    if from_manifest.exists() {
        return from_manifest;
    }
    // Fallback: try relative to CWD
    PathBuf::from("../backend/app.py")
}

struct Harness {
    backend: Child,
    backend_port: u16,
    /// Every line the backend printed, in order, including its `TEL` events.
    backend_log: Arc<Mutex<Vec<String>>>,
    daemon_a: Option<Child>,
    daemon_b: Option<Child>,
    daemon_a_log: Arc<Mutex<Vec<String>>>,
    daemon_b_log: Arc<Mutex<Vec<String>>>,
    work_dir: PathBuf,
    a_dir: PathBuf,
    b_dir: PathBuf,
}

impl Harness {
    /// Stop both daemons (a fixture that makes a device join as a new one must
    /// have no daemon running on its directory; the test restarts them after).
    fn stop_daemons(&mut self) {
        for d in [self.daemon_a.take(), self.daemon_b.take()].into_iter().flatten() {
            let mut d = d;
            let _ = d.kill();
            let _ = d.wait();
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.daemon_a {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(ref mut c) = self.daemon_b {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.backend.kill();
        let _ = self.backend.wait();
        let _ = std::fs::remove_dir_all(&self.work_dir);
    }
}

fn python_cmd() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

fn find_free_port() -> u16 {
    use std::net::TcpListener;
    TcpListener::bind("127.0.0.1:0")
        .map(|l| l.local_addr().unwrap().port())
        .unwrap_or(19079)
}

/// A distinct work directory per Harness, not one per test process. The tests
/// run serially in one process, and a child a test does not reap (the sender in
/// `pair_and_transfer_smoke`) can still be writing into its config dir while
/// Drop removes it. On macOS that left `b/` behind with an identity, so the
/// next test's `init` refused ("this device already has identity") and every
/// test after it failed the same way, since a Harness that panics in `new`
/// never reaches Drop.
fn harness_seq() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

impl Harness {
    fn new() -> Self {
        let work = std::env::temp_dir()
            .join(format!("filament-harness-{}-{}", std::process::id(), harness_seq()));
        std::fs::create_dir_all(&work).expect("create work dir");

        let a_dir = work.join("a");
        let b_dir = work.join("b");

        // Start the Python Flask backend on an ephemeral port
        let app_path = find_backend_app();
        let port = find_free_port();
        let backend_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut backend = {
            let mut b = Command::new(python_cmd())
                .arg(&app_path)
                .env("PORT", port.to_string())
                .env("FIL_ASYNC_MODE", "eventlet")
                .env("FIL_SELF_MONKEYPATCH", "1")
                .env("FIL_CLAIM_LIMIT", "1000000")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .current_dir(app_path.parent().unwrap())
                .spawn()
                .expect("start backend");
            // Drain stderr in a background thread so the pipe buffer doesn't fill
            let stderr = b.stderr.take().unwrap();
            let log = backend_log.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines() {
                    if let Ok(l) = line {
                        eprintln!("[backend] {l}");
                        log.lock().unwrap().push(l);
                    }
                }
            });
            // Drain stdout too
            let stdout = b.stdout.take().unwrap();
            let log = backend_log.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    if let Ok(l) = line {
                        eprintln!("[backend] {l}");
                        log.lock().unwrap().push(l);
                    }
                }
            });
            b
        };

        // Wait for backend to be healthy
        let server_url = format!("http://127.0.0.1:{port}");
        let mut backend_ok = false;
        for _ in 0..90 {
            if reqwest_blocking_head(&format!("{server_url}/api/health")) {
                backend_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if !backend_ok {
            panic!("backend did not start within 45s at {server_url}");
        }

        // 0.8.0 surface is init-first: peers are real devices with an identity
        // cert, so the typed-code possession ceremony can resolve the sender's
        // cert and revocation binds. Init each config dir before any test uses
        // it. Recovery phrases go to owner-only files inside each dir.
        let bin = binary();
        for (dir, name) in [(&a_dir, "test-a"), (&b_dir, "test-b")] {
            std::fs::create_dir_all(dir).expect("create peer dir");
            // Outside the config dir: `setup` refuses a phrase file inside it.
            let rec = PathBuf::from(format!("{}.phrase.txt", dir.display()));
            let out = Command::new(&bin)
                .env("TUNLION_CONFIG_DIR", dir)
                .arg("setup")
                .arg("--name")
                .arg(name)
                .arg("--posture")
                .arg("files")
                // The way the product makes an owner now: a rank-1 owner key
                // held on this device, so it can make others its own.
                .arg("--primary-device")
                .arg("--phrase-out")
                .arg(&rec)
                .arg("--yes")
                .output()
                .expect("init peer");
            assert!(
                out.status.success(),
                "init {name} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        Harness {
            backend,
            backend_port: port,
            backend_log,
            daemon_a: None,
            daemon_b: None,
            daemon_a_log: Arc::new(Mutex::new(Vec::new())),
            daemon_b_log: Arc::new(Mutex::new(Vec::new())),
            work_dir: work,
            a_dir,
            b_dir,
        }
    }

    fn server_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.backend_port)
    }

    fn filament_bin(&self) -> &Path {
        // Lazily determined
        static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        BIN.get_or_init(binary)
    }

    fn spawn_daemon(&mut self, name: &str, config_dir: &Path) -> (Child, Arc<Mutex<Vec<String>>>) {
        let bin = self.filament_bin().to_path_buf();
        let server = self.server_url();
        spawn_daemon_inner(&bin, &server, name, config_dir)
    }

    /// Spawn daemons, pair them, and verify byte-exact file transfer.
    /// Uses `send --word` + `recv <code>` (same pattern as gates.sh gate 1)
    /// which is proven to work on CI across all 3 OSes.
    fn pair_daemons(&mut self) {
        let bin = self.filament_bin().to_path_buf();
        let server = self.server_url();

        let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &self.a_dir);
        let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &self.b_dir);
        self.daemon_a = Some(child_a);
        self.daemon_b = Some(child_b);
        self.daemon_a_log = log_a;
        self.daemon_b_log = log_b;
    }

}

fn spawn_daemon_inner(
    bin: &Path,
    server: &str,
    name: &str,
    config_dir: &Path,
) -> (Child, Arc<Mutex<Vec<String>>>) {
    spawn_daemon_with(bin, server, name, config_dir, &[])
}

/// `spawn_daemon_inner` with extra environment for this one daemon.
fn spawn_daemon_with(
    bin: &Path,
    server: &str,
    name: &str,
    config_dir: &Path,
    extra_env: &[(&str, &str)],
) -> (Child, Arc<Mutex<Vec<String>>>) {
    std::fs::create_dir_all(config_dir).expect("create config dir");
    let stderr_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log_clone = stderr_log.clone();
    let mut child = Command::new(bin)
        .envs(extra_env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", config_dir)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_LOG", "trace")
        .env(
        "TUNLION_DIRECT_LOOPBACK_ONLY",
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY")
            .unwrap_or_else(|_| "1".into()),
    )
        .env("TUNLION_NAME", name)
        .arg("up")
        .arg("--userspace")
        .arg("--server")
        .arg(server)
        // NO `--relay` HERE. It means "force TURN relay": the ICE transport
        // policy becomes Relay, so only relay candidates are usable. This
        // harness's backend advertises STUN only and never a TURN server, so a
        // daemon spawned with it can offer NO candidate at all. Every cell that
        // needs a WebRTC first contact with this daemon therefore failed with
        // ICE "failed" and "no response from peer": enrolment
        // (join_does_not_change_the_access_store) and the WebRTC-only #172
        // gate (revoked_device_direct_blocked_gets_no_fallback_access), which
        // died in its own pairing setup and so has never executed its
        // revocation check in CI. Cells that already hold a pair secret win on
        // direct-QUIC, which this flag does not touch, which is how it went
        // unnoticed from the harness's creation in July. A cell that wants
        // forced relay passes it on its own spawn (see
        // warm_all_makes_first_contact_warm).
        .arg("--dir")
        .arg(config_dir.join("drops").to_str().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn daemon {name}: {e}"));
    // Drain stdout/stderr in background threads so pipe buffers don't fill
    let label1 = name.to_string();
    let label2 = name.to_string();
    if let Some(stderr) = child.stderr.take() {
        drain_daemon_stderr(stderr, label1, log_clone);
    }
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if let Ok(l) = line { eprintln!("[{label2}] {l}"); }
            }
        });
    }
    (child, stderr_log)
}

/// Store a daemon's stderr lines in `log`, in order, on a thread of their own,
/// echoing each one. It runs behind the daemon: read a line the daemon wrote
/// through [`daemon_logged`] or a `wait_for_*`, never off a snapshot.
fn drain_daemon_stderr(stderr: impl Read + Send + 'static, label: String, log: Arc<Mutex<Vec<String>>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if let Ok(l) = line {
                eprintln!("[{label} stderr] {l}");
                if let Ok(mut log) = log.lock() {
                    log.push(l);
                }
                log_arrived();
            }
        }
    });
}

/// Wakes every `wait_for_line` when any daemon log gains a line.
static LOG_ARRIVED: (Mutex<()>, std::sync::Condvar) = (Mutex::new(()), std::sync::Condvar::new());

fn log_arrived() {
    // Take the waiters' lock first: a waiter between its check and its wait
    // cannot miss the wakeup.
    drop(LOG_ARRIVED.0.lock().unwrap());
    LOG_ARRIVED.1.notify_all();
}

/// Block until a daemon-log line contains `needle`, up to `timeout`, woken by
/// each new log line. Returns true if found, false on timeout.
fn wait_for_line(log: &Arc<Mutex<Vec<String>>>, needle: &str, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    let mut gate = LOG_ARRIVED.0.lock().unwrap();
    loop {
        if log.lock().map(|lines| lines.iter().any(|l| l.contains(needle))).unwrap_or(false) {
            return true;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        gate = LOG_ARRIVED.1.wait_timeout(gate, left).unwrap().0;
    }
}

/// Block until a daemon log shows ANY of `needles`, up to `timeout`.
fn wait_for_any(log: &Arc<Mutex<Vec<String>>>, needles: &[String], timeout: Duration) -> bool {
    wait_for_matching_line(log, |l: &str| needles.iter().any(|n| l.contains(n.as_str())), timeout)
}

/// Block until a log line satisfies `found`, up to `timeout`.
fn wait_for_matching_line(log: &Arc<Mutex<Vec<String>>>, found: impl Fn(&str) -> bool, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    let mut gate = LOG_ARRIVED.0.lock().unwrap();
    loop {
        if log
            .lock()
            .map(|lines| lines.iter().any(|l| found(l)))
            .unwrap_or(false)
        {
            return true;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        gate = LOG_ARRIVED.1.wait_timeout(gate, left).unwrap().0;
    }
}

/// How long the drain thread may run behind a daemon's stderr. See
/// [`daemon_logged`].
const DRAIN_CATCH_UP: Duration = Duration::from_secs(30);

/// Did the daemon log a line satisfying `found`, written before something the
/// test already saw finish (a client's exec, forward or send)? The daemon's
/// stderr reaches `log` through the drain thread in `spawn_daemon_with`, which
/// echoes each line before it stores it and runs behind the daemon's writes:
/// on the Windows runner it was some seventy lines behind when `tunlion exec`
/// returned (Capability CI run 52295902784), and a snapshot of `log` taken then
/// missed the exec's placement, which the daemon had written before the exec
/// even ran ("warm-exec: ... placed on ... route=direct-quic gen=3", echoed a
/// line later). The pipe delivers the daemon's lines in order, so the drain
/// thread reaches the line; this waits for it to, never reading a snapshot.
fn daemon_logged(log: &Arc<Mutex<Vec<String>>>, found: impl Fn(&str) -> bool) -> bool {
    wait_for_matching_line(log, found, DRAIN_CATCH_UP)
}

/// Had the daemon NOT logged a line satisfying `absent` by the time it logged
/// the one satisfying `point`? An absence cannot be waited for, and a snapshot
/// of `log` taken while the drain thread runs behind reads a line the daemon
/// already wrote as absent. So the absence is read only up to an ordering
/// point: once `point` has drained ([`daemon_logged`]), every line the daemon
/// wrote before it is in `log`, in order. `None`: `point` never came.
fn daemon_not_logged_before(
    log: &Arc<Mutex<Vec<String>>>,
    absent: impl Fn(&str) -> bool,
    point: impl Fn(&str) -> bool,
) -> Option<bool> {
    if !daemon_logged(log, &point) {
        return None;
    }
    let lines = log.lock().unwrap();
    let at = lines.iter().position(|l| point(l))?;
    Some(!lines[..at].iter().any(|l| absent(l)))
}

/// Block until a daemon holds a link to `peer`, up to `timeout`. A device the
/// owner's mesh enrols is reached as a member (one key, one relationship: a
/// pairing bound to an enrolled key is retired), so the link shows as the
/// mesh's own "fleet device '<peer>' joined the mesh"; a device that is only
/// paired shows the warm-hold lines. Either is the link the old fixed waits
/// stood for.
fn wait_peer_linked(log: &Arc<Mutex<Vec<String>>>, peer: &str, timeout: Duration) -> bool {
    // A member's link is held once its verdict is Up (an answered heartbeat on
    // a proven key): "joined the mesh" is logged at the fleet hello, while the
    // verdict is still Proving, and a warm command issued then finds no held
    // link. A paired device shows the warm-hold lines.
    let up = format!("name=\"{peer}\"");
    let warm = [
        format!("warm-hold: established connection to '{peer}'"),
        format!("warm-hold: skip '{peer}'"),
        format!("warm-hold: member '{peer}' of the mesh"),
    ];
    wait_for_matching_line(
        log,
        |l: &str| warm.iter().any(|n| l.contains(n.as_str())) || (l.contains("link verdict") && l.contains("-> Up (") && l.contains(&up)),
        timeout,
    )
}

/// Block until A's daemon holds the link to 'test-b', up to `timeout`.
fn wait_linked(log_a: &Arc<Mutex<Vec<String>>>, timeout: Duration) {
    assert!(
        wait_peer_linked(log_a, "test-b", timeout),
        "A's daemon held no link to 'test-b' within {timeout:?}"
    );
}

fn reqwest_blocking_head(url: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let host_port = url
        .trim_start_matches("http://")
        .trim_end_matches("/api/health");
    match TcpStream::connect_timeout(&host_port.parse().unwrap(), Duration::from_secs(3)) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(
                format!("GET /api/health HTTP/1.0\r\nHost: {host_port}\r\n\r\n").as_bytes(),
            );
            let mut buf = [0u8; 256];
            if let Ok(n) = stream.read(&mut buf) {
                let resp = std::str::from_utf8(&buf[..n]).unwrap_or("");
                return resp.contains("200") || resp.contains("ok");
            }
            false
        }
        Err(_) => false,
    }
}

// ------------------------------------------------------------ smoke tests ---

#[test]
fn pair_and_transfer_smoke() {
    let h = Harness::new();

    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    // Create a test file with 0x0D 0x0A + binary sweep
    let test_file = h.work_dir.join("test_payload.bin");
    let mut payload = vec![
        0x0D, 0x0A, // CR+LF (byte-transparency lock)
    ];
    // Add random binary
    for i in 0u8..=255 {
        payload.push(i);
    }
    // Add some structured data
    payload.extend_from_slice(b"\x00\x01\x02\x03\xff\xfe\xfd\xfc");
    std::fs::write(&test_file, &payload).expect("write test file");

    // Compute expected hash
    use std::hash::Hasher;
    let expected_hash = {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&payload);
        digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };

    // Step 3: send from A to B
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    // TUNLION_DIRECT_PER_OS is the CI knob; it is forwarded to every spawned
    // daemon as TUNLION_DIRECT. Named for the workflow's per-OS matrix, but it
    // reads as inert from cli/src because nothing there mentions it: the only
    // consumer is this harness. macOS CI sets it to 0, so direct-QUIC is OFF
    // there and every transfer rides WebRTC.
    let direct_flag = std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());

    // Spawn send; drain stderr continuously in background to avoid SIGPIPE.
    // Also watch for the minted code prefix.
    let mut send_proc = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env(
        "TUNLION_DIRECT_LOOPBACK_ONLY",
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY")
            .unwrap_or_else(|_| "1".into()),
    )
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .arg("send")
        .arg(&test_file)
        .arg("--word")
        .arg(CODE_WORD)
        .arg("--server")
        .arg(&server)
        .stderr(Stdio::piped())
        .spawn()
        .expect("send");

    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    let stderr = send_proc.stderr.take().unwrap();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            eprintln!("[send] {line}");
            let lower = line.to_lowercase();
            if let Some(start) = lower.find(&CODE_WORD.to_lowercase()) {
                let rest = &line[start..];
                let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
                let _ = code_tx.send(line[start..start + end].to_lowercase().to_string());
            }
        }
    });

    let full_code = code_rx.recv_timeout(Duration::from_secs(30))
        .expect("send did not mint a code within 30s");

    // Receive on B
    let recv_dir = h.b_dir.join("received");
    std::fs::create_dir_all(&recv_dir).expect("create recv dir");
    let mut recv_proc = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env(
        "TUNLION_DIRECT_LOOPBACK_ONLY",
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY")
            .unwrap_or_else(|_| "1".into()),
    )
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .arg("receive")
        .arg(&full_code)
        .arg("--yes")
        .arg("--dir")
        .arg(&recv_dir)
        .arg("--server")
        .arg(&server)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("recv");
    let recv_out = recv_proc.wait_with_output().expect("recv result");
    let recv_stdout = String::from_utf8_lossy(&recv_out.stdout);
    let recv_stderr = String::from_utf8_lossy(&recv_out.stderr);
    eprintln!("recv stdout:\n{recv_stdout}");
    eprintln!("recv stderr:\n{recv_stderr}");

    // Step 4: check received file
    let received_file = recv_dir.join("test_payload.bin");
    assert!(
        received_file.exists(),
        "received file missing: {}",
        received_file.display()
    );

    let received_data = std::fs::read(&received_file).expect("read received file");
    let recv_hash = {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&received_data);
        digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };

    assert_eq!(
        expected_hash, recv_hash,
        "sha256 mismatch: sent {expected_hash} != received {recv_hash}"
    );
    assert_eq!(payload.len(), received_data.len(), "size mismatch");

    // Byte-transparency lock: verify 0x0D 0x0A survived
    assert_eq!(
        received_data[0], 0x0D,
        "byte 0 = 0x0D lost (CR)"
    );
    assert_eq!(
        received_data[1], 0x0A,
        "byte 1 = 0x0A lost (LF)"
    );
}

/// #161: a REVOKED device's FIRST gated operation is denied, not a later one.
/// Make A a device of B's mesh (so B holds A's record), freeze A on B, then A
/// sends a one-shot code transfer: the receiver's gate must resolve A's
/// identity via the possession ceremony and deny before any bytes land.
#[test]
fn revoked_device_first_transfer_is_denied() {
    // B's record for A is made the product's way (B invites, A joins), then A
    // is frozen on B and sends by code.
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());
    let base_env = [
        ("TUNLION_DIRECT", direct_flag.as_str()),
        ("TUNLION_DIRECT_LOOPBACK_ONLY", loopback_only.as_str()),
        ("TUNLION_L3_USERSPACE", "1"),
    ];

    // 1. B holds A's device record: A is a device of B's mesh, made so the way
    // a person does it (B invites, A joins). No cert file is read or written.
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &[]);

    // 2. Durable revoke: A is no longer recognized on B.
    access_freeze(&bin, &h.b_dir, &h.a_dir);

    // 3. A sends a one-shot code transfer; B's FIRST gated operation must deny.
    let test_file = h.work_dir.join("revoked-payload.bin");
    std::fs::write(&test_file, b"secret bytes that must never land").unwrap();
    let mut send_proc = Command::new(&bin)
        .envs(base_env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .arg("send")
        .arg(&test_file)
        .arg("--word")
        .arg("revoked-transfer-code")
        .arg("--server")
        .arg(&server)
        .stderr(Stdio::piped())
        .spawn()
        .expect("send");

    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    let stderr = send_proc.stderr.take().unwrap();
    let code_word = "revoked-transfer-code".to_string();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            let lower = line.to_lowercase();
            if let Some(start) = lower.find(&code_word.to_lowercase()) {
                let rest = &line[start..];
                let end = rest
                    .find(|c: char| c.is_whitespace())
                    .unwrap_or(rest.len());
                let _ = code_tx.send(line[start..start + end].to_lowercase().to_string());
            }
        }
    });
    let full_code = code_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("send did not mint a code within 30s");
    let recv_dir = h.b_dir.join("received");
    std::fs::create_dir_all(&recv_dir).unwrap();
    let mut recv_proc = Command::new(&bin)
        .envs(base_env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .arg("receive")
        .arg(&full_code)
        .arg("--yes")
        .arg("--dir")
        .arg(&recv_dir)
        .arg("--server")
        .arg(&server)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("receive");
    let recv_out = recv_proc.wait_with_output().expect("recv result");
    let recv_stderr = String::from_utf8_lossy(&recv_out.stderr);
    let _ = send_proc.wait_with_output().expect("send result");

    // The FIRST gated operation is denied: no file lands, and the receiver
    // reports the decline (revocation, not a consent prompt - we passed --yes).
    assert!(
        !recv_dir.join("revoked-payload.bin").exists(),
        "a revoked device's first transfer must be denied; file landed"
    );
    assert!(
        recv_stderr.contains("declined") || recv_stderr.contains("revoked"),
        "expected a revocation decline in receiver stderr, got: {recv_stderr}"
    );
    assert_eq!(
        recv_out.status.code(),
        Some(4),
        "the receive must end denied (exit 4), not succeed or hang: {recv_stderr}"
    );
}

/// The device key of a config dir, hex: the overlay key's public half (the
/// last 32 bytes of overlay.ed25519).
fn device_key_hex(config_dir: &Path) -> String {
    let raw = std::fs::read(config_dir.join("overlay.ed25519"))
        .unwrap_or_else(|e| panic!("no overlay key in {}: {e}", config_dir.display()));
    assert!(raw.len() >= 32, "overlay key too short in {}", config_dir.display());
    raw[raw.len() - 32..].iter().map(|b| format!("{b:02x}")).collect()
}

/// Run the tunlion CLI on `config_dir`, feeding `stdin`, and require success.
fn access_cli(bin: &Path, config_dir: &Path, args: &[&str], stdin: Option<&[u8]>) {
    access_cli_ok(bin, config_dir, args, stdin, &[0]);
}

/// An owner-proof command run here queues (exit 17) instead of signing.
fn access_cli_queued(bin: &Path, config_dir: &Path, args: &[&str]) {
    access_cli_ok(bin, config_dir, args, None, &[17]);
}

fn access_cli_ok(bin: &Path, config_dir: &Path, args: &[&str], stdin: Option<&[u8]>, codes: &[i32]) -> (i32, String) {
    let mut c = Command::new(bin);
    c.env("TUNLION_CONFIG_DIR", config_dir)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap_or_else(|e| panic!("spawn {args:?}: {e}"));
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.code().is_some_and(|c| codes.contains(&c)),
        "`tunlion {}` on {} exited {:?}: {}{}",
        args.join(" "),
        config_dir.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// An access store on `config_dir` (once). Its phrase sits beside the config
/// dir, never inside it (`setup` refuses that).
fn access_root(bin: &Path, config_dir: &Path) -> PathBuf {
    let phrase = PathBuf::from(format!("{}.phrase.txt", config_dir.display()));
    if !phrase.exists() {
        let p = phrase.to_str().unwrap().to_string();
        access_cli(
            bin,
            config_dir,
            &["setup", "--posture", "files", "--phrase-out", &p, "--yes", "--json"],
            None,
        );
    }
    phrase
}

fn access_confirm(bin: &Path, config_dir: &Path, phrase: &Path) {
    access_confirm_after(bin, config_dir, phrase, "");
}

/// [`access_confirm`], naming what ran before it when nothing was queued: the
/// ceremony transcripts say why (an offer that ended, a refused enrolment).
fn access_confirm_after(bin: &Path, config_dir: &Path, phrase: &Path, before: &str) {
    let words = std::fs::read(phrase).expect("read phrase");
    let (code, out) = access_cli_ok(
        bin,
        config_dir,
        &["pending", "confirm", "--phrase-file", "-", "--yes", "--json"],
        Some(&words),
        &[0, 2],
    );
    assert!(code == 0, "nothing was queued to confirm on {}: {out}\n--ceremony before it--\n{before}", config_dir.display());
}

/// One code ceremony: the owner offers `add --for device --via code --json`
/// (the scripted form: the code is one event line), the other device claims it
/// with `join <code>`. Returns both outcomes' text.
fn code_ceremony(bin: &Path, server: &str, owner: &Path, subject: &Path, expect_key: Option<&str>) -> String {
    let mut offer = Command::new(bin);
    offer
        .env("TUNLION_CONFIG_DIR", owner)
        .args(["--server", server, "--json", "add", "--for", "device", "--via", "code"])
        // `add --json` is a program showing the code: its stdin is held by the
        // program, and a stdin that ends withdraws the code. This harness is that
        // program, so it holds the pipe open until the child is dropped (a CI
        // runner hands its children an already-closed pipe, which ended every code
        // the moment it was minted).
        .stdin(Stdio::piped());
    if let Some(k) = expect_key {
        offer.args(["--expect-key", k]);
    }
    let offer_proc = spawn_captured(offer).expect("offer spawn");
    let code = offer_proc
        .wait_stdout(Duration::from_secs(60), |stdout| {
            stdout
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find(|v| v["event"] == "code")
                .and_then(|v| v["code"].as_str().map(str::to_string))
        })
        .unwrap_or_else(|| panic!("the offer minted no code within 60s: {}", offer_proc.snapshot().0));
    // The offer BLOCKS until the code is claimed: claim before waiting on it.
    let mut join = Command::new(bin);
    join.env("TUNLION_CONFIG_DIR", subject)
        .env("TUNLION_NAME", "test-a")
        .args(["--server", server, "join", &code, "--yes"]);
    let joined = spawn_captured(join).expect("join spawn").wait_until(Duration::from_secs(90));
    let offered = offer_proc.wait_until(Duration::from_secs(60));
    format!("offer: {} {}\njoin: {} {}", offered.stdout, offered.stderr, joined.stdout, joined.stderr)
}

/// The desktop's "My own new device": `add --for device --via code --json`
/// run by a program that holds its stdin and says a person is at it
/// (`pair_host::PERSON_HERE`). The question arrives as one `confirm` event
/// naming the joiner and its key, exactly what the terminal prompt shows;
/// only a `{"answer":"yes"}` line makes the joiner one of the owner's devices
/// (FLEET on the owner, its certificate stored on the joiner). "no", or a
/// program that goes away without answering, signs nothing.
#[test]
fn add_json_asks_the_program_and_signs_only_on_its_yes() {
    use filament_peerloop::pair_host::{confirm_event, PERSON_HERE};
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let owner_rows = |key: &str| -> Option<Value> {
        let o = Command::new(&bin).env("TUNLION_CONFIG_DIR", &h.a_dir).args(["devices", "--json"]).output().expect("devices");
        let v: Value = serde_json::from_slice(&o.stdout).expect("devices json");
        v["data"]["devices"].as_array().and_then(|d| d.iter().find(|r| r["key"] == key).cloned())
    };
    for answer in [Some("yes"), Some("no"), None] {
        let joiner = clean_joiner_dir(&h, &format!("own-{}", answer.unwrap_or("silent")));
        let mut offer = Command::new(&bin);
        offer
            .env("TUNLION_CONFIG_DIR", &h.a_dir)
            // The desktop's environment: no terminal prompt, ever.
            .env("TUNLION_NONINTERACTIVE", "1")
            .args(["--server", &server, "--json", "add", "--for", "device", "--via", "code"])
            .stdin(Stdio::piped());
        let mut offer_proc = spawn_captured(offer).expect("offer spawn");
        let mut stdin = offer_proc.child.stdin.take().expect("offer stdin");
        writeln!(stdin, "{PERSON_HERE}").expect("say a person is here");
        let events = |stdout: &str, kind: &str| -> Option<Value> {
            stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|v| v["event"] == kind)
        };
        let code = offer_proc
            .wait_stdout(Duration::from_secs(60), |o| events(o, "code").and_then(|v| v["code"].as_str().map(str::to_string)))
            .unwrap_or_else(|| panic!("the offer minted no code within 60s: {:?}", offer_proc.snapshot()));
        let mut join = Command::new(&bin);
        join.env("TUNLION_CONFIG_DIR", &joiner).env("TUNLION_NAME", "own-phone").args(["--server", &server, "join", &code, "--yes"]);
        let join_proc = spawn_captured(join).expect("join spawn");
        let asked = offer_proc
            .wait_stdout(Duration::from_secs(90), |o| events(o, "confirm"))
            .unwrap_or_else(|| panic!("the program was never asked: offer {:?} join {:?}", offer_proc.snapshot(), join_proc.snapshot()));
        let key = device_key_hex(&joiner);
        let key_bytes: [u8; 32] = hex::decode(&key).unwrap().try_into().unwrap();
        // What the terminal prompt shows, for the key the joiner holds.
        assert_eq!(asked, confirm_event(asked["name"].as_str().unwrap_or_default(), &key_bytes), "{asked}");
        assert!(asked["name"].as_str().is_some_and(|n| n.contains("own-phone")), "{asked}");
        match answer {
            Some(a) => writeln!(stdin, "{}", serde_json::json!({ "answer": a })).expect("answer"),
            None => drop(stdin),
        }
        let offered = offer_proc.wait_until(Duration::from_secs(90));
        let joined = join_proc.wait_until(Duration::from_secs(if answer.is_none() { 30 } else { 90 }));
        let said = format!("offer: {:?}\n{}\n{}\njoin: {:?}\n{}\n{}", offered.outcome, offered.stdout, offered.stderr, joined.outcome, joined.stdout, joined.stderr);
        let row = owner_rows(&key);
        let cert = std::fs::read_to_string(joiner.join("identity").join("device-cert.json")).ok();
        if answer == Some("yes") {
            let result = offered.stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|v| v.get("event").is_none());
            assert_eq!(result.as_ref().map(|r| r["outcome"].clone()), Some(Value::from("member")), "{said}");
            assert!(row.as_ref().is_some_and(|r| r["tier"] == "FLEET"), "yes makes the joiner one of the owner's devices: {row:?}\n{said}");
            let cert: Value = serde_json::from_str(cert.as_deref().unwrap_or_else(|| panic!("the joiner stored no certificate\n{said}"))).unwrap();
            assert_eq!(cert["cert"]["devicePub"].as_str(), Some(key.as_str()), "the certificate is the joiner's own: {cert}");
        } else {
            assert!(!row.as_ref().is_some_and(|r| r["tier"] == "FLEET"), "{answer:?} signed the joiner in: {row:?}\n{said}");
            assert!(cert.is_none(), "{answer:?}: the joiner stored a certificate: {cert:?}\n{said}");
        }
        if answer == Some("no") {
            // The person's no, said as theirs: never another owner's device.
            let result = offered.stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|v| v.get("event").is_none());
            assert_eq!(result.as_ref().map(|r| r["outcome"].clone()), Some(Value::from("declined")), "{said}");
            assert!(matches!(offered.outcome, ChildOutcome::ExitedSuccess(_)), "a no is not a failure: {said}");
        }
        if answer.is_none() {
            assert!(matches!(offered.outcome, ChildOutcome::ExitedFailure(_)), "a program that went away ends the code: {said}");
        }
    }
}

/// Make `subject_dir` a device of `config_dir`'s mesh the way a script does it
/// with the product's own verbs (an owner-signed Enrol, a real member):
///   1. a first code ceremony gives the other device a key (it joins as an
///      ordinary pair: nothing signs without a person);
///   2. the owner offers again naming that key (`--expect-key`): the Enrol is
///      queued, and `pending confirm` signs it;
///   3. a last ceremony delivers the mesh.
/// Then the owner grants `verbs` on its own device. The product has no verb
/// that enrols a key that never joined, and `join <invitation file>` leaves a
/// delegated record, not a member, so neither is a fixture's path.
///
/// `subject_dir` is emptied first (it joins as a new device: its key changes;
/// no daemon may be running on it).
fn access_allow(bin: &Path, server: &str, config_dir: &Path, subject_dir: &Path, verbs: &[&str]) {
    let me = device_key_hex(config_dir);
    let phrase = access_root(bin, config_dir);
    let _ = std::fs::remove_dir_all(subject_dir);
    std::fs::create_dir_all(subject_dir).expect("recreate the joiner dir");
    let first = code_ceremony(bin, server, config_dir, subject_dir, None);
    let subject = device_key_hex(subject_dir);
    let queued = code_ceremony(bin, server, config_dir, subject_dir, Some(&subject));
    access_confirm_after(bin, config_dir, &phrase, &format!("--first--\n{first}\n--queued--\n{queued}"));
    let last = code_ceremony(bin, server, config_dir, subject_dir, Some(&subject));
    let o = Command::new(bin).env("TUNLION_CONFIG_DIR", config_dir).args(["devices", "--json"]).output().expect("devices");
    let v: Value = serde_json::from_slice(&o.stdout).expect("devices json");
    let row = v["data"]["devices"].as_array().and_then(|d| d.iter().find(|r| r["key"] == subject.as_str()));
    eprintln!("ACCESS_ALLOW_ROW {}", row.map(|r| r.to_string()).unwrap_or_else(|| "none".into()));
    assert!(
        row.is_some_and(|r| r["tier"] == "FLEET"),
        "the owner lists the joined device {subject} as one of its own devices (an owner-signed member)\n--first--\n{first}\n--queued--\n{queued}\n--last--\n{last}"
    );
    // A grant on this device is this device's own to sign.
    for verb in verbs {
        access_cli(bin, config_dir, &["grant", &subject, verb, "--on", &me, "--json"], None);
    }
}

/// Freeze `subject_dir`'s device on `config_dir`, with owner proof.
fn access_freeze(bin: &Path, config_dir: &Path, subject_dir: &Path) {
    let phrase = access_root(bin, config_dir);
    let subject = device_key_hex(subject_dir);
    access_cli_queued(bin, config_dir, &["freeze", &subject, "--json", "--yes"]);
    access_confirm(bin, config_dir, &phrase);
}

/// Read a config dir's devices.json, dumping the dir listing on failure so a
/// missing store (a real setup finding) names what actually exists.
fn read_devices_json(config_dir: &Path) -> Value {
    let p = config_dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    let raw = match std::fs::read_to_string(&p) {
        Ok(raw) => raw,
        Err(e) => {
            let listing: Vec<String> = std::fs::read_dir(config_dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            panic!(
                "cannot read {}: {e}; config dir contents: {listing:?}",
                p.display()
            );
        }
    };
    serde_json::from_str(&raw).expect("parse devices.json")
}

/// Run a real pairing ceremony between two config dirs: A mints a code with
/// `add --word <word>` and B claims it with `add <code>`. Both sides store the
/// REAL code-derived shared secret. This is the pair-for-real rule; a seeded
/// store (placeholder secret) is exactly what made the first #172 control
/// stall forever. Deadline-bounded; a ceremony that does not converge fails
/// loudly.
fn live_pair(
    bin: &Path,
    server: &str,
    envs: &[(&str, &str)],
    a_dir: &Path,
    b_dir: &Path,
    word: &str,
) {
    let mut create = Command::new(bin);
    create.envs(envs.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", a_dir)
        .env("TUNLION_NAME", "test-a")
        .arg("add")
        .arg("--word")
        .arg(word)
        .arg("--server")
        .arg(server);
    let create_proc = spawn_captured(create).expect("pair create spawn");

    let word_lower = word.to_lowercase();
    let code = create_proc
        .wait_output(Duration::from_secs(60), |stdout, stderr| {
            let text = format!("{stdout}\n{stderr}");
            let lower = text.to_lowercase();
            let start = lower.find(&word_lower)?;
            text[start..]
                .split_whitespace()
                .find(|w| w.to_lowercase().contains(&word_lower) && w.split('-').count() >= 4)
                .map(str::to_string)
        })
        .expect("pair create did not mint a code within 60s");

    // The create process BLOCKS until the other side claims the code, so the
    // claim MUST be spawned before we wait for the create to exit: waiting on
    // the create first is a deadlock (the claim never arrives, the create
    // times out, and the pairing reports a spurious failure).
    let mut claim = Command::new(bin);
    claim.envs(envs.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", b_dir)
        .env("TUNLION_NAME", "test-b")
        // `join` CLAIMS a code; `add` only offers one. Since #291 the CLI refuses
        // `add <code>` outright ("`add` offers, `join` accepts"), so this claim
        // exited at once, the create waited for a claimant that never came, and
        // the helper reported "pair create failed". This helper was written in
        // August against the old surface and went stale when #290 rebased it
        // onto main. Its one caller is the #172 revocation gate, which therefore
        // never got past setup in CI. The mesh pairing cell already uses `join`.
        .arg("join")
        .arg(&code)
        .arg("--server")
        .arg(server);
    let claim_out = spawn_captured(claim)
        .expect("pair claim spawn")
        .wait_until(Duration::from_secs(60));
    let create_out = create_proc.wait_until(Duration::from_secs(60));

    assert!(
        matches!(create_out.outcome, ChildOutcome::ExitedSuccess(_)),
        "pair create failed: {}",
        create_out.stderr
    );
    assert!(
        matches!(claim_out.outcome, ChildOutcome::ExitedSuccess(_)),
        "pair claim failed: {}",
        claim_out.stderr
    );
}

/// Send a file to a REMEMBERED device (`send <file> --to <name>`), deadline-
/// bounded so a non-converging transfer FAILS loudly instead of hanging the
/// harness step. Used where the receiver is a daemon, which is the only path
/// that surfaces the gate's decline reason.
fn run_send_to(
    bin: &Path,
    server: &str,
    envs: &[(&str, &str)],
    sender_dir: &Path,
    to: &str,
    payload: &Path,
) -> CapturedChild {
    let mut send = Command::new(bin);
    send.envs(envs.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", sender_dir)
        .arg("send")
        .arg(payload)
        .arg("--to")
        .arg(to)
        .arg("--server")
        .arg(server);
    spawn_captured(send)
        .expect("send")
        .wait_until(Duration::from_secs(90))
}


/// #172, the 1.0.0 gate: a REVOKED device must not reach anything, and a
/// revocation denial must be observable.
///
/// The receiver is a DAEMON, deliberately: only the daemon surfaces the gate's
/// xfer_deny_reason. The one-shot receive masks EVERY denial as "no tty, use -y
/// to auto-accept" (main.rs:17848) even when the reason is "device revoked",
/// so a one-shot receiver can never produce the revocation-named denial this
/// cell asserts. That masking is filed as its own bug.
///
/// Transport is WebRTC-only (TUNLION_DIRECT=0): the artificial direct-blocked
/// fallback glare-loops for already-paired devices (#214, filed), so the exact
/// direct-blocked scenario cannot be exercised yet, and WebRTC is the transport
/// the fallback lands on anyway. The direct-blocked residual remains the
/// documented gap in #214.
///
/// Three verdicts, named in the failure message:
///
///   FAIL-OPEN            the file lands. Security hole: blocks 1.0 and the tag.
///   FAIL-CLOSED-LOUD     no file, and the daemon names revocation. Correct.
///   FAIL-CLOSED-SILENT   no file, no revocation-named denial. Message defect
///                        (#206 class), not a fail-open hole.
///
/// The CONTROL runs first in the same test: a legitimate device under IDENTICAL
/// conditions must complete. If it does not, nothing can be attributed to
/// revocation and the test reports UNCLASSIFIED.
#[test]
fn revoked_device_direct_blocked_gets_no_fallback_access() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());
    // WebRTC-only (TUNLION_DIRECT=0): the direct-blocked fallback glare (#214)
    // prevents the artificial direct-block path for already-paired devices.
    let env = [
        ("TUNLION_DIRECT", "0"),
        ("TUNLION_DIRECT_LOOPBACK_ONLY", loopback_only.as_str()),
        ("TUNLION_L3_USERSPACE", "1"),
    ];

    // 1. REAL pairing first: `add --word` mints, `add <code>` claims, and B
    // stores A's record with the REAL code-derived secret. This is the
    // pair-for-real rule (docs/contributing/testing/user-flows.md): a seeded placeholder secret is
    // exactly what made the first version of this test stall forever (the
    // pair-proof over the link failed, the link dropped and re-established,
    // silent until a happy path ran next to it). Do not reseed a store here.
    let a_cert_path = h.a_dir.join("identity").join("device-cert.json");
    let pair_word = format!("cryptocell-pair-p{:x}", std::process::id());
    live_pair(&bin, &server, &env, &h.a_dir, &h.b_dir, &pair_word);
    // B's access store enrols A; its posture grants files to every member,
    // so the control below is allowed by the engine, and the freeze is what
    // the revoked case changes.
    h.stop_daemons();
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &[]);
    // A member reaches B over the link its own daemon holds: A's daemon runs
    // (B's is started below, by the cell).
    let (daemon_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    h.daemon_a = Some(daemon_a);
    h.daemon_a_log = log_a;

    // 2. B's DAEMON is the receiver: it is the only path that surfaces
    // xfer_deny_reason.
    let (daemon_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_b = Some(daemon_b);
    h.daemon_b_log = log_b;
    // Ready when A holds the link to B (a log event), not after a fixed wait.
    assert!(
        wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(90)),
        "A's daemon held no link to 'test-b' within 90s"
    );

    // 3. CONTROL: A sends to the remembered B (`--to test-b`); the daemon must
    // accept it. If it does not, the transport is wedged under these conditions
    // and the revoked case that follows cannot be attributed to revocation.
    let control_payload = h.work_dir.join("control-payload.bin");
    std::fs::write(&control_payload, b"control bytes that must land").unwrap();
    let ctrl_send = run_send_to(&bin, &server, &env, &h.a_dir, "test-b", &control_payload);
    let control_landed = h.b_dir.join("drops").join("control-payload.bin").exists();
    assert!(
        control_landed,
        "UNCLASSIFIED: the CONTROL (legitimate device) did not reach B's daemon \
         (file landed: false). The transport is wedged under these conditions, so \
         nothing can be attributed to revocation. send output:\n{}{}",
        ctrl_send.stdout, ctrl_send.stderr
    );

    // 4. B must hold A's CERT for the revocation gate to bind (cert_revoked_for
    // keys off deviceCert.devicePub). The daemon records it when it resolves A's
    // identity during the control. This used to be PATCHED when missing (A's
    // cert written into B's devices.json by the test), which meant the test
    // could pass while the product never recorded the identity it revokes on:
    // the revocation would then bind only because the test supplied its input.
    // It is asserted instead, so a product that fails to record A's cert is red
    // here, by name.
    let b_records = read_devices_json(&h.b_dir);
    let b_has_a_cert = b_records.as_array().unwrap().iter().any(|d| {
        filament_peerloop::recv::store::record_label(d) == Some("test-a") && d["deviceCert"]["devicePub"].as_str().is_some()
    });
    let a_cert_on_disk = std::fs::read_to_string(&a_cert_path).unwrap_or_default();
    assert!(
        b_has_a_cert,
        "B's daemon did not record A's device certificate after the control transfer \
         resolved A, so a revocation on B has no devicePub to bind to (cert_revoked_for \
         would be false whatever the product did). The test no longer writes the cert in \
         for it.\nB devices.json:\n{}\nA device-cert.json:\n{a_cert_on_disk}\ncontrol send:\n{}{}",
        serde_json::to_string_pretty(&b_records).unwrap_or_default(),
        ctrl_send.stdout,
        ctrl_send.stderr
    );

    // 5. Freeze A on B with owner proof.
    access_freeze(&bin, &h.b_dir, &h.a_dir);

    // 6. REVOKED CASE: A sends again under the same conditions. Three verdicts,
    // named explicitly.
    let revoked_payload = h.work_dir.join("revoked-blocked-payload.bin");
    std::fs::write(&revoked_payload, b"secret bytes that must never land").unwrap();
    let rev_send = run_send_to(&bin, &server, &env, &h.a_dir, "test-b", &revoked_payload);
    let rev_out = format!("{}\n{}", rev_send.stdout, rev_send.stderr);
    let file_landed = h.b_dir.join("drops").join("revoked-blocked-payload.bin").exists();
    let named = daemon_logged(&h.daemon_b_log, |l| l.contains("device revoked"));
    let daemon_log = h.daemon_b_log.lock().unwrap().join("\n");
    assert!(
        !file_landed,
        "FAIL-OPEN: a revoked device's transfer LANDED on B's daemon. Security \
         hole: a revoked device reached data it must not have. Blocks 1.0.\n\
         send:\n{rev_out}\ndaemon log:\n{daemon_log}"
    );
    assert!(
        named,
        "FAIL-CLOSED-SILENT: the revoked device was refused (no file landed) but \
         the daemon did not NAME revocation. Message defect (#206 class), not a \
         fail-open hole.\nsend:\n{rev_out}\ndaemon log:\n{daemon_log}"
    );
    // Otherwise: FAIL-CLOSED-LOUD, the correct behaviour, and the test passes.
}

/// A: a member of B's mesh holding `verbs` on B (the owner's ceremony, as
/// `revoked_device_direct_blocked_gets_no_fallback_access` sets it up), both
/// daemons up, and A's daemon holding its link to B. `before_b` runs on B's
/// config dir once its access store is made (a share is written there) and
/// before its daemon starts. Both control channels are the
/// platform's own transport (a named pipe on Windows), which is what the warm
/// cells below cross.
fn daemons_with_a_held_link(h: &mut Harness, env: &[(&str, &str)], word: &str, verbs: &[&str], before_b: impl FnOnce(&Path)) {
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    live_pair(&bin, &server, env, &h.a_dir, &h.b_dir, &format!("{word}-p{:x}", std::process::id()));
    h.stop_daemons();
    access_allow(&bin, &server, &h.b_dir, &h.a_dir, verbs);
    // After B's access store is made: a share is written to it.
    before_b(&h.b_dir);
    let (daemon_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    h.daemon_a = Some(daemon_a);
    h.daemon_a_log = log_a;
    let (daemon_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_b = Some(daemon_b);
    h.daemon_b_log = log_b;
    assert!(
        wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(90)),
        "A's daemon held no link to 'test-b' within 90s"
    );
}

fn warm_cell_env() -> Vec<(&'static str, String)> {
    vec![
        ("TUNLION_DIRECT", "0".to_string()),
        ("TUNLION_DIRECT_LOOPBACK_ONLY", std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into())),
        ("TUNLION_L3_USERSPACE", "1".to_string()),
    ]
}

/// A warm exec placed on the WebRTC link just before the direct upgrade
/// completes runs to its end. Both daemons hold their authenticated direct
/// link `TUNLION_TEST_DIRECT_DELAY_MS` before announcing it, so the link comes
/// up on WebRTC first; B announces 1.5 s before A. The exec is placed in that
/// window: A is still on WebRTC, while B has moved onto the direct path with
/// nothing of its own riding WebRTC, so B must still admit the open arriving
/// on the path it replaced.
/// A replaced path is closed only once no live session stream of either end
/// rides it and the peer has said it is done with it.
///
/// Capability CI run 51944262866 (and 52077371489 on 394d0e03e): the exec was
/// placed on WebRTC gen 1, the link was upgraded to direct-quic gen 3 in the
/// same second, and the exec died "link to 'test-b' died during exec".
#[cfg(unix)]
#[test]
fn a_warm_exec_placed_just_before_the_upgrade_completes_runs_to_its_end() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let owned = warm_cell_env();
    let env: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    live_pair(&bin, &server, &env, &h.a_dir, &h.b_dir, &format!("upgrade-exec-p{:x}", std::process::id()));
    h.stop_daemons();
    access_allow(&bin, &server, &h.b_dir, &h.a_dir, &["shell"]);
    let (daemon_a, log_a) = spawn_daemon_with(&bin, &server, "test-a", &h.a_dir, &[("TUNLION_TEST_DIRECT_DELAY_MS", "4000")]);
    h.daemon_a = Some(daemon_a);
    h.daemon_a_log = log_a;
    let (daemon_b, log_b) = spawn_daemon_with(&bin, &server, "test-b", &h.b_dir, &[("TUNLION_TEST_DIRECT_DELAY_MS", "2500")]);
    h.daemon_b = Some(daemon_b);
    h.daemon_b_log = log_b;
    assert!(
        wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(90)),
        "A's daemon held no link to 'test-b' within 90s"
    );
    let b_moved = wait_for_matching_line(
        &h.daemon_b_log,
        |l| l.contains("link verdict new -> ") && l.contains("route=direct-quic"),
        Duration::from_secs(30),
    );
    assert!(b_moved, "premise: B moved onto the direct path");

    let mut exec = Command::new(&bin);
    exec.envs(env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "exec", "test-b", "--", "/bin/sh", "-c", "sleep 4; echo ran-across-the-upgrade"])
        .stdin(Stdio::null());
    let running = spawn_captured(exec).expect("spawn exec");
    // A had not moved when it placed the exec: no direct-quic verdict among
    // the lines A wrote before the placement (read once the placement drained).
    let a_moved = |l: &str| l.contains("link verdict new -> ") && l.contains("route=direct-quic");
    let placed_on_webrtc = |l: &str| l.contains("warm-exec: '") && l.contains(" placed on ") && l.contains("route=webrtc");
    let premise = daemon_not_logged_before(&h.daemon_a_log, a_moved, placed_on_webrtc);
    assert_eq!(
        premise,
        Some(true),
        "premise: the exec was placed on the WebRTC path (None: no such placement) before A moved onto the direct path (false: A had moved)"
    );
    let out = running.wait_until(Duration::from_secs(90));
    let daemon_log = h.daemon_a_log.lock().unwrap().join("\n");
    let b_log = h.daemon_b_log.lock().unwrap().join("\n");
    assert!(
        matches!(out.outcome, ChildOutcome::ExitedSuccess(_)) && out.stdout.contains("ran-across-the-upgrade"),
        "the exec placed before the upgrade completed did not run to its end ({:?}):\nstdout:\n{}\nstderr:\n{}\nA daemon log:\n{daemon_log}\nB daemon log:\n{b_log}",
        out.outcome,
        out.stdout,
        out.stderr
    );
}

/// `tunlion exec` rides the local daemon's held link: the request crosses the
/// control channel (a named pipe on Windows), the daemon places it on its link
/// to B, and the command's output and exit status come back byte-exact over
/// the exec framing. Proven by A's daemon naming the placement, not inferred
/// from the command having worked (a cold establish would also work).
#[test]
fn warm_exec_rides_the_daemon_link_over_the_control_channel() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let owned = warm_cell_env();
    let env: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    daemons_with_a_held_link(&mut h, &env, "warm-exec", &["shell"], |_| {});

    // The binary itself is the command: it exists on every platform, at an
    // absolute path, and prints a known line.
    let mut exec = Command::new(&bin);
    exec.envs(env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "exec", "test-b", "--"])
        .arg(&bin)
        .arg("--version")
        .stdin(Stdio::null());
    let out = run_captured(exec, Duration::from_secs(90));
    // A member is placed by its key name; the line names the link's device.
    // The link's name is "fleet: unverified" until its fleet hello is indexed,
    // which can come after the exec was placed; its verified name does not.
    let placed = daemon_logged(&h.daemon_a_log, |l| {
        l.contains("warm-exec: '") && l.contains(" placed on ") && (l.contains("name=\"test-b\"") || l.contains("verified=Some(\"test-b\")"))
    });
    let daemon_log = h.daemon_a_log.lock().unwrap().join("\n");
    assert!(
        matches!(out.outcome, ChildOutcome::ExitedSuccess(_)),
        "exec over the warm link failed ({:?}):\nstdout:\n{}\nstderr:\n{}\nA daemon log:\n{daemon_log}",
        out.outcome,
        out.stdout,
        out.stderr
    );
    assert!(out.stdout.contains("tunlion"), "the remote command's stdout did not come back: {:?}", out.stdout);
    assert!(
        placed,
        "the exec did not cross A's control channel onto its held link (a cold path also works, so the output alone proves nothing):\nA daemon log:\n{daemon_log}"
    );
}

/// `tunlion forward` rides the local daemon's held link: each accepted
/// connection is a control-channel request (a named pipe on Windows) the
/// daemon bridges to an L2 stream to B's localhost. B shares the port with its
/// members (`expose --peer mine`). The target speaks first, as sshd does, and
/// then echoes, so bytes are proven in both directions.
#[test]
fn warm_forward_rides_the_daemon_link_over_the_control_channel() {
    use std::net::{TcpListener, TcpStream};
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let owned = warm_cell_env();
    let env: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // The service on B's localhost (one host, so B's localhost is this test's).
    let target = TcpListener::bind("127.0.0.1:0").expect("bind the target");
    let rport = target.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in target.incoming() {
            let Ok(mut c) = conn else { return };
            std::thread::spawn(move || {
                let _ = c.write_all(b"hello from b\n");
                let mut buf = [0u8; 256];
                while let Ok(n) = c.read(&mut buf) {
                    if n == 0 || c.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let lport = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();

    let share = |dir: &Path| {
        let saved = Command::new(&bin)
            .env("TUNLION_CONFIG_DIR", dir)
            .args(["expose", &rport.to_string(), "--peer", "mine"])
            .output()
            .expect("expose");
        // With no daemon up yet `expose` exits nonzero by design; the share
        // is in B's access store and its request in expose.json either way.
        let json = std::fs::read_to_string(dir.join("expose.json")).unwrap_or_default();
        assert!(
            json.contains(&rport.to_string()),
            "B did not save the share of {rport}: {}{}",
            String::from_utf8_lossy(&saved.stdout),
            String::from_utf8_lossy(&saved.stderr)
        );
        access_cli(&bin, dir, &["set", "explicit-only", "off"], None);
    };
    daemons_with_a_held_link(&mut h, &env, "warm-fwd", &[], share);

    let mut fwd = Command::new(&bin);
    fwd.envs(env.iter().map(|(k, v)| (*k, *v)))
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "forward", &format!("test-b:{rport}"), "--lport", &lport.to_string()])
        .stdin(Stdio::null());
    let live = spawn_captured(fwd).expect("spawn forward");
    // Listening is what it says before anything connects: the ready line.
    let ready = format!("localhost:{lport}");
    let listening = (|| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            let (o, e) = live.snapshot();
            if o.contains(&ready) || e.contains(&ready) {
                return true;
            }
            if live.wait_stdout(Duration::from_millis(200), |t| t.contains(&ready).then_some(())).is_some() {
                return true;
            }
        }
        false
    })();
    let (fo, fe) = live.snapshot();
    assert!(listening, "the forward never said it listens on {lport}:\nstdout:\n{fo}\nstderr:\n{fe}");

    let mut c = TcpStream::connect(("127.0.0.1", lport)).expect("connect to the forward");
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\n") {
        match c.read(&mut byte) {
            Ok(1) => got.push(byte[0]),
            _ => break,
        }
    }
    c.write_all(b"ping through the pipe\n").unwrap();
    let mut echo = vec![0u8; "ping through the pipe\n".len()];
    let echoed = c.read_exact(&mut echo).is_ok();
    drop(c);
    let out = live.wait_until(Duration::from_millis(0));
    let placed = daemon_logged(&h.daemon_a_log, |l| {
        l.contains("warm-open: '") && l.contains(&format!(" port {rport} placed on ")) && l.contains("name=\"test-b\"")
    });
    let daemon_log = h.daemon_a_log.lock().unwrap().join("\n");
    assert_eq!(
        String::from_utf8_lossy(&got),
        "hello from b\n",
        "B's service did not reach the forwarded connection:\nforward stderr:\n{}\nA daemon log:\n{daemon_log}",
        out.stderr
    );
    assert!(echoed && echo == b"ping through the pipe\n", "bytes did not come back through the forward: {:?}", String::from_utf8_lossy(&echo));
    assert!(
        placed,
        "the forward did not cross A's control channel onto its held link:\nforward stderr:\n{}\nA daemon log:\n{daemon_log}",
        out.stderr
    );
}

/// The backend's `TEL {...}` events, parsed, in the order it printed them.
fn backend_tel(h: &Harness) -> Vec<Value> {
    h.backend_log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| l.strip_prefix("TEL "))
        .filter_map(|j| serde_json::from_str::<Value>(j).ok())
        .collect()
}

/// A device the owner renamed is still the same pairing: a send to its new
/// name lands. The name is a label the owner signed; the pairing is the key.
/// Pairing and enrolment are real (`access_allow`, which makes A a member of
/// B's mesh); B's daemon is not needed: the sender is one-shot.
#[test]
fn a_renamed_paired_device_still_receives_a_send() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let loopback_only = std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());
    let env = [
        ("TUNLION_DIRECT", "0"),
        ("TUNLION_DIRECT_LOOPBACK_ONLY", loopback_only.as_str()),
        ("TUNLION_L3_USERSPACE", "1"),
    ];
    // `access_allow` pairs A with B by code ceremony and then makes it a member:
    // one key under one name. (An earlier `live_pair` would leave B holding the
    // key A had before it re-joined, under the same name.)
    access_allow(&bin, &server, &h.b_dir, &h.a_dir, &[]);
    let (daemon_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    h.daemon_a = Some(daemon_a);
    h.daemon_a_log = log_a;
    // B reaches a member over the link its own daemon holds with it.
    let (daemon_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_b = Some(daemon_b);
    h.daemon_b_log = log_b;
    assert!(
        wait_peer_linked(&h.daemon_b_log, "test-a", Duration::from_secs(90)),
        "B's daemon held no link to 'test-a' within 90s:\n{}",
        h.daemon_b_log.lock().unwrap().join("\n")
    );

    // CONTROL: before the rename, a send to `test-a` lands, so a failure after
    // it is the rename's and not the transport's.
    let control = h.work_dir.join("rename-control.bin");
    std::fs::write(&control, b"bytes before the rename").unwrap();
    let before = run_send_to(&bin, &server, &env, &h.b_dir, "test-a", &control);
    assert!(
        wait_for_file(&h.a_dir.join("drops").join("rename-control.bin"), Duration::from_secs(30)),
        "UNCLASSIFIED: the control send to test-a did not land, so nothing can be said of the rename.\nsend:\n{}{}",
        before.stdout,
        before.stderr
    );

    // The owner (B) names A's key `renamed-a`.
    let a_key = device_key_hex(&h.a_dir);
    let phrase = access_root(&bin, &h.b_dir);
    let renamed = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["devices", "rename", "test-a", "renamed-a", "--yes"])
        .output()
        .expect("rename");
    let out = format!("exit {:?}\n{}{}", renamed.status.code(), String::from_utf8_lossy(&renamed.stdout), String::from_utf8_lossy(&renamed.stderr));
    if renamed.status.code() == Some(17) {
        let words = std::fs::read(&phrase).expect("read phrase");
        let (_, confirmed) = access_cli_ok(
            &bin,
            &h.b_dir,
            &["pending", "confirm", "--phrase-file", "-", "--yes", "--json"],
            Some(&words),
            &[0],
        );
        eprintln!("RENAME_CONFIRM {confirmed}");
    }
    let listed = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .arg("devices")
        .output()
        .expect("devices");
    let listing = String::from_utf8_lossy(&listed.stdout).into_owned();
    assert!(listing.contains("renamed-a"), "the owner's listing shows the device as renamed-a:\n{listing}\nrename output: {out}\nkey {a_key}");

    // A send to the new name reaches the same device.
    let payload = h.work_dir.join("renamed-payload.bin");
    std::fs::write(&payload, b"bytes for the renamed device").unwrap();
    let sent = run_send_to(&bin, &server, &env, &h.b_dir, "renamed-a", &payload);
    let landed = h.a_dir.join("drops").join("renamed-payload.bin");
    assert!(
        wait_for_file(&landed, Duration::from_secs(30)),
        "a send to the renamed device did not land.\nsend:\n{}{}\nA's daemon log:\n{}",
        sent.stdout,
        sent.stderr,
        h.daemon_a_log.lock().unwrap().join("\n")
    );

    // A control request by the new name lands on the daemon too: `reach` asks
    // B's daemon, over its control socket, about the link it holds with A.
    let reach = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["--server", &server, "reach", "renamed-a", "--json", "--timeout", "30"])
        .output()
        .expect("reach");
    assert!(
        reach.status.success(),
        "a control request by the new name (reach renamed-a) did not land: exit {:?}\n{}{}\nB's daemon log:\n{}",
        reach.status.code(),
        String::from_utf8_lossy(&reach.stdout),
        String::from_utf8_lossy(&reach.stderr),
        h.daemon_b_log.lock().unwrap().join("\n")
    );
}

/// A `join` claimer must end up in the creator's room and stay there: nothing
/// it sends may name any other room once it has claimed.
///
/// The claimer used to record its private `pairc-` room as the session's
/// desired room. Its first tick then put a `sync` naming that room on the wire
/// right behind `pair-claim`. Whenever the server handled that sync after the
/// claimer's `join` of the creator's room (most Windows runs), the claimer was
/// moved back out: the creator saw it leave and dropped the link, the SPAKE2
/// element went to a peer no longer in the room (`signal-refused`), and the
/// ceremony failed with "confirmation arrived before key exchange". That is
/// why `revoked_device_direct_blocked_gets_no_fallback_access` failed in its
/// pairing setup, before anything about revocation ran.
///
/// The server's ordering is a race, so the outcome of one run proves nothing
/// either way. This asserts what the claimer SENT, which is deterministic: the
/// backend logs the room of every `join` and `sync`, and after the claim no
/// event from the claimer's socket may name a room other than the creator's,
/// and no signal between the two may be refused.
#[test]
fn pair_claimer_never_asserts_a_room_other_than_the_creators() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let env = [("TUNLION_DIRECT", "0")];
    let word = format!("roomcell-pair-p{:x}", std::process::id());
    live_pair(&bin, &server, &env, &h.a_dir, &h.b_dir, &word);

    let tel = backend_tel(&h);
    let dump = || {
        tel.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let claim_at = tel
        .iter()
        .position(|v| v["ev"] == "pair-claim-ok")
        .unwrap_or_else(|| panic!("no pair-claim-ok in the backend telemetry:\n{}", dump()));
    let claimer = tel[claim_at]["sid"].as_str().unwrap().to_string();
    let creator = tel[claim_at]["creator"].as_str().unwrap().to_string();
    let creator_room = tel[claim_at]["room"].as_str().unwrap().to_string();

    // Every room the claimer's socket asked for, at any point. Before the claim
    // a plain `join` of its own private room is expected; a `sync` (the session
    // asserting it as DESIRED state) is not, because that is exactly what can
    // land late and pull the claimer back out.
    let stray: Vec<&Value> = tel
        .iter()
        .enumerate()
        .filter(|(i, v)| {
            v["sid"] == claimer.as_str()
                && match v["ev"].as_str() {
                    Some("sync") => true,
                    Some("join") => *i > claim_at,
                    _ => false,
                }
                && v["room"].as_str() != Some(creator_room.as_str())
        })
        .map(|(_, v)| v)
        .collect();
    assert!(
        stray.is_empty(),
        "the claimer asserted a room other than the creator's ({creator_room}): {stray:?}\n\
         full telemetry:\n{}",
        dump()
    );
    // Up to the first disconnect of either side: a re-sent ceremony message
    // that arrives after the other process has exited is refused for the
    // right reason, and says nothing about the room both were in.
    let until = tel[claim_at..]
        .iter()
        .position(|v| {
            v["ev"] == "disconnect"
                && (v["sid"] == claimer.as_str() || v["sid"] == creator.as_str())
        })
        .map_or(tel.len(), |p| claim_at + p);
    let refused: Vec<&Value> = tel[claim_at..until]
        .iter()
        .filter(|v| {
            v["ev"] == "signal-refused"
                && ((v["sid"] == claimer.as_str() && v["to"] == creator.as_str())
                    || (v["sid"] == creator.as_str() && v["to"] == claimer.as_str()))
        })
        .collect();
    assert!(
        refused.is_empty(),
        "pairing signals between creator and claimer were refused, so they were \
         not in one room: {refused:?}\nfull telemetry:\n{}",
        dump()
    );
}

/// The case the WebRTC fallback EXISTS for: direct-QUIC enabled, every direct
/// QUIC path fails (rung 1 blocked and hole-punching off, since the punch is a
/// leg of that race), and the transfer must still complete over WebRTC,
/// promptly.
///
/// This gate was written before, in `cli/tests/transport-gates.sh` (GATE 3), and
/// it is referenced by no workflow. It has never run in CI. A gate that exists
/// on disk and never executes is not coverage, and the hook it drives
/// (`TUNLION_DIRECT_TEST_BLOCK`, wired at direct.rs `race_connect_labeled`) was
/// therefore exercised by nothing.
///
/// The assertions, each needed for a pass to mean something:
///
///   1. the transfer completes byte-exact
///   2. the block ACTUALLY ENGAGED. Without this, a pass is unclassified: on a
///      platform where direct never starts, nothing is blocked, nothing falls
///      back, and the test would go green having tested nothing. Absence of a
///      failure is not evidence that recovery happened.
///   3. no direct connection was made, and the receiver's `receive --json`
///      says WebRTC carried the stored file (`carrier`). The `route:` line
///      cannot say this: it names the path kind, and a WebRTC link over a
///      same-host ICE pair reads "direct over lo" there.
///   4. it completed within `FALLBACK_COMPLETION_BOUND` of starting the
///      receive: the WebRTC link serves while the blocked race runs (make
///      before break), so blocking direct must not delay the transfer.
///
/// Before (4) the gate timed DIRECT-BLOCKED to DIRECT-FALLBACK, but with make
/// before break that marker never prints (the serving WebRTC link makes the
/// expiry a PROMOTE-STAY), so on every CI OS the timing was skipped.
#[test]
fn direct_blocked_falls_back_to_webrtc_promptly() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let test_file = h.work_dir.join("fallback_payload.bin");
    let payload: Vec<u8> = (0u16..4096).map(|i| (i % 251) as u8).collect();
    std::fs::write(&test_file, &payload).expect("write test file");
    let expected_hash = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&payload).iter().map(|b| format!("{b:02x}")).collect::<String>()
    };

    // DIRECT IS FORCED ON, deliberately ignoring TUNLION_DIRECT_PER_OS. The
    // whole point is direct-enabled-and-failing; running this with direct off
    // would test the disabled path, which the smoke test already covers.
    // TUNLION_HOLEPUNCH=0 turns off rung 2, which races beside rung 1 and
    // would otherwise ride the punched QUIC path past TUNLION_DIRECT_TEST_BLOCK.
    // LOOPBACK_ONLY still honours the per-OS knob, because that one is about
    // WebRTC candidate gathering, which the fallback depends on.
    let loopback = std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    let mut send = Command::new(&bin);
    send
        .env("TUNLION_DIRECT", "1")
        .env("TUNLION_DIRECT_TEST_BLOCK", "1")
        .env("TUNLION_HOLEPUNCH", "0")
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .arg("send").arg(&test_file)
        .arg("--word").arg(CODE_WORD)
        .arg("--server").arg(&server);
    let send_proc = spawn_captured(send).expect("send");
    let full_code = send_proc
        .wait_output(Duration::from_secs(30), |stdout, stderr| {
            let text = format!("{stdout}\n{stderr}");
            let start = text.to_lowercase().find(&CODE_WORD.to_lowercase())?;
            let rest = &text[start..];
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            Some(rest[..end].to_lowercase())
        })
        .expect("send did not mint a code within 30s");

    let recv_dir = h.b_dir.join("received_fallback");
    std::fs::create_dir_all(&recv_dir).expect("create recv dir");

    let mut recv = Command::new(&bin);
    recv
        .env("TUNLION_DIRECT", "1")
        .env("TUNLION_DIRECT_TEST_BLOCK", "1")
        .env("TUNLION_HOLEPUNCH", "0")
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .arg("receive").arg(&full_code)
        .arg("--yes")
        .arg("--json")
        .arg("--dir").arg(&recv_dir)
        .arg("--server").arg(&server);
    let recv_started = Instant::now();
    let recv_out = spawn_captured(recv)
        .expect("recv spawn")
        .wait_until(Duration::from_secs(60));
    let send_out = send_proc.wait_until(Duration::from_secs(10));

    let recv_all = format!(
        "{}{}",
        recv_out.stdout,
        recv_out.stderr
    );
    eprintln!("recv:\n{recv_all}");
    let send_all = format!("{}{}", send_out.stdout, send_out.stderr);
    let both = format!("{send_all}\n{recv_all}");
    eprintln!("send:\n{send_all}");

    // When the receive's result object arrived, from its start (assertion 4).
    let elapsed = first_marker_in(&recv_out.events, ChildStream::Stdout, b"\"verb\":\"receive\"")
        .map(|done_at| done_at.saturating_duration_since(recv_started));
    eprintln!("receive result after {elapsed:?} from its start");

    // 1. byte-exact
    let received_file = recv_dir.join("fallback_payload.bin");
    assert!(received_file.exists(), "received file missing: {}", received_file.display());
    let got = std::fs::read(&received_file).expect("read received file");
    let got_hash = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&got).iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    assert_eq!(expected_hash, got_hash, "sha256 mismatch after fallback");

    // 2. the instrument engaged. A green run without this line tested nothing.
    assert!(
        both.contains("DIRECT-BLOCKED"),
        "DIRECT-BLOCKED marker absent: the block never engaged, so this run is \
         UNCLASSIFIED rather than a fallback finding"
    );

    // 3. it did not secretly ride direct anyway.
    assert!(
        !both.contains("DIRECT-CONNECT ok"),
        "direct connected despite the block; this did not test the fallback"
    );

    // 3b. the route it forces, read positively from the receiver's result.
    // (3) is an absence, and the receiver's `route:` line cannot settle it:
    // that line names the path kind, not the carrier, so a WebRTC link whose
    // ICE pair is two host candidates on this machine reads "direct over lo",
    // the same words a direct QUIC link over loopback prints. `receive --json`
    // records, per stored file, the carrier of the link its last byte came on
    // (`Link::carrier`), at every verbosity.
    let result: Value = recv_out
        .stdout
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l).ok().filter(|v| v["verb"] == "receive"))
        .unwrap_or_else(|| panic!("receive --json printed no result object:\n{}", recv_out.stdout));
    let carrier = &result["files"][0]["carrier"];
    assert_eq!(
        carrier.as_str(),
        Some("webrtc"),
        "the receiver stored the file off carrier {carrier}, not webrtc: the \
         blocked direct path carried the transfer, or the carrier is unread. \
         result: {result}"
    );

    // 4. prompt: the stored file's result object arrived within
    // FALLBACK_COMPLETION_BOUND of starting the receive, with direct blocked.
    // The WebRTC link is up before the direct race starts and carries the
    // transfer while the blocked race waits out its budget (make before
    // break), so a blocked direct path must cost the transfer nothing: the
    // bound is the no-block completion time plus room for WebRTC setup on a
    // slow runner, and below the no-block time plus DIRECT_BUDGET (5 s),
    // which is what a transfer that waited for the direct race would take.
    // Capture timestamps are taken as pipe chunks arrive, so this is an upper
    // bound on the true time. If it fires, investigate; do not raise it.
    if BUILD_PROFILE != "release" {
        panic!(
            "UNCLASSIFIED: fallback completed functionally, but latency coverage requires build profile release; current profile is {}",
            BUILD_PROFILE,
        );
    }
    let elapsed = elapsed.expect("the receive result object has no capture timestamp");
    assert!(
        elapsed < FALLBACK_COMPLETION_BOUND,
        "with direct blocked the receive took {elapsed:?} to store the file, over \
         the {FALLBACK_COMPLETION_BOUND:?} bound; investigate instead of raising it"
    );
    eprintln!(
        "PASS: stored over {} in {elapsed:?} from the start of the receive (bound {FALLBACK_COMPLETION_BOUND:?}, build profile {BUILD_PROFILE})",
        carrier.as_str().unwrap_or("?")
    );
}

#[test]
fn two_nodes_pair_each_other() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let out = Command::new(&bin)
        .args(["--server", &server, "--help"])
        .output()
        .expect("help");
    assert!(out.status.success(), "binary help failed");

    eprintln!("two_nodes_pair_each_other: tunlion binary and backend OK");
}

#[test]
#[cfg_attr(any(windows, target_os = "macos"), ignore = "cold establish not yet verified on this platform")]
fn pty_one_shot_exec_smoke() {
    // PTY one-shot exec smoke: starts daemons, pairs them, then runs
    // `tunlion pty <peer> -- echo NONCE` and verifies the echo output.
    //
    // On Linux/Windows: uses live-pairing (daemon discovers newly paired
    // device via 2s scan, no restart needed — proven by #41).
    //
    // On macOS: the cold PTY path uses direct QUIC which is unstable over
    // the hyperkit bridge. We restart daemons AFTER pairing so they start
    // fresh with known devices, giving the daemon warm link to stabilize
    // before the PTY command. The 3s kill gap + 12s settle was proven
    // effective in earlier CI runs (commit 1213120).
    //
    // Windows/macOS: IGNORED via cfg_attr above, not skipped by an early
    // return, so the result says "ignored" instead of a false "ok".

    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    h.pair_daemons();

    eprintln!("pty_one_shot_exec_smoke: daemons started");

    let pair_word = format!("pairtest-mesh-p{:x}", std::process::id());
    let mut create = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-a")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--word", &pair_word])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair create");

    let stderr = create.stderr.take().unwrap();
    let pair_word_lower = pair_word.to_lowercase();
    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            eprintln!("[pair-create] {line}");
            if line.to_lowercase().contains(&pair_word_lower) {
                if let Some(code) = line
                    .split_whitespace()
                    .find(|w| {
                        w.to_lowercase().contains(&pair_word_lower)
                            && w.split('-').count() >= 4
                    })
                {
                    let _ = code_tx.send(code.to_string());
                }
            }
        }
    });

    let pair_code = code_rx.recv_timeout(Duration::from_secs(60))
        .expect("pair create did not mint a code within 60s");
    eprintln!("pair code: {pair_code}");

    let mut claim = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-b")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["--server", &server, "join", &pair_code])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair claim");
    let claim_out = claim.wait_with_output().expect("pair claim result");
    eprintln!("pair-claim stdout: {}", String::from_utf8_lossy(&claim_out.stdout));
    eprintln!("pair-claim stderr: {}", String::from_utf8_lossy(&claim_out.stderr));

    let create_out = create.wait_with_output().expect("pair create result");
    eprintln!("pair-create exit: {}", create_out.status);
    // test-b serves test-a a shell only on an owner grant in its access store.
    h.stop_daemons();
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &["shell"]);
    h.pair_daemons();

    #[cfg(target_os = "macos")]
    {
        // Kill daemons, wait 3s, restart fresh. On restart they find the
        // already-paired devices in devices.json and the warm link
        // stabilizes before the PTY command's cold path kicks in.
        eprintln!("pty_one_shot_exec_smoke: restarting daemons (macOS)");
        if let Some(ref mut c) = h.daemon_a {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(ref mut c) = h.daemon_b {
            let _ = c.kill();
            let _ = c.wait();
        }
        h.daemon_a = None;
        h.daemon_b = None;
        let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
        let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
        h.daemon_a = Some(child_a);
        h.daemon_b = Some(child_b);
        h.daemon_a_log = log_a;
        h.daemon_b_log = log_b;
        wait_linked(&h.daemon_a_log, Duration::from_secs(90));
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Live-pairing: daemon discovers the newly paired device via the
        // 2s devices_load scan. No restart needed (proven by #41).
        // Poll deterministically for the discovery message instead of a fixed sleep.
        eprintln!("pty_one_shot_exec_smoke: waiting for live-pairing discovery...");
        let discovered = wait_for_any(
            &h.daemon_a_log,
            &["known device 'test-b' appeared".to_string(), "fleet device 'test-b' joined the mesh".to_string()],
            Duration::from_secs(30),
        ) || wait_for_any(
            &h.daemon_b_log,
            &["known device 'test-a' appeared".to_string(), "fleet device 'test-a' joined the mesh".to_string()],
            Duration::from_secs(0),
        );
        assert!(
            discovered,
            "live-pairing discovery did not occur within 30s"
        );
    }

    let nonce = format!("PTY-OK-{}", std::process::id());
    let mut pty_proc = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "shell", "test-b", "--", "echo", &nonce])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pty");

    let pty_out = pty_proc.wait_with_output().expect("pty result");
    let pty_stdout = String::from_utf8_lossy(&pty_out.stdout);
    let pty_stderr = String::from_utf8_lossy(&pty_out.stderr);
    eprintln!("pty stdout: {pty_stdout}");
    eprintln!("pty stderr: {pty_stderr}");

    assert!(
        pty_stdout.contains(&nonce) || pty_stderr.contains(&nonce),
        "pty output does not contain nonce '{nonce}'\nstdout: {pty_stdout}\nstderr: {pty_stderr}"
    );
}

/// The scripted `set` contract on the smoke matrix. `set` at a terminal is a
/// menu, but a pipe is not a terminal: every stream here is captured, which is
/// exactly a CI caller. The readout must stay TSV with one row per setting,
/// `set <key>` must stay the bare value, and no menu frame or ANSI may appear.
/// This runs in the per-OS smoke job so Windows proves the noninteractive path
/// itself, not just the Linux unit tests that gate it.
#[test]
fn set_with_piped_streams_keeps_the_scripted_contract() {
    let root = std::env::temp_dir().join(format!("filament-set-pipe-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("create isolated config dir");
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tunlion"));
        cmd.args(args)
            .env("TUNLION_CONFIG_DIR", &root)
            .env("HOME", &root)
            .env("USERPROFILE", &root)
            .env("TUNLION_NO_WARM_REUSE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in [
            "TUNLION_NAME",
            "TUNLION_SERVER",
            "TUNLION_SHELL",
            "TUNLION_WARM_PEERS",
            "TUNLION_WARM_MAX",
            "TUNLION_AUTO_PROXY",
            "TUNLION_LOG",
            "TUNLION_GATE_SETTLE_MS",
            "TUNLION_NONINTERACTIVE",
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run tunlion set")
    };

    let listed = run(&["set"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert_eq!(listed.status.code(), Some(0), "stdout={stdout} stderr={stderr}");
    assert!(!stdout.contains("SETTINGS") && !stderr.contains("SETTINGS"), "a pipe opened the menu: {stdout}{stderr}");
    assert!(!stdout.contains('\u{1b}') && !stderr.contains('\u{1b}'), "a pipe got terminal control codes: {stdout:?} {stderr:?}");
    let rows: Vec<&str> = stdout.lines().collect();
    assert!(rows.len() >= 20, "one row per setting: {stdout}");
    for row in &rows {
        assert_eq!(row.split('\t').count(), 4, "key<TAB>value<TAB>scope<TAB>help: {row:?}");
    }
    assert!(rows.iter().any(|r| r.starts_with("relay\tauto\tglobal\t")), "{stdout}");

    let read = run(&["set", "relay"]);
    assert_eq!(read.status.code(), Some(0), "{}", String::from_utf8_lossy(&read.stderr));
    assert_eq!(String::from_utf8_lossy(&read.stdout), "auto\n", "set <key> must stay the bare value in a pipe");

    let wrote = run(&["set", "relay", "never"]);
    assert_eq!(wrote.status.code(), Some(0), "{}", String::from_utf8_lossy(&wrote.stderr));
    assert_eq!(String::from_utf8_lossy(&run(&["set", "relay"]).stdout), "never\n");

    let json = run(&["set", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", String::from_utf8_lossy(&json.stderr));
    let parsed: Value = serde_json::from_slice(&json.stdout).expect("set --json is an array");
    assert!(parsed.as_array().is_some_and(|rows| !rows.is_empty()), "{parsed}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[cfg_attr(any(windows, target_os = "macos"), ignore = "cold establish not yet verified on this platform")]
fn shell_daemon_live_pairing_no_restart() {
    // Proves the fix for main.rs:8381 — a `--shell` daemon started with
    // no known devices in a non-interactive context must NOT bail, AND the
    // live-pairing scan at line ~9065 must actually discover a device
    // paired AFTER daemon startup so it is reachable WITHOUT a restart.
    //
    // The earlier test only proved the bail was gone (daemon alive), but
    // that is necessary-not-sufficient: if the 9065 scan were broken,
    // the daemon would stay up but never find the new peer, making the
    // fix worthless. This test proves BOTH.
    //
    // Windows/macOS: IGNORED via cfg_attr above (not an early-return "ok").

    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    // Start BOTH daemons with --shell, NO prior pairing.
    // spawn_daemon_inner uses --shell, so the guard at 8381 must let them live.
    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_a = Some(child_a);
    h.daemon_b = Some(child_b);
    h.daemon_a_log = log_a;
    h.daemon_b_log = log_b;
    // allowance: time (the daemons must SURVIVE a startup with nothing paired; the span they survive is the subject)
    std::thread::sleep(Duration::from_secs(4));

    // Assertion 1: both daemons survived the empty-devices startup.
    assert!(
        h.daemon_a.as_mut().unwrap().try_wait().unwrap().is_none(),
        "shell daemon A exited on empty devices (bail bug)"
    );
    assert!(
        h.daemon_b.as_mut().unwrap().try_wait().unwrap().is_none(),
        "shell daemon B exited on empty devices (bail bug)"
    );

    // NOW make A a device of B's mesh while B's daemon is already running: the
    // claim reaches it live, and the new device must be served WITHOUT a
    // restart of B. (A joins as a new device, so its own daemon starts after.)
    if let Some(mut c) = h.daemon_a.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    // test-b serves test-a a shell only on an owner grant in its access store.
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &["shell"]);
    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    h.daemon_a = Some(child_a);
    h.daemon_a_log = log_a;

    // Assertion 2: WITHOUT restarting daemons on Linux/Windows, the
    // live-pairing scan (devices_load every 2s) must discover the newly
    // paired device. 15s = ~7 scan cycles — generous margin. On macOS,
    // the cold PTY establish is flaky over the hyperkit bridge, so we
    // restart daemons (3s gap + 12s settle, same as pty_one_shot_exec_smoke);
    // the daemon-bail proof (assertion 1) is unaffected.
    #[cfg(target_os = "macos")]
    {
        if let Some(ref mut c) = h.daemon_a {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(ref mut c) = h.daemon_b {
            let _ = c.kill();
            let _ = c.wait();
        }
        h.daemon_a = None;
        h.daemon_b = None;
        let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
        let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
        h.daemon_a = Some(child_a);
        h.daemon_b = Some(child_b);
        h.daemon_a_log = log_a;
        h.daemon_b_log = log_b;
        wait_linked(&h.daemon_a_log, Duration::from_secs(90));
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("waiting for live-pairing scan to discover the new device...");
        wait_linked(&h.daemon_a_log, Duration::from_secs(90));
    }

    let nonce = format!("LIVE-PTY-OK-{}", std::process::id());
    let mut pty_proc = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "shell", "test-b", "--", "echo", &nonce])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pty");

    let pty_out = pty_proc.wait_with_output().expect("pty result");
    let pty_stdout = String::from_utf8_lossy(&pty_out.stdout);
    let pty_stderr = String::from_utf8_lossy(&pty_out.stderr);
    eprintln!("live-pty stdout: {pty_stdout}");
    eprintln!("live-pty stderr: {pty_stderr}");

    assert!(
        pty_stdout.contains(&nonce) || pty_stderr.contains(&nonce),
        "live-pairing pty failed — daemon did not discover the newly paired device\n\
         nonce: {nonce}\nstdout: {pty_stdout}\nstderr: {pty_stderr}"
    );
}

// ------------------------------------------------- warm-all integration test ---

/// Proves: "no cold establish when a peer is online and the daemon is up".
/// Uses `tunlion ping --json` which returns `"warm": true` from the daemon's
/// own warm-link resolver — a trace-grade proof independent of timing.
///
/// Gated off macOS: the hyperkit CI runner can't reliably complete a QUIC
/// establish (runner limitation, not a warm-all bug); warm-all is proven on
/// linux + windows, macOS needs real hardware.
#[cfg(not(target_os = "macos"))]
#[test]
#[cfg_attr(windows, ignore = "warm-all first contact not yet verified on Windows")]
fn warm_all_makes_first_contact_warm() {

    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    // Phase 1: Pair the daemons (same flow as pty_one_shot_exec_smoke).
    h.pair_daemons();
    eprintln!("warm_all: daemons started");

    let pair_word = format!("warmtest-mesh-p{:x}", std::process::id());
    let mut create = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-a")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--word", &pair_word])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair create");

    let stderr = create.stderr.take().unwrap();
    let pair_word_lower = pair_word.to_lowercase();
    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            eprintln!("[pair-create] {line}");
            if line.to_lowercase().contains(&pair_word_lower) {
                if let Some(code) = line
                    .split_whitespace()
                    .find(|w| {
                        w.to_lowercase().contains(&pair_word_lower)
                            && w.split('-').count() >= 4
                    })
                {
                    let _ = code_tx.send(code.to_string());
                }
            }
        }
    });

    let pair_code = code_rx.recv_timeout(Duration::from_secs(60))
        .expect("pair create did not mint a code within 60s");
    eprintln!("pair code: {pair_code}");

    let mut claim = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-b")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["--server", &server, "join", &pair_code])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair claim");
    let claim_out = claim.wait_with_output().expect("pair claim result");
    eprintln!("pair-claim stdout: {}", String::from_utf8_lossy(&claim_out.stdout));
    eprintln!("pair-claim stderr: {}", String::from_utf8_lossy(&claim_out.stderr));

    let create_out = create.wait_with_output().expect("pair create result");
    eprintln!("pair-create exit: {}", create_out.status);
    // test-b serves test-a a shell only on an owner grant in its access store.
    h.stop_daemons();
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &["shell"]);

    // Phase 2: Restart daemons so they come up with each other as known devices.
    // Stock config: no tun-addr, no warm-peers.
    eprintln!("warm_all: restarting daemons with stock config");
    if let Some(ref mut c) = h.daemon_a { let _ = c.kill(); let _ = c.wait(); }
    if let Some(ref mut c) = h.daemon_b { let _ = c.kill(); let _ = c.wait(); }
    h.daemon_a = None;
    h.daemon_b = None;

    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_a = Some(child_a);
    h.daemon_b = Some(child_b);
    h.daemon_a_log = log_a;
    h.daemon_b_log = log_b;

    // Assertion 1: WARM-HOLD ESTABLISHED THE LINK PROACTIVELY
    // The "established connection" trace reliably fires when the daemon's
    // warm-hold tick has connected to the peer — no user-initiated connect,
    // no ping to trigger it. The "auto-warming" trace is a conditional debug
    // line (only fires when the peer is added to the auto set during the
    // tick, which can be skipped if roster sync populates it earlier), so
    // we assert on the "established" reliability marker instead.
    // Also check for "skip" (link already alive within grace) which means
    // the warm path is usable.
    eprintln!("warm_all: waiting for warm-hold to establish the link...");
    let link_held = wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(60));
    assert!(
        link_held,
        "warm-hold did not establish a link to 'test-b' within 60s — \
         every online paired peer is meant to be held"
    );

    // Wait for BOTH sides to have discovered each other before running ping.
    // daemon-a may have the warm link, but daemon-b needs to have discovered
    // test-a via its own scan before the ping can succeed over the warm path.
    wait_for_line(
        &h.daemon_b_log,
        "known device 'test-a' appeared",
        Duration::from_secs(15),
    );

    // Allow the warm link to be verified (pair-proof) before running ping.
    // The warm-hold "established" message fires when the L2 stream opens,
    // but the ping warm path requires verification.
    std::thread::sleep(Duration::from_secs(10));

    // Assertion 2: FIRST CONTACT TAKES THE WARM PATH
    eprintln!("warm_all: running tunlion ping --json...");
    let mut ping_proc = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "reach", "test-b", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ping");
    let ping_out = ping_proc.wait_with_output().expect("ping result");
    let ping_stdout = String::from_utf8_lossy(&ping_out.stdout);
    let ping_stderr = String::from_utf8_lossy(&ping_out.stderr);
    eprintln!("warm_all ping stdout: {ping_stdout}");
    eprintln!("warm_all ping stderr: {ping_stderr}");

    // Parse JSON and assert warm: true
    let ping_json: serde_json::Value = serde_json::from_str(&ping_stdout)
        .expect("ping --json output is not valid JSON");
    assert_eq!(ping_json["warm"], true, "first ping should be warm, got: {ping_json}");

    // Assertion 3: NO COLD BANNER
    assert!(
        !ping_stderr.contains("still reaching"),
        "ping output contains cold-establish banner 'still reaching'"
    );

    // Assertion 5: WARM HOLDS ACROSS IDLE (repeat after 20s)
    eprintln!("warm_all: waiting 20s then re-pinging...");
    // allowance: time (warm must HOLD across 20s of idle; the idle span is the subject)
    std::thread::sleep(Duration::from_secs(20));
    let mut ping_proc2 = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "reach", "test-b", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ping 2");
    let ping_out2 = ping_proc2.wait_with_output().expect("ping 2 result");
    let ping_stdout2 = String::from_utf8_lossy(&ping_out2.stdout);
    eprintln!("warm_all ping2 stdout: {ping_stdout2}");
    let ping_json2: serde_json::Value = serde_json::from_str(&ping_stdout2)
        .expect("ping 2 --json output is not valid JSON");
    assert_eq!(ping_json2["warm"], true, "second ping should still be warm, got: {ping_json2}");

    eprintln!("warm_all: all assertions passed ✓");
}

#[test]
#[cfg_attr(any(windows, target_os = "macos"), ignore = "warm-reuse pty not yet verified on this platform")]
fn warm_one_shot_pty_reuse() {
    // Proves fix/warm-one-shot-pty: a scripted `pty <peer> -- cmd` reuses the
    // daemon's warm-held link instead of cold-establishing.
    //
    // Design: pre-warm the daemon's link to the peer by setting `warm-peers`
    // BEFORE the pty runs. Daemon A's warm_hold_tick establishes ONE link to
    // test-b — single, no glare. Then the pty finds the link already held and
    // takes the warm fast path, producing the trace marker.
    //
    // Linux-only: macOS hyperkit bridge transport can't reliably complete a
    // QUIC establish. Verified on ubuntu with trace-confirmed warm reuse.
    // Windows/macOS: IGNORED via cfg_attr above (not an early-return "ok").

    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    h.pair_daemons();
    eprintln!("warm_one_shot_pty_reuse: daemons started");

    let pair_word = format!("warm-reuse-p{:x}", std::process::id());
    let mut create = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-a")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--word", &pair_word])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair create");

    let stderr = create.stderr.take().unwrap();
    let pair_word_lower = pair_word.to_lowercase();
    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            eprintln!("[warm-pair-create] {line}");
            if line.to_lowercase().contains(&pair_word_lower) {
                if let Some(code) = line
                    .split_whitespace()
                    .find(|w| {
                        w.to_lowercase().contains(&pair_word_lower)
                            && w.split('-').count() >= 4
                    })
                {
                    let _ = code_tx.send(code.to_string());
                }
            }
        }
    });

    let pair_code = code_rx.recv_timeout(Duration::from_secs(60))
        .expect("warm pair create did not mint a code within 60s");
    eprintln!("warm pair code: {pair_code}");

    let mut claim = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-b")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["--server", &server, "join", &pair_code])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair claim");
    let claim_out = claim.wait_with_output().expect("pair claim result");
    eprintln!("warm-claim stdout: {}", String::from_utf8_lossy(&claim_out.stdout));
    eprintln!("warm-claim stderr: {}", String::from_utf8_lossy(&claim_out.stderr));

    let create_out = create.wait_with_output().expect("pair create result");
    eprintln!("warm-pair-create exit: {}", create_out.status);
    // test-b serves test-a a shell only on an owner grant in its access store.
    h.stop_daemons();
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &["shell"]);

    // Enable daemon A to proactively warm-hold test-b: write warm-peers
    // config so the daemon's warm_hold_tick establishes ONE link.
    let set = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "set", "warm-peers", "test-b"])
        .output()
        .expect("set warm-peers");
    assert!(set.status.success(), "set warm-peers failed: {:?}", String::from_utf8_lossy(&set.stderr));

    // Restart daemons to pick up the warm-peers config.
    if let Some(ref mut c) = h.daemon_a {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some(ref mut c) = h.daemon_b {
        let _ = c.kill();
        let _ = c.wait();
    }
    h.daemon_a = None;
    h.daemon_b = None;
    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_a = Some(child_a);
    h.daemon_b = Some(child_b);
    h.daemon_a_log = log_a;
    h.daemon_b_log = log_b;

    // Wait for warm link to be established (deterministic poll).
    let warm_ready = wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(40));
    assert!(
        warm_ready,
        "warm link to 'test-b' was not established within 40s"
    );

    // Allow verification to complete before running pty.
    std::thread::sleep(Duration::from_secs(5));

    // Warm-hold tick (10s interval) runs during the 20s settle — daemon A
    // establishes a warm link to test-b. Now pty should hit the warm path.
    let nonce = format!("WARM-OK-{}", std::process::id());
    let out = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        // The warm-path marker prints at trace level: set it here, not by CI.
        .env("TUNLION_LOG", "trace")
        .args(["--server", &server, "shell", "test-b", "--", "echo", &nonce])
        .output()
        .expect("pty");
    let out_stdout = String::from_utf8_lossy(&out.stdout);
    let out_stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("warm pty stdout: {out_stdout}");
    eprintln!("warm pty stderr: {out_stderr}");

    assert!(
        out_stderr.contains("reusing warm link") && out_stderr.contains("one-shot pty"),
        "pty did NOT use warm link - expected trace 'reusing warm link ... for one-shot pty'\n\
         stdout: {out_stdout}\nstderr: {out_stderr}"
    );

    assert!(
        out_stdout.contains(&nonce),
        "pty output does not contain nonce '{nonce}'\nstdout: {out_stdout}\nstderr: {out_stderr}"
    );
}

#[cfg(test)]
mod captured_child_tests {
    use super::*;

    fn command_that_prints_then_waits() -> Command {
        if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/C", "echo live && ping -n 4 127.0.0.1 >NUL"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "printf 'live\\n'; sleep 3"]);
            command
        }
    }

    fn hanging_command() -> Command {
        if cfg!(windows) {
            let mut command = Command::new("ping");
            command.args(["-n", "20", "127.0.0.1"]);
            command
        } else {
            let mut command = Command::new("sleep");
            command.arg("20");
            command
        }
    }

    fn failing_command() -> Command {
        if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/C", "exit 7"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 7"]);
            command
        }
    }

    #[test]
    fn captured_child_exposes_output_before_exit() {
        let child = spawn_captured(command_that_prints_then_waits()).expect("spawn");
        let observed = child
            .wait_output(Duration::from_secs(2), |stdout, stderr| {
                (stdout.contains("live") || stderr.contains("live")).then_some(())
            })
            .is_some();
        assert!(observed, "child output was not readable before child exit");
        let result = child.wait_until(Duration::from_secs(5));
        assert!(matches!(result.outcome, ChildOutcome::ExitedSuccess(_)));
    }

    #[test]
    fn captured_child_timeout_is_distinct_from_failure() {
        let started = std::time::Instant::now();
        let result = run_captured(hanging_command(), Duration::from_millis(150));
        assert!(matches!(result.outcome, ChildOutcome::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(2), "timeout did not fire promptly");
    }

    #[test]
    fn captured_child_reports_nonzero_exit_separately() {
        let result = run_captured(failing_command(), Duration::from_secs(2));
        assert!(matches!(result.outcome, ChildOutcome::ExitedFailure(_)));
    }

    #[test]
    fn captured_child_reports_spawn_failure() {
        let mut command = Command::new("filament-test-command-that-does-not-exist");
        command.arg("--version");
        let result = run_captured(command, Duration::from_millis(100));
        assert!(matches!(result.outcome, ChildOutcome::SpawnFailed(_)));
    }
}

/// Measure the bytes-moved watchdog against the in-binary one-shot black-hole.
/// This deliberately uses the captured-child helper so a stalled receiver can
/// be classified as DETECTED_NOT_RECOVERED instead of hanging the test runner.
/// It is ignored because it reports an open defect, not because it is unreliable;
/// ignored tests can decay exactly like the unreferenced gates found on 2026-08-03.
#[test]
#[ignore = "reports #31 ladder exhaustion after recovery attempts; enable with cargo test --features test-hooks -- --ignored after recovery is fixed"]
fn freeze_stall_detector_classification() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    let payload_path = h.work_dir.join("stall_payload.bin");
    let payload: Vec<u8> = (0..4_000_000).map(|i| (i % 251) as u8).collect();
    std::fs::write(&payload_path, &payload).expect("write stall payload");
    let expected_hash = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&payload).iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let loopback = std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    let mut send = Command::new(&bin);
    send
        .env("TUNLION_DIRECT", "1")
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback)
        .env("TUNLION_LOG", "debug")
        .env("TUNLION_STALL_MS", "2500")
        .env("TUNLION_WARM_STANDBY", "0")
        .env("TUNLION_TEST_FREEZE_AFTER_BYTES", "700000")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .arg("send").arg(&payload_path).arg("--word").arg(CODE_WORD)
        .arg("--server").arg(&server);
    let send = spawn_captured(send).expect("spawn measured sender");

    let code = send
        .wait_output(Duration::from_secs(30), |stdout, stderr| {
            let text = format!("{stdout}\n{stderr}");
            let start = text.to_lowercase().find(&CODE_WORD.to_lowercase())?;
            let rest = &text[start..];
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            Some(rest[..end].to_string())
        })
        .expect("sender did not mint a code");

    let recv_dir = h.b_dir.join("stall_received");
    std::fs::create_dir_all(&recv_dir).expect("create receive directory");
    let mut recv = Command::new(&bin);
    recv
        .env("TUNLION_DIRECT", "1")
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback)
        .env("TUNLION_LOG", "debug")
        .env("TUNLION_STALL_MS", "2500")
        .env("TUNLION_WARM_STANDBY", "0")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .arg("receive").arg(&code).arg("--yes").arg("--dir").arg(&recv_dir)
        .arg("--server").arg(&server);
    let recv = spawn_captured(recv).expect("spawn measured receiver");
    let deadline_secs = std::env::var("TUNLION_STALL_MEASUREMENT_DEADLINE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(90);
    let recovery_deadline = Duration::from_secs(deadline_secs);
    let recv_result = recv.wait_until(recovery_deadline);
    let send_result = send.wait_until(Duration::from_secs(10));
    let logs = format!("{}\n{}\n{}\n{}", send_result.stdout, send_result.stderr,
        recv_result.stdout, recv_result.stderr);
    let armed = logs.contains("STALL_WATCHDOG_ARMED idle_ms_tracked");
    let froze = logs.contains("data-path FREEZE engaged");
    let detected = logs.contains("stall detected") || logs.contains("inbound stall");
    let recovery_started = logs.contains("repairing the link")
        || logs.contains("re-establish")
        || logs.contains("re-dial")
        || logs.contains("stall correction");
    let received = recv_dir.join("stall_payload.bin");
    let recovered = matches!(recv_result.outcome, ChildOutcome::ExitedSuccess(_))
        && received.exists()
        && std::fs::read(&received).ok().map(|data| {
            use sha2::{Digest, Sha256};
            Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>()
        }).as_deref() == Some(expected_hash.as_str());
    let dump_logs = || {
        eprintln!("--- measured sender stdout ---\n{}", send_result.stdout);
        eprintln!("--- measured sender stderr ---\n{}", send_result.stderr);
        eprintln!("--- measured receiver stdout ---\n{}", recv_result.stdout);
        eprintln!("--- measured receiver stderr ---\n{}", recv_result.stderr);
    };

    if !armed {
        dump_logs();
        panic!("UNCLASSIFIED: stall watchdog armed marker absent; instrument presence was not proven");
    }
    if !froze {
        dump_logs();
        panic!("UNCLASSIFIED: freeze hook did not engage; no stall was injected");
    }
    if !detected {
        dump_logs();
        panic!("FAIL: freeze engaged but no stall detector event was observed");
    }
    if !recovered {
        dump_logs();
        if recovery_started {
            if !matches!(recv_result.outcome, ChildOutcome::TimedOut) {
                panic!("DETECTED_NOT_RECOVERED: recovery started, receiver exited before the {recovery_deadline:?} deadline without byte-exact completion");
            }
            panic!("DETECTED_NOT_RECOVERED_WITHIN_DEADLINE: recovery started but did not complete within {recovery_deadline:?}");
        }
        panic!("DETECTED_RECOVERY_UNOBSERVED: detector fired but no recovery marker was observed");
    }
    eprintln!("PASS: freeze injected, detector fired, and transfer recovered byte-exact");
}

#[test]
#[cfg_attr(any(windows, target_os = "macos"), ignore = "instant-EOF warm pty not yet verified on this platform")]
fn warm_one_shot_pty_instant_eof() {
    // Proves fix/warm-oneshot-pty-reuse: one-shot `pty <peer> -- printf ...`
    // with INSTANT stdin-EOF (</dev/null) returns rc=0 with full output.
    //
    // Before the fix, the serve_stream reader-finished branch aborted the
    // writer, tearing down the pty before output arrived (hang / rc=124).
    // After the fix, the writer waits for the daemon to close the socket
    // (command exit), so output is delivered and the client returns cleanly.
    // Windows/macOS: IGNORED via cfg_attr above (not an early-return "ok").

    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let direct_flag =
        std::env::var("TUNLION_DIRECT_PER_OS").unwrap_or_else(|_| "1".into());
    let loopback_only =
        std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());

    h.pair_daemons();
    eprintln!("warm_one_shot_pty_instant_eof: daemons started");

    // Pair a, claim b
    let pair_word = format!("warm-eof-p{:x}", std::process::id());
    let mut create = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-a")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--word", &pair_word])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair create");

    let stderr = create.stderr.take().unwrap();
    let pair_word_lower = pair_word.to_lowercase();
    let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            eprintln!("[warm-eof-pair-create] {line}");
            if line.to_lowercase().contains(&pair_word_lower) {
                if let Some(code) = line
                    .split_whitespace()
                    .find(|w| {
                        w.to_lowercase().contains(&pair_word_lower)
                            && w.split('-').count() >= 4
                    })
                {
                    let _ = code_tx.send(code.to_string());
                }
            }
        }
    });

    let pair_code = code_rx.recv_timeout(Duration::from_secs(60))
        .expect("warm-eof pair create did not mint a code within 60s");
    eprintln!("warm-eof pair code: {pair_code}");

    let mut claim = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_NAME", "test-b")
        .env("TUNLION_CONFIG_DIR", &h.b_dir)
        .args(["--server", &server, "join", &pair_code])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pair claim");
    let claim_out = claim.wait_with_output().expect("pair claim result");
    eprintln!("warm-eof-claim stderr: {}", String::from_utf8_lossy(&claim_out.stderr));

    let create_out = create.wait_with_output().expect("pair create result");
    eprintln!("warm-eof-pair-create exit: {}", create_out.status);
    // test-b serves test-a a shell only on an owner grant in its access store.
    h.stop_daemons();
    access_allow(&bin, &h.server_url(), &h.b_dir, &h.a_dir, &["shell"]);

    // Enable warm-hold and restart daemons.
    let set = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "set", "warm-peers", "test-b"])
        .output()
        .expect("set warm-peers");
    assert!(set.status.success(), "set warm-peers failed: {:?}", String::from_utf8_lossy(&set.stderr));

    if let Some(ref mut c) = h.daemon_a {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some(ref mut c) = h.daemon_b {
        let _ = c.kill();
        let _ = c.wait();
    }
    h.daemon_a = None;
    h.daemon_b = None;
    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    let (child_b, log_b) = spawn_daemon_inner(&bin, &server, "test-b", &h.b_dir);
    h.daemon_a = Some(child_a);
    h.daemon_b = Some(child_b);
    h.daemon_a_log = log_a;
    h.daemon_b_log = log_b;

    // Wait for warm link to daemon-b to be established (deterministic, not a
    // fixed sleep). The warm-hold loop prints "established connection" when a
    // new link comes up, or "skip ... (link alive, within grace)" when the
    // link is already up. Either means the warm path is usable.
    let warm_ready = wait_peer_linked(&h.daemon_a_log, "test-b", Duration::from_secs(40));
    assert!(
        warm_ready,
        "warm link to 'test-b' was not established within 40s after daemon restart"
    );

    // Allow the warm link to be verified (pair-proof) before running pty.
    // The warm-hold "established" message fires when the L2 stream opens,
    // but the pty warm path requires verification. The 30s grace window
    // in warm_hold_tick prevents churn, but we still need a brief settle.
    std::thread::sleep(Duration::from_secs(5));

    // Run one-shot pty with INSTANT stdin-EOF (</dev/null).
    // This is the exact scenario #67 fixed: the client closes stdin immediately,
    // serve_stream must NOT tear down the pty before output arrives.
    let nonce = format!("WARM-EOF-OK-{}", std::process::id());
    let out = Command::new(&bin)
        .env("TUNLION_DIRECT", &direct_flag)
        .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
        .env("TUNLION_L3_USERSPACE", "1")
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        // The warm-path marker prints at trace level: set it here, not by CI.
        .env("TUNLION_LOG", "trace")
        .args(["--server", &server, "shell", "test-b", "--", "printf", &nonce])
        .stdin(Stdio::null())  // instant stdin-EOF
        .output()
        .expect("pty instant-eof");
    let out_stdout = String::from_utf8_lossy(&out.stdout);
    let out_stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("warm pty instant-eof stdout: {out_stdout}");
    eprintln!("warm pty instant-eof stderr: {out_stderr}");

    // Must return rc=0 (not hang/timeout).
    assert!(
        out.status.success(),
        "warm one-shot pty with instant stdin-EOF failed: rc={:?}\n\
         stdout: {out_stdout}\nstderr: {out_stderr}",
        out.status.code()
    );

    // Must use warm path (not cold establish).
    assert!(
        out_stderr.contains("reusing warm link") && out_stderr.contains("one-shot pty"),
        "pty did NOT use warm link - expected 'reusing warm link ... for one-shot pty'\n\
         stdout: {out_stdout}\nstderr: {out_stderr}"
    );

    // Must deliver full output.
    assert!(
        out_stdout.contains(&nonce),
        "pty output does not contain nonce '{nonce}'\nstdout: {out_stdout}\nstderr: {out_stderr}"
    );
}

// ------------------------------------------------------------- invitations ---

/// Write a file that `read_owner_only_file` will accept (owner-only mode on
/// unix; the join path refuses anything with group/other bits). The minted
/// invitations and the test v1 token all travel this way, same as a real
/// `add --out`.
fn write_owner_only(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// A fresh, clean joiner config dir: no identity, no certificate. `join` only
/// proceeds from this state (join refuses if a registry or cert
/// exists), so every invitation-lifecycle test claims from here.
fn clean_joiner_dir(h: &Harness, name: &str) -> PathBuf {
    let dir = h.work_dir.join(name);
    std::fs::create_dir_all(&dir).expect("create clean joiner dir");
    dir
}

/// The default SIGNED ceiling for every invitation kind is inbox transfer
/// only. Mount is an explicit `--allow transfer,mount` opt-in; the difference
/// lives in the signed auth-key caps, which is exactly what the delegated-
/// ceiling gate (`cap_gate_effective`'s `action in auth_key_caps` check)
/// enforces at serve time.
#[test]
fn add_for_default_is_transfer_only_and_mount_needs_an_opt_in() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use filament_cap::ephemeral::Invitation;

    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let device_file = h.work_dir.join("inv-device.txt");
    let person_file = h.work_dir.join("inv-person.txt");
    let device_mount_file = h.work_dir.join("inv-device-mount.txt");

    // A device invitation names its device (`add laptop --out`): "your own
    // device" is never a file, it joins by code.
    for (for_, file) in [("laptop", &device_file), ("person", &person_file)] {
        let out = Command::new(&bin)
            .env("TUNLION_CONFIG_DIR", &h.a_dir)
            .args(["--server", &server, "add", "--for", for_, "--out"])
            .arg(file)
            .arg("--yes")
            .output()
            .expect("add --for mint");
        assert!(
            out.status.success(),
            "add --for {for_} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let parse = |file: &Path| -> Invitation {
        let raw = std::fs::read_to_string(file).expect("read invitation file");
        let token = raw.trim();
        // The minted prefix is `filament-invite:v2:` and must stay that way: it
        // is what the released 0.8.4/0.8.5 parsers require. An earlier edit to
        // this very line relaxed it to match a mint that had dropped `v2:`, and
        // in doing so hid a cross-release enrolment break. Asserting the exact
        // prefix is the point: if the mint changes, this should fail.
        let encoded = token
            .strip_prefix("filament-invite:v2:")
            .unwrap_or_else(|| panic!("token has the invitation prefix: {token}"));
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("token is valid base64url");
        // Invitation is not Debug; go through a Result whose error is a &str.
        Invitation::from_token(&bytes)
            .ok_or("token parses as a v2 invitation")
            .expect("from_token")
    };

    for file in [&device_file, &person_file] {
        assert_eq!(
            parse(file).caps,
            vec!["transfer".to_string()],
            "the default invitation ceiling is inbox transfer only"
        );
    }

    let out = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args([
            "--server",
            &server,
            "add",
            "--for",
            "laptop",
            "--allow",
            "transfer,mount",
            "--out",
        ])
        .arg(&device_mount_file)
        .arg("--yes")
        .output()
        .expect("explicit mount mint");
    assert!(
        out.status.success(),
        "explicit mount mint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut mount_caps = parse(&device_mount_file).caps;
    mount_caps.sort();
    assert_eq!(
        mount_caps,
        vec!["mount".to_string(), "transfer".to_string()],
        "mount is carried only when the caller opts in"
    );
}

/// A device that joins by invitation proposes the name it was given
/// (`TUNLION_NAME`, `set name`), not the host's name.
#[test]
fn join_by_invitation_proposes_the_configured_name_not_the_host_name() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    // The owner's daemon receives the joiner's request.
    h.pair_daemons();

    let invite_file = h.work_dir.join("inv-named.txt");
    let mint = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--for", "person", "--out"])
        .arg(&invite_file)
        .arg("--yes")
        .output()
        .expect("mint invitation");
    assert!(mint.status.success(), "mint failed: {}", String::from_utf8_lossy(&mint.stderr));

    let clean = clean_joiner_dir(&h, "named");
    let mut join = Command::new(&bin);
    join.env("TUNLION_CONFIG_DIR", &clean)
        .env("TUNLION_NAME", "named-joiner")
        .args(["--server", &server, "join", "--invite-file"])
        .arg(&invite_file)
        .arg("--yes");
    let joined = spawn_captured(join).expect("join spawn").wait_until(Duration::from_secs(90));
    let said = format!("{}\n{}", joined.stdout, joined.stderr);
    // The name the joiner presents (and the owner is told) is the configured
    // one; the host's name is only the default.
    assert!(
        said.contains("joined as 'named-joiner'"),
        "the join names the joiner by its configured name, not the host's: {said}"
    );
}

/// An expired bounded invitation is refused AS expired. The joiner names the
/// expiry; it does not fail to parse and it does not time out.
#[test]
fn expired_invitation_refused_as_expired() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let invite_file = h.work_dir.join("inv-expired.txt");
    let mint = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--for", "person", "--expires", "2s", "--out"])
        .arg(&invite_file)
        .arg("--yes")
        .output()
        .expect("mint short-lived invitation");
    assert!(
        mint.status.success(),
        "mint failed: {}",
        String::from_utf8_lossy(&mint.stderr)
    );

    // Let the 2s TTL lapse, then claim from a clean joiner.
    // allowance: time (the 2s invitation TTL must lapse; the lapse is the subject)
    std::thread::sleep(Duration::from_secs(4));
    let clean = clean_joiner_dir(&h, "c");
    let join = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &clean)
        .args(["--server", &server, "join", "--invite-file"])
        .arg(&invite_file)
        .arg("--yes")
        .output()
        .expect("join expired invitation");
    let stderr = String::from_utf8_lossy(&join.stderr);
    assert!(
        !join.status.success(),
        "an expired invitation must be refused; join unexpectedly succeeded"
    );
    assert!(
        stderr.contains("expired"),
        "expired invitation must be refused AS expired, got: {stderr}"
    );
    assert!(
        !stderr.contains("unknown format") && !stderr.contains("not valid"),
        "an expired invitation is not a parse error, got: {stderr}"
    );
}

/// An invitation minted before 0.8.4 is refused with a message SAYING SO, not
/// with a parse error: the v1 token is recognized and named stale.
#[test]
fn pre_084_invitation_refused_with_message_not_parse_error() {
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let invite_file = h.work_dir.join("inv-v1.txt");
    write_owner_only(&invite_file, "filament-invite:v1:AAAA\n").expect("write v1 invitation");

    let clean = clean_joiner_dir(&h, "c");
    let join = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &clean)
        .args(["--server", &server, "join", "--invite-file"])
        .arg(&invite_file)
        .arg("--yes")
        .output()
        .expect("join v1 invitation");
    let stderr = String::from_utf8_lossy(&join.stderr);
    assert!(
        !join.status.success(),
        "a pre-0.8.4 invitation must be refused"
    );
    assert!(
        stderr.contains("pre-0.8.4"),
        "the refusal must name the pre-0.8.4 format, got: {stderr}"
    );
    assert!(
        !stderr.contains("unknown format") && !stderr.contains("not valid"),
        "the refusal must not be a parse error, got: {stderr}"
    );
}

// ----------------------------------------------------------- cap-store cell ---

fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
}

/// Wait for a file to exist, up to `timeout`. Returns true if it appeared.
fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    path.exists()
}

/// The access store's object log in a config dir.
fn access_log(config_dir: &Path) -> PathBuf {
    config_dir.join("access").join("objects.log")
}

/// The device key in a config dir.
fn overlay_key(config_dir: &Path) -> [u8; 32] {
    filament_peerloop::recv::store::OverlayKey::new(config_dir.join("overlay.ed25519")).public_key_bytes().unwrap()
}

/// The object hashes in a config dir's access store (none without one).
fn store_hashes(config_dir: &Path) -> std::collections::BTreeSet<tunlion_objects::Hash> {
    if !filament_peerloop::access_store::PersistentAccessStore::exists(config_dir) {
        return Default::default();
    }
    let ps = filament_peerloop::access_store::PersistentAccessStore::open(config_dir).unwrap();
    ps.store().iter().map(|(h, _)| *h).collect()
}

/// The objects in a config dir's access store that are not in `before`.
fn added_objects(config_dir: &Path, before: &std::collections::BTreeSet<tunlion_objects::Hash>) -> Vec<(tunlion_objects::Hash, tunlion_objects::Signed)> {
    let ps = filament_peerloop::access_store::PersistentAccessStore::open(config_dir).unwrap();
    ps.store().iter().filter(|(h, _)| !before.contains(*h)).map(|(h, s)| (*h, s.clone())).collect()
}

/// The #210 rule over what a join added on one side: every object is signed by
/// `local`, and is a `Pair` for `peer`, a grant from `peer` on `local` naming
/// such a pair with a verb in `allowed`, or a revoke by `local` of a grant
/// `local` made to `peer` (an earlier pairing's). `all` is the whole store.
fn join_objects_ok(
    added: &[(tunlion_objects::Hash, tunlion_objects::Signed)],
    all: &[(tunlion_objects::Hash, tunlion_objects::Signed)],
    local: [u8; 32],
    peer: [u8; 32],
    allowed: &[&str],
) -> Result<(), String> {
    use tunlion_objects::{GrantVerb, Grantee, Object, PublicKey, Target};
    let me = PublicKey::ed25519(local);
    let pairs: Vec<_> = added
        .iter()
        .filter(|(_, s)| matches!(&s.object, Object::Pair { subject, .. } if *subject == peer))
        .map(|(h, _)| *h)
        .collect();
    if pairs.is_empty() {
        return Err("no Pair for the other side's key".into());
    }
    for (h, s) in added {
        if s.signer != me {
            return Err(format!("{} is not signed by this device", hex::encode(&h[..4])));
        }
        match &s.object {
            Object::Pair { subject, .. } if *subject == peer => {}
            Object::Grant(g) => {
                if !g.intro.is_some_and(|i| pairs.contains(&i)) {
                    return Err("a grant that names no pair this join made".into());
                }
                if !matches!(&g.from, Grantee::Device(d) if *d == peer) {
                    return Err("a grant to someone other than the other side".into());
                }
                if !matches!(&g.target, Target::Device(d) if *d == local) {
                    return Err("a grant on something other than this device".into());
                }
                let verb = match &g.verb {
                    GrantVerb::Use(v) => format!("{v:?}").to_lowercase(),
                    other => format!("{other:?}"),
                };
                if !allowed.contains(&verb.as_str()) {
                    return Err(format!("a grant of {verb}, beyond {allowed:?}"));
                }
            }
            Object::Revoke { grant } => {
                let revoked = all.iter().find(|(h, _)| h == grant).map(|(_, s)| s);
                let ok = revoked.is_some_and(|r| {
                    r.signer == me && matches!(&r.object, Object::Grant(g) if matches!(&g.from, Grantee::Device(d) if *d == peer))
                });
                if !ok {
                    return Err("a revoke of something other than this device's own grant to the other side".into());
                }
            }
            other => return Err(format!("a {:?} object", other.kind())),
        }
    }
    Ok(())
}

/// The #210 check itself refuses what a join must not add: a peer-signed
/// grant, an object of another kind, a grant beyond the allowed verbs.
#[test]
fn the_join_check_refuses_peer_signed_and_foreign_objects() {
    use tunlion_objects::{Grant, GrantVerb, Grantee, Object, PublicKey, Signed, Target};
    let (local, peer) = ([1u8; 32], [2u8; 32]);
    let sign = |o: Object, k: [u8; 32]| Signed::sign(o, PublicKey::ed25519(k), |_| vec![0u8; 64]);
    let pair = sign(Object::Pair { subject: peer, until: Some(10), introduced_by: None }, local);
    let ph = pair.hash();
    let grant = |verb: tunlion_objects::Verb, signer: [u8; 32]| {
        sign(
            Object::Grant(Grant {
                accounts: None,
                intro: Some(ph),
                from: Grantee::Device(peer),
                verb: GrantVerb::Use(verb),
                target: Target::Device(local),
                until: Some(10),
            }),
            signer,
        )
    };
    let ok = vec![(ph, pair.clone()), (grant(tunlion_objects::Verb::Files, local).hash(), grant(tunlion_objects::Verb::Files, local))];
    assert!(join_objects_ok(&ok, &ok, local, peer, &["files"]).is_ok());
    let mut peer_signed = ok.clone();
    let g = grant(tunlion_objects::Verb::Files, peer);
    peer_signed.push((g.hash(), g));
    assert!(join_objects_ok(&peer_signed, &peer_signed, local, peer, &["files"]).is_err(), "a peer-signed grant");
    let mut wider = ok.clone();
    let g = grant(tunlion_objects::Verb::Shell, local);
    wider.push((g.hash(), g));
    assert!(join_objects_ok(&wider, &wider, local, peer, &["files"]).is_err(), "a grant beyond the allowed verbs");
    let mut foreign = ok.clone();
    let e = sign(Object::Enrol { device: peer, until: Some(10), name: None }, local);
    foreign.push((e.hash(), e));
    assert!(join_objects_ok(&foreign, &foreign, local, peer, &["files"]).is_err(), "an enrol");
    // A revoke is only of this device's own earlier grant to the other side.
    let earlier = grant(tunlion_objects::Verb::Shell, local);
    let mut revoking = ok.clone();
    let r = sign(Object::Revoke { grant: earlier.hash() }, local);
    revoking.push((r.hash(), r));
    let mut store = revoking.clone();
    store.push((earlier.hash(), earlier));
    assert!(join_objects_ok(&revoking, &store, local, peer, &["files"]).is_ok(), "revoking its own earlier grant");
    let stray = sign(Object::Revoke { grant: [7u8; 32] }, local);
    let mut bad = ok.clone();
    bad.push((stray.hash(), stray));
    assert!(join_objects_ok(&bad, &bad, local, peer, &["files"]).is_err(), "a revoke of anything else");
    // A grant on something other than this device.
    let elsewhere = sign(
        Object::Grant(Grant {
            accounts: None,
            intro: Some(ph),
            from: Grantee::Device(peer),
            verb: GrantVerb::Use(tunlion_objects::Verb::Files),
            target: Target::Device([9u8; 32]),
            until: Some(10),
        }),
        local,
    );
    let mut off = ok.clone();
    off.push((elsewhere.hash(), elsewhere));
    assert!(join_objects_ok(&off, &off, local, peer, &["files"]).is_err(), "a grant on another device");
}

/// #211: the ready banner means the control socket ACCEPTS. A client that
/// connects the instant the banner line appears (a mint arming the enrollment
/// room, the desktop app, a test) is never refused. The daemon's stdout is read
/// line by line; on the banner line the test connects at once, and again to ask
/// `status` over it.
#[test]
fn the_up_banner_means_the_control_socket_accepts() {
    use std::io::{BufRead, BufReader};
    // The control channel's own transport: a unix socket, or the named pipe
    // that up serves on Windows.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();
    // Each round is a fresh, set-up config dir: a daemon needs an identity.
    for round in 0..3 {
        let dir = h.work_dir.join(format!("banner{round}"));
        std::fs::create_dir_all(&dir).unwrap();
        let setup = Command::new(&bin)
            .env("TUNLION_CONFIG_DIR", &dir)
            .args(["setup", "--name", &format!("banner{round}"), "--posture", "files", "--phrase-out"])
            .arg(h.work_dir.join(format!("banner{round}-recovery.txt")))
            .arg("--yes")
            .output()
            .expect("setup");
        assert!(setup.status.success(), "setup: {}", String::from_utf8_lossy(&setup.stderr));
        let mut child = Command::new(&bin)
            .env("TUNLION_CONFIG_DIR", &dir)
            .env("TUNLION_L3_USERSPACE", "1")
            .env("TUNLION_NAME", format!("banner{round}"))
            .args(["up", "--userspace", "--server", &server, "--dir"])
            .arg(dir.join("drops"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn daemon");
        let sock = dir.join("control.sock");
        let mut seen_banner = false;
        let mut connected = None;
        let stdout = child.stderr.take().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            eprintln!("[banner{round}] {line}");
            if line.contains("tunlion up,") {
                seen_banner = true;
                connected = Some(rt.block_on(tunlion_client::ControlStream::connect(&sock)).map(|_| ()));
                break;
            }
            if std::time::Instant::now() > deadline {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(seen_banner, "round {round}: the daemon never printed its banner");
        assert!(
            matches!(connected, Some(Ok(()))),
            "round {round}: a client that connected the instant the banner appeared was refused: {connected:?}"
        );
    }
}

/// #210/advisor invariant, restated. It was: "a full join writes nothing into
/// either access store" (both stores byte-identical). A join now records its
/// introduction, so it is: a join adds only locally signed objects; the
/// joiner's grant toward the inviter is a fixed default, never taken from
/// anything the inviter or owner signed. Concretely, on each side every object
/// the join added is signed by that side's own device key, and is a `Pair` for
/// the other side's key, a grant naming that pair, or a revoke by this device;
/// nothing the other side signed is in either store; the inviter's grants are
/// within what the invitation carries; the joiner's is files only. The join
/// must actually RUN (the joiner ends up with a device cert), so a no-op join
/// cannot read as a pass.
#[test]
// Windows has no daemon control channel yet (#205, open): `up` creates no
// control.sock there, so the enrollment room this cell needs can never be
// armed and the join has nothing to claim. That is a filed product gap, not a
// flake, and no harness change can make this cell pass on Windows; only #205
// can. Ignored there BY NAME so the matrix stays meaningful and the gap stays
// visible, the same convention as the #31 cell below. It runs and passes on
// Linux and macOS. Remove this attribute when #205 lands.
#[cfg_attr(windows, ignore = "#205: no daemon control channel on Windows, so the enrollment room cannot be armed")]
fn join_does_not_change_the_access_store() {
    let mut h = Harness::new();
    let bin = h.filament_bin().to_path_buf();
    let server = h.server_url();

    let joiner = clean_joiner_dir(&h, "joiner");
    let issuer_log = access_log(&h.a_dir);
    let joiner_log = access_log(&joiner);

    // The issuer has an access store before the ceremony.
    access_root(&bin, &h.a_dir);
    let issuer_before = sha256_file(&issuer_log)
        .unwrap_or_else(|| panic!("issuer access log absent after setup: {}", issuer_log.display()));

    // Start the issuer daemon: the join claim needs the armed enrollment room.
    let (child_a, log_a) = spawn_daemon_inner(&bin, &server, "test-a", &h.a_dir);
    h.daemon_a = Some(child_a);
    h.daemon_a_log = log_a;

    // #211 is fixed (the banner waits for the control socket; see
    // `the_up_banner_means_the_control_socket_accepts`). This wait only keeps the
    // cell from racing the file before the first check below.
    let ctl_sock = h.a_dir.join("control.sock");
    assert!(
        wait_for_file(&ctl_sock, Duration::from_secs(30)),
        "issuer daemon control socket never appeared: {}. The enrollment room \
         could not be armed, so the join cannot run (see #211).",
        ctl_sock.display()
    );
    std::thread::sleep(Duration::from_millis(500));

    // Mint an invitation. Minting is a local act (signing + printing) and must
    // not touch the issuer's cap store either. If the arm failed (the daemon
    // was not ready, or #205's Windows stub), the mint says so and this test
    // stops HERE with a clear message instead of failing 60s later at the join.
    let invite_file = h.work_dir.join("inv-cap-store.txt");
    let mint = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &h.a_dir)
        .args(["--server", &server, "add", "--for", "joiner", "--out"])
        .arg(&invite_file)
        .arg("--yes")
        .output()
        .expect("mint invitation");
    let mint_stderr = String::from_utf8_lossy(&mint.stderr);
    assert!(
        mint.status.success(),
        "mint failed: {mint_stderr}"
    );
    assert!(
        !mint_stderr.contains("cannot be claimed"),
        "UNCLASSIFIED: the mint did not arm the enrollment room (stderr says \
         the invitation 'cannot be claimed yet'). This run cannot exercise the \
         join. stderr: {mint_stderr}"
    );
    let issuer_after_mint = sha256_file(&issuer_log).unwrap();
    assert_eq!(
        issuer_after_mint, issuer_before,
        "minting an invitation must not change the issuer's access store"
    );
    let issuer_hashes_before = store_hashes(&h.a_dir);

    // The joiner starts clean: no access store, no identity.
    assert!(!joiner_log.exists(), "clean joiner must have no access store");

    // Full join ceremony. The joiner must actually complete it (device cert
    // written), or the invariant below is vacuous. The joiner's transport env
    // matches the issuer daemon's (direct enabled, same candidate policy) so
    // the enrollment link has the same chances the transfer path does; without
    // it the joiner can end up with only a STUN srflx candidate and ICE fails.
    let loopback_only = std::env::var("TUNLION_DIRECT_LOOPBACK_ONLY").unwrap_or_else(|_| "1".into());
    let join = spawn_captured({
        let mut c = Command::new(&bin);
        c.env("TUNLION_CONFIG_DIR", &joiner)
            .env("TUNLION_DIRECT", "1")
            .env("TUNLION_DIRECT_LOOPBACK_ONLY", &loopback_only)
            .env("TUNLION_L3_USERSPACE", "1")
            .args(["--server", &server, "join", "--invite-file"])
            .arg(&invite_file)
            .arg("--name")
            .arg("joiner")
            .arg("--yes");
        c
    })
    .expect("join spawn")
    .wait_until(Duration::from_secs(120));
    let joined_cert = joiner.join("identity").join("device-cert.json");
    assert!(
        joined_cert.exists(),
        "the join did not run: no device cert written for the joiner.\n\
         join stdout: {}\njoin stderr: {}",
        join.stdout, join.stderr
    );

    let issuer_key = overlay_key(&h.a_dir);
    let joiner_key = overlay_key(&joiner);
    // ISSUER: only its own introduction of the joiner, within the invitation
    // (a device invitation, `add --for joiner`, carries transfer only: files).
    let added = added_objects(&h.a_dir, &issuer_hashes_before);
    let all = added_objects(&h.a_dir, &Default::default());
    if let Err(why) = join_objects_ok(&added, &all, issuer_key, joiner_key, &["files"]) {
        panic!("the join added to the issuer's store something other than its own introduction: {why}");
    }
    // JOINER: only its own introduction of the inviter, files and nothing else.
    let added = added_objects(&joiner, &Default::default());
    if let Err(why) = join_objects_ok(&added, &added, joiner_key, issuer_key, &["files"]) {
        panic!("the join added to the joiner's store something other than its own introduction: {why}");
    }
    // Denied arm: nothing either side signed is in the other's store.
    for (dir, other) in [(&h.a_dir, joiner_key), (&joiner, issuer_key)] {
        let ps = filament_peerloop::access_store::PersistentAccessStore::open(dir).unwrap();
        let theirs = tunlion_objects::PublicKey::ed25519(other);
        assert!(
            ps.store().iter().all(|(_, s)| s.signer != theirs),
            "an object the other side signed landed in {}",
            dir.display()
        );
    }

}

/// A daemon line is read through the drain thread, never off a snapshot.
#[cfg(test)]
mod drained_log_tests {
    use super::*;

    fn child_that_logs(line: &str) -> Child {
        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", &format!("echo {line} 1>&2")]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", &format!("echo '{line}' >&2")]);
            c
        };
        command.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn")
    }

    /// The child writes its line and exits before the test reads the log, as
    /// the daemon wrote the exec's placement before `tunlion exec` returned.
    /// While the drain thread cannot store it yet (here: the log is held), a
    /// snapshot misses the line, which is how run 52295902784 read "the exec
    /// did not cross A's control channel" for an exec that did. The
    /// drain-aware read finds it.
    #[test]
    fn a_line_written_before_the_client_returned_is_found_although_the_drain_is_behind() {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let held = log.lock().unwrap();
        let mut child = child_that_logs("warm-exec: placed on test-b");
        drain_daemon_stderr(child.stderr.take().unwrap(), "drain-test".into(), log.clone());
        assert!(child.wait().expect("child").success());
        let snapshot = held.join("\n");
        drop(held);
        assert!(!snapshot.contains("placed on"), "the drain stored a line through a held log");
        assert!(
            daemon_logged(&log, |l| l.contains("warm-exec: placed on test-b")),
            "a line the daemon wrote before the client returned was not found"
        );
    }

    /// An absence read off a snapshot passes falsely: the daemon wrote "moved"
    /// before the placement, the drain has stored neither (here: the log is
    /// held), and the snapshot reads "not moved". Read up to the drained
    /// placement, the same log says A had moved.
    #[test]
    fn an_absence_is_read_only_up_to_a_drained_ordering_point() {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let held = log.lock().unwrap();
        let mut command = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo verdict new route=direct-quic 1>&2 && echo placed route=webrtc 1>&2"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo 'verdict new route=direct-quic' >&2; echo 'placed route=webrtc' >&2"]);
            c
        };
        let mut child = command.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn");
        drain_daemon_stderr(child.stderr.take().unwrap(), "absence-test".into(), log.clone());
        assert!(child.wait().expect("child").success());
        let moved = |l: &str| l.contains("route=direct-quic");
        let snapshot_says_absent = !held.iter().any(|l| moved(l));
        drop(held);
        assert!(snapshot_says_absent, "the drain stored a line through a held log");
        assert_eq!(
            daemon_not_logged_before(&log, moved, |l| l.contains("placed route=webrtc")),
            Some(false),
            "a line written before the ordering point was read as absent"
        );
    }

    /// Source guard: no test in this file decides a daemon line off a
    /// snapshot of its log, present or absent.
    #[test]
    fn no_test_reads_a_daemon_line_off_a_snapshot() {
        let src = tunlion_source_scan::source!("capability_harness.rs");
        let body = &src[..src.find("mod drained_log_tests").expect("this module")];
        for snapshot_read in [
            "daemon_log.lines()",
            "daemon_log.contains(",
            "b_log.contains(",
            "daemon_log\n        .lines()",
            "daemon_a_log.lock().unwrap().iter()",
            "daemon_b_log.lock().unwrap().iter()",
        ] {
            assert!(!body.contains(snapshot_read), "a daemon line is read off a snapshot (`{snapshot_read}`): use daemon_logged, or daemon_not_logged_before for an absence");
        }
    }
}
