//! A plain `up` over a daemon that already serves this config directory exits
//! at once with 16 and says what to do, instead of following the daemon's log
//! until ctrl-c (a script running `up` twice used to hang).

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

/// Run `tunlion args` in `dir` (config and HOME), killing it after `limit`.
/// (exit code, None if it had to be killed; stdout; stderr)
fn run(dir: &std::path::Path, args: &[&str], limit: Duration) -> (Option<i32>, String, String) {
    let mut child = Command::new(bin())
        .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
        .env("HOME", dir.join("home"))
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run tunlion");
    let start = Instant::now();
    let code = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st.code();
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let out = child.wait_with_output().unwrap();
    (code, String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn up_over_a_running_daemon_exits_16_and_does_not_follow_its_log() {
    let dir = std::env::temp_dir().join(format!("tunlion-up-twice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cfg")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    // A server nobody answers on: the daemon runs and serves this config dir
    // without reaching anything.
    let server = "http://127.0.0.1:9";
    let rec = dir.join("rec.txt");
    let (c, _, e) = run(&dir, &["setup", "--name", "uptwice", "--posture", "files", "--phrase-out", rec.to_str().unwrap(), "--yes"], Duration::from_secs(60));
    assert_eq!(c, Some(0), "init failed: {e}");
    let (c, _, e) = run(&dir, &["--server", server, "up", "--detach"], Duration::from_secs(60));
    assert_eq!(c, Some(0), "up --detach failed: {e}");

    let t0 = Instant::now();
    // A plain second `up`, no flags: nothing to compare with the running
    // daemon's settings. (With flags given, a platform that cannot read the
    // daemon's settings, Windows, answers 10, "flags not applied".)
    //
    // `up --detach` returns when the daemon has started, not when its loop
    // answers. On a loaded machine a fresh daemon can take longer than the
    // second `up` waits for an answer, and that `up` then says 15 ("running but
    // not responding"), which is right for a daemon that does not answer and
    // says nothing about this test's subject. Only that exit is retried, for up
    // to a minute; every other result, and the last one, is judged below.
    let mut tries = 0;
    let (code, out, err) = loop {
        tries += 1;
        let r = run(&dir, &["up"], Duration::from_secs(30));
        if r.0 == Some(15) && t0.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        break r;
    };
    let took = t0.elapsed();
    let _ = run(&dir, &["down", "--yes"], Duration::from_secs(60));
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(code, Some(16), "a second `up` must exit 16, not follow the log (took {took:?}, {tries} tries)\nstdout: {out}\nstderr: {err}");
    assert!(err.contains("a daemon is already running (pid "), "{err}");
    assert!(err.contains("tunlion status") && err.contains("tunlion down --yes") && err.contains("tunlion logs -f"), "{err}");
    assert!(!err.contains("following its log"), "{err}");
}
