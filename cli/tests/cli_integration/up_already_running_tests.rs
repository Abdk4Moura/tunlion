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
    let (c, _, e) = run(&dir, &["init", "--name", "uptwice", "--recovery-file", rec.to_str().unwrap(), "--yes"], Duration::from_secs(60));
    assert_eq!(c, Some(0), "init failed: {e}");
    let (c, _, e) = run(&dir, &["--server", server, "up", "--detach"], Duration::from_secs(60));
    assert_eq!(c, Some(0), "up --detach failed: {e}");

    let t0 = Instant::now();
    // A plain second `up`, no flags: nothing to compare with the running
    // daemon's settings. (With flags given, a platform that cannot read the
    // daemon's settings, Windows, answers 10, "flags not applied".)
    //
    // `up --detach` returns only once the daemon's loop has answered a
    // control request (its ready edge, signalled on the inherited ready
    // pipe), so this following `up` is answered by that same loop at once:
    // exit 16 every time, no retry. A 15 here is the bug this test pins.
    let (code, out, err) = run(&dir, &["up"], Duration::from_secs(30));
    let took = t0.elapsed();
    let _ = run(&dir, &["down", "--yes"], Duration::from_secs(60));
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(code, Some(16), "a second `up` must exit 16 at once, not follow the log and not 15 (took {took:?})\nstdout: {out}\nstderr: {err}");
    assert!(err.contains("a daemon is already running (pid "), "{err}");
    assert!(err.contains("tunlion status") && err.contains("tunlion down --yes") && err.contains("tunlion logs -f"), "{err}");
    assert!(!err.contains("following its log"), "{err}");
}
