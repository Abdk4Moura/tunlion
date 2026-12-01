//! `tunlion dashboard --json` started by a program with a piped stdin ends
//! when that stdin closes (the program went away), on every OS: it exits
//! within about 2 s and nothing listens on its port any more.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

#[test]
fn dashboard_json_exits_when_its_stdin_closes() {
    let dir = std::env::temp_dir().join(format!("tunlion-dash-stdin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cfg")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let cmd = |args: &[&str]| {
        let mut c = Command::new(bin());
        c.env("TUNLION_CONFIG_DIR", dir.join("cfg"))
            .env("HOME", dir.join("home"))
            .env("TUNLION_NONINTERACTIVE", "1")
            .args(args);
        c
    };
    let rec = dir.join("rec.txt");
    let init = cmd(&["init", "--name", "dashstdin", "--recovery-file", rec.to_str().unwrap(), "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));

    let mut child = cmd(&["dashboard", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).expect("one JSON line");
    let port = v["port"].as_u64().unwrap() as u16;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok(), "it listens before");

    // The parent goes away: its end of the pipe closes.
    drop(child.stdin.take());
    let t0 = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break Some(st);
        }
        if t0.elapsed() > Duration::from_millis(2500) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let took = t0.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.unwrap_or_else(|| panic!("still running {took:?} after its stdin closed"));
    assert!(status.success(), "it should end cleanly, got {status:?}");
    assert!(
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err(),
        "port {port} still accepts connections after it exited"
    );
}
