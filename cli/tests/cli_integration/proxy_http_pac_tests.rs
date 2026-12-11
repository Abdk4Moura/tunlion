//! Tests for HTTP CONNECT proxy and PAC file serving.
//!
//! These tests verify that `tunlion reach --socks --http-port` serves HTTP
//! CONNECT tunneling and PAC file for browser config. (The old `proxy` command
//! was folded into `reach --socks` in the 0.7.5 command-surface rework.)

use std::process::Command;

/// Get the path to the tunlion binary built with test-hooks feature.
fn filament_bin() -> std::path::PathBuf {
    // Cargo hands integration tests the exact path of the package binary it
    // built. Deriving it from `current_exe` assumed a `target/debug/tunlion`
    // that only exists when some earlier step happened to build it.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

/// Test that `tunlion reach --help` shows the --http-port flag.
#[test]
fn proxy_help_shows_http_port_flag() {
    let bin = filament_bin();

    let output = Command::new(&bin)
        .arg("forward")
        .arg("--help")
        .output()
        .expect("failed to execute tunlion");

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("--http-port"),
        "Expected --http-port flag in help output, got: {}",
        &stdout[..stdout.len().min(500)]
    );
}

/// Test that `tunlion reach --socks --http-port 0` disables HTTP proxy.
#[test]
fn proxy_http_port_zero_disables() {
    let bin = filament_bin();

    // Start proxy with http-port=0 (disabled), then kill it after a moment
    let mut child = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", std::env::temp_dir().join("filament-proxy-test-disabled"))
        .arg("forward")
        .arg("--socks")
        .arg("localhost:9")
        .arg("--http-port")
        .arg("0")
        .arg("--port")
        .arg("19999")
        .stdin(std::process::Stdio::null())
        .spawn()
        .expect("failed to start tunlion proxy");

    // Wait a moment for startup
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Check that it doesn't mention HTTP proxy in output
    let _ = child.kill();
    let output = child.wait_with_output().expect("failed to wait for child");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should NOT contain "HTTP CONNECT proxy" since http_port=0
    assert!(
        !stderr.contains("HTTP CONNECT proxy"),
        "Expected no HTTP proxy message when http_port=0, got: {}",
        stderr
    );
}

/// A port nothing listens on now: bound once, then released.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port").local_addr().unwrap().port()
}

/// Test that PAC file from live proxy contains the correct SOCKS5 port.
/// This is a real end-to-end test that starts the proxy and queries it.
/// Hermetic: its own ports and config dir, and a readiness poll bounded at
/// 30 s (startup measured at about 24 ms) instead of a fixed sleep.
#[test]
fn pac_file_returns_correct_socks_port() {
    let bin = filament_bin();
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let config_dir = std::env::temp_dir().join(format!("tunlion-pac-test-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&config_dir).unwrap();
    let stderr_path = config_dir.join("forward.stderr");

    // free_port releases what it bound before the proxy binds it, and many test
    // processes pick ports at the same time, so another process can end up on the
    // port this one chose (seen on Windows: the proxy printed its banner on the
    // port and curl got no PAC for the whole deadline). Each attempt therefore
    // picks fresh ports, and the log keeps what every attempt saw, so a failure
    // says whether the port was refused, reset or silent instead of showing an
    // empty PAC. Three attempts of 12 s end a pass the moment the PAC answers.
    let mut socks_port;
    let mut pac_content = String::new();
    let mut stderr = String::new();
    let mut log = String::new();
    let mut attempts = 0;
    let started = std::time::Instant::now();
    loop {
        attempts += 1;
        socks_port = free_port();
        while socks_port == 1080 {
            socks_port = free_port(); // Never the default: this catches a hardcoded 1080
        }
        // The two listeners must differ.
        let mut http_port = free_port();
        while http_port == socks_port {
            http_port = free_port();
        }
        let mut child = Command::new(&bin)
            .env("TUNLION_CONFIG_DIR", &config_dir)
            .arg("forward")
            .arg("--socks")
            .arg("localhost:9")
            .arg("--port")
            .arg(socks_port.to_string())
            .arg("--http-port")
            .arg(http_port.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .expect("failed to start tunlion proxy");

        // Ready when the PAC endpoint answers. The loop leaves the moment it does.
        let pac_url = format!("http://127.0.0.1:{http_port}/proxy.pac");
        let attempt_start = std::time::Instant::now();
        let mut last_curl = String::from("curl never ran");
        pac_content.clear();
        while attempt_start.elapsed() < std::time::Duration::from_secs(12) {
            let output = std::process::Command::new("curl")
                .args(["-sS", "--max-time", "2"])
                .arg(&pac_url)
                .output()
                .expect("failed to run curl");
            pac_content = String::from_utf8_lossy(&output.stdout).into_owned();
            last_curl = format!(
                "last curl {}, stderr {:?}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            if pac_content.contains("FindProxyForURL") {
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                pac_content = format!("(the proxy exited early: {status})");
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        log.push_str(&format!(
            "attempt {attempts}: ports {socks_port}/{http_port}, {:?}, {last_curl}\n",
            attempt_start.elapsed()
        ));
        if pac_content.contains("FindProxyForURL") || attempts >= 3 {
            break;
        }
    }
    let waited = started.elapsed();
    let _ = std::fs::remove_dir_all(&config_dir);
    let pac_content = format!("{pac_content}\n(after {waited:?}; {log}proxy stderr:\n{stderr})");

    // PAC must contain the ACTUAL configured SOCKS port, not hardcoded 1080
    assert!(
        pac_content.contains(&format!("SOCKS5 127.0.0.1:{socks_port}")),
        "PAC should contain 'SOCKS5 127.0.0.1:{socks_port}' (configured port), got: {}",
        pac_content
    );

    // Must NOT contain hardcoded 1080 (the old bug)
    assert!(
        !pac_content.contains("SOCKS5 127.0.0.1:1080"),
        "PAC should NOT contain hardcoded port 1080, got: {}",
        pac_content
    );

    // Must have valid PAC structure
    assert!(pac_content.contains("FindProxyForURL"), "PAC should contain FindProxyForURL");
    assert!(pac_content.contains("isPlainHostName(host)"), "PAC should send bare device names to the proxy");
    assert!(!pac_content.contains(".mesh"), "the fixed .mesh suffix is gone");
}
