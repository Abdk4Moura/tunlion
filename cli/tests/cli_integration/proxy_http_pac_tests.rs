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

/// Test that `tunlion forward --socks` without `--http-port` disables the
/// HTTP proxy (an explicit `--http-port 0` now means ephemeral instead).
#[test]
fn proxy_http_port_omitted_disables() {
    let bin = filament_bin();

    // Start proxy with no --http-port (disabled) on an ephemeral SOCKS port,
    // then kill it after a moment
    let mut child = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", std::env::temp_dir().join("filament-proxy-test-disabled"))
        .arg("forward")
        .arg("--socks")
        .arg("localhost:9")
        .arg("--port")
        .arg("0")
        .stdin(std::process::Stdio::null())
        .spawn()
        .expect("failed to start tunlion proxy");

    // Wait a moment for startup
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Check that it doesn't mention HTTP proxy in output
    let _ = child.kill();
    let output = child.wait_with_output().expect("failed to wait for child");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should NOT contain "HTTP CONNECT proxy" since --http-port was omitted
    assert!(
        !stderr.contains("HTTP CONNECT proxy"),
        "Expected no HTTP proxy message when http_port=0, got: {}",
        stderr
    );
}

/// Test that PAC file from live proxy contains the correct SOCKS5 port.
/// This is a real end-to-end test that starts the proxy and queries it.
/// Hermetic: both ports are kernel-assigned (`--port 0 --http-port 0`) and
/// read back from the proxy's own startup banner, so no guessed port is
/// ever bound by the test and then raced by another process. Readiness is
/// the banner itself (printed only after both listeners are bound), then
/// the PAC answer.
#[test]
fn pac_file_returns_correct_socks_port() {
    let bin = filament_bin();
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let config_dir = std::env::temp_dir().join(format!("tunlion-pac-test-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&config_dir).unwrap();
    let banner_path = config_dir.join("proxy.banner");
    let banner_file = std::fs::File::create(&banner_path).expect("create banner file");

    let mut child = Command::new(&bin)
        .env("TUNLION_CONFIG_DIR", &config_dir)
        .arg("forward")
        .arg("--socks")
        .arg("localhost:9")
        .arg("--port")
        .arg("0")
        .arg("--http-port")
        .arg("0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(banner_file.try_clone().expect("clone banner file")))
        .stderr(std::process::Stdio::from(banner_file))
        .spawn()
        .expect("failed to start tunlion proxy");

    // Both listeners are bound before their banners print, so the ports in
    // the banner are the ports answering. Poll the banner file, bounded.
    let banner_port = |banner: &str, marker: &str| -> Option<u16> {
        let at = banner.find(marker)? + marker.len();
        let digits: String = banner[at..].chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    };
    let started = std::time::Instant::now();
    let (socks_port, http_port);
    let mut banner = String::new();
    loop {
        banner = std::fs::read_to_string(&banner_path).unwrap_or_default();
        let socks = banner_port(&banner, "SOCKS5 proxy on 127.0.0.1:");
        let http = banner_port(&banner, "PAC file: http://127.0.0.1:");
        if let (Some(s), Some(h)) = (socks, http) {
            socks_port = s;
            http_port = h;
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            let _ = std::fs::remove_dir_all(&config_dir);
            panic!("the proxy exited early: {status}\nbanner:\n{banner}");
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "no proxy banner within 30 s\nbanner:\n{banner}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_ne!(socks_port, 0, "banner must name the bound SOCKS port:\n{banner}");
    assert_ne!(http_port, 0, "banner must name the bound HTTP port:\n{banner}");

    let pac_url = format!("http://127.0.0.1:{http_port}/proxy.pac");
    let mut pac_content = String::new();
    let mut last_curl = String::from("curl never ran");
    while started.elapsed() < std::time::Duration::from_secs(30) {
        let output = std::process::Command::new("curl")
            .args(["-sS", "--max-time", "5"])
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
    let waited = started.elapsed();
    let _ = std::fs::remove_dir_all(&config_dir);
    let pac_content = format!("{pac_content}\n(after {waited:?}; {last_curl})");

    // PAC must contain the ACTUAL bound SOCKS port from the banner, not a hardcoded 1080
    assert!(
        pac_content.contains(&format!("SOCKS5 127.0.0.1:{socks_port}")),
        "PAC should contain 'SOCKS5 127.0.0.1:{socks_port}' (bound port), got: {}",
        pac_content
    );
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
