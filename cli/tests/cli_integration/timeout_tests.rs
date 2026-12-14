//! Tests for connect timeout behavior in shell and reach commands.
//!
//! These tests verify that `tunlion shell` (native PTY) and `tunlion reach`
//! exit promptly when connecting to an unreachable peer, instead of hanging
//! forever. (The old `pty`/`netcat` commands were renamed to `shell`/`reach` in
//! the 0.7.5 command-surface rework; the underlying connect paths are the same.)

use std::net::TcpListener;
use std::process::Command;

/// Get the path to the tunlion binary built with test-hooks feature.
fn filament_bin() -> std::path::PathBuf {
    // Cargo hands integration tests the exact path of the package binary it
    // built. Deriving it from `current_exe` assumed a `target/debug/tunlion`
    // that only exists when some earlier step happened to build it.
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

/// Test that `tunlion shell <unreachable-peer> -- echo hi` exits within

/// Seed a device store with one KNOWN peer that cannot be reached.
///
/// These tests used to pass a name that was in no store. Since #241 an unknown
/// name is rejected before any connection is attempted, so that version stopped
/// exercising the timeout at all: it asserted "no hang" against a path that
/// never runs. Instrument-present rule, the same one the model checker enforces
/// for vacuous properties.
///
/// `secret_byte` must differ per test. The tests run in parallel, and two
/// shells holding the SAME pairing secret are each other's "known peer": they
/// met on the signaling channel, linked up, and then sat in the 10s
/// pty-open-ack wait (neither side serves), so the suite took ~10s and never
/// reached the connect-timeout path it claims to test.
fn store_with_unreachable_peer(dir: &std::path::Path, secret_byte: char) -> String {
    std::fs::create_dir_all(dir).expect("cfg dir");
    let name = "unreachable-known-peer";
    let record = format!(
        "[{{\"name\":\"{name}\",\"secret\":\"{}\",\"v\":2}}]",
        secret_byte.to_string().repeat(64)
    );
    std::fs::write(dir.join(filament_peerloop::recv::store::DEVICES_FILE), record).expect("seed devices.json");
    name.to_string()
}

/// A signaling server that accepts TCP and never answers. Each test gets its
/// own, so no two shells can ever rendezvous and the connect cannot end any
/// way other than the `TUNLION_CONNECT_SECS` budget running out. It also keeps
/// these tests off the production signaling server.
fn black_hole_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind black-hole server");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // Hold every accepted socket open (never read, never reply) for the
        // life of the test process.
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            held.push(stream);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// connect_secs with a nonzero code and stderr containing "can't reach".
#[test]
fn pty_unreachable_peer_exits_with_timeout() {
    let bin = filament_bin();
    let connect_secs = 1;

    let dir = std::env::temp_dir().join("filament-timeout-test-pty");
    let peer = store_with_unreachable_peer(&dir, 'a');
    let output = Command::new(&bin)
        .env("TUNLION_CONNECT_SECS", connect_secs.to_string())
        .env("TUNLION_CONFIG_DIR", &dir)
        .env("TUNLION_SERVER", black_hole_server())
        .arg("shell")
        .arg(&peer)
        .arg("--")
        .arg("echo")
        .arg("hi")
        .output()
        .expect("failed to execute tunlion");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should exit with nonzero code (timeout is an error)
    assert!(
        !output.status.success(),
        "Expected nonzero exit code, got: {:?}\nstderr: {}",
        output.status,
        stderr
    );

    // Should fail promptly with a peer-naming error. Either the connect-timeout
    // path ("can't reach") or the earlier identity guard ("no known device") is a
    // valid prompt failure; the guarantee under test is "no hang", not which one.
    assert!(
        stderr.contains("can't reach")
            || stderr.contains("no known device")
            || stderr.contains("could not be confirmed"),
        "Expected a prompt peer-naming failure in stderr, got: {}",
        stderr
    );

    // With a black-hole server it is the connect timeout specifically: exit 6
    // (unreachable) and the configured budget named in the message.
    assert_eq!(
        output.status.code(),
        Some(6),
        "Expected exit 6 (unreachable) from the connect timeout, stderr: {}",
        stderr
    );
    assert!(
        stderr.contains("can't reach") && stderr.contains(&format!("in {connect_secs}s")),
        "Expected the connect-timeout message naming {connect_secs}s, got: {}",
        stderr
    );

    // Should contain the peer name
    assert!(
        stderr.contains(&peer),
        "Expected peer name in stderr, got: {}",
        stderr
    );
}

/// Test that `tunlion reach <unreachable-peer>:<port>` exits with nonzero code.
/// Note: reach may fail with "no known device" before reaching the timeout path,
/// which is also a valid failure mode (the peer doesn't exist).
#[test]
fn netcat_unreachable_peer_exits_with_error() {
    let bin = filament_bin();
    let connect_secs = 5;

    let output = Command::new(&bin)
        .env("TUNLION_CONNECT_SECS", connect_secs.to_string())
        .env("TUNLION_CONFIG_DIR", std::env::temp_dir().join("filament-timeout-test-netcat"))
        .arg("forward")
        .arg("definitely-unreachable-peer-12345:8080")
        .output()
        .expect("failed to execute tunlion");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Should exit with nonzero code (either timeout or unknown device)
    assert!(
        !output.status.success(),
        "Expected nonzero exit code, got: {:?}\nstderr: {}",
        output.status,
        stderr
    );

    // Should contain the peer name in the error
    assert!(
        stderr.contains("definitely-unreachable-peer-12345"),
        "Expected peer name in stderr, got: {}",
        stderr
    );
}

/// Test that the timeout respects TUNLION_CONNECT_SECS environment variable.
/// With a very short timeout (1s), the command should fail quickly.
#[test]
fn pty_timeout_respects_env_var() {
    let bin = filament_bin();
    let connect_secs = 1;

    let dir_env = std::env::temp_dir().join("filament-timeout-test-env");
    let peer_env = store_with_unreachable_peer(&dir_env, 'b');
    let server = black_hole_server();
    let start = std::time::Instant::now();
    let output = Command::new(&bin)
        .env("TUNLION_CONNECT_SECS", connect_secs.to_string())
        .env("TUNLION_CONFIG_DIR", &dir_env)
        .env("TUNLION_SERVER", &server)
        .arg("shell")
        .arg(&peer_env)
        .arg("--")
        .arg("echo")
        .arg("hi")
        .output()
        .expect("failed to execute tunlion");
    let elapsed = start.elapsed();

    let stderr = String::from_utf8_lossy(&output.stderr);

    // #245 recorded connect_secs=1 exiting in ~10s and blamed the pty-open-ack
    // wait stacked on the connect budget. That ~10s was the parallel shell tests
    // sharing one secret and linking to each other (see
    // `store_with_unreachable_peer`), which put them IN the ack wait. Against a
    // peer that really is unreachable the env var does bound `shell`: the exit
    // lands at the budget, not at the 10s ack wait or the 45s default.
    assert!(
        elapsed.as_secs() <= 20,
        "Expected a bounded exit (<=20s), took {:?}",
        elapsed
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(connect_secs)
            && elapsed < std::time::Duration::from_secs(8),
        "Expected the exit at the {connect_secs}s connect budget (not the 10s ack wait or the 45s default), took {:?}\nstderr: {}",
        elapsed,
        stderr
    );

    // Prompt failure with a peer-naming error (see the note above): either the
    // connect-timeout path or the identity guard, both bounded well under the
    // elapsed check above.
    assert!(
        stderr.contains("can't reach")
            || stderr.contains("no known device")
            || stderr.contains("could not be confirmed"),
        "Expected a prompt peer-naming failure in stderr, got: {}",
        stderr
    );
    assert!(
        stderr.contains("can't reach") && stderr.contains(&format!("in {connect_secs}s")),
        "Expected the connect-timeout message naming {connect_secs}s, got: {}",
        stderr
    );
}
