//! Daemon readiness must come from the signalled ready edge (`ready_marker_pid`
//! / `daemon_responds` / `oneshot` listener edge), never inferred from socket-file
//! existence (`daemon_present()`) or `serve_at(..., None)` + `sleep`.
use std::path::Path;

#[test]
fn readiness_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let ctl = std::fs::read_to_string(root.join("cli/src/ctl.rs")).expect("read ctl.rs");
    assert!(
        !ctl.contains("serve_at(path.clone(), tx, None)"),
        "cli/src/ctl.rs tests must await serve_at's ready oneshot, not sleep"
    );
    let status = std::fs::read_to_string(root.join("cli/src/status_cmd.rs")).expect("read status_cmd.rs");
    assert!(
        !status.contains("daemon_present()"),
        "cli/src/status_cmd.rs must not infer readiness from control socket existence"
    );
}
