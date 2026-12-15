//! Daemon/listener readiness in tests and non-daemon waits must come from the
//! signalled ready edge (`oneshot` listener edge), never `serve_at(..., None)` + `sleep`.
use std::path::Path;

#[test]
fn readiness_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let ctl = std::fs::read_to_string(root.join("cli/src/ctl.rs")).expect("read ctl.rs");
    assert!(
        !ctl.contains("serve_at(path.clone(), tx, None)"),
        "cli/src/ctl.rs tests must await serve_at's ready oneshot, not sleep"
    );
    let exec_send = std::fs::read_to_string(root.join("cli/src/exec_send.rs")).expect("read exec_send.rs");
    assert!(
        !exec_send.contains("EXEC_PEER_SILENT"),
        "cli/src/exec_send.rs must not keep a local silence timer instead of the link verdict"
    );
    let l2 = std::fs::read_to_string(root.join("cli/src/l2.rs")).expect("read l2.rs");
    assert!(
        !l2.contains("let tick = (deadline - now).min(Duration::from_millis(250));")
            && !l2.contains("never presented a certificate"),
        "cli/src/l2.rs must bound by link death/close, not a fixed 10s deadline"
    );
}
