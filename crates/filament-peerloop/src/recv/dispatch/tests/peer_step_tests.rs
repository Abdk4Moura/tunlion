use super::*;
use crate::host::NoLog;

/// The daemon survives a peer's failure: the step is skipped, not the loop.
#[test]
fn daemon_skips_a_failed_peer_step() {
    let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"));
    assert!(matches!(
        peer_step(true, "p1", "adoption", r, &NoLog),
        Ok(None)
    ));
}

/// A one-shot receive still fails, with the very error it met (no added
/// context: the exit-code taxonomy classifies on that text).
#[test]
fn one_shot_keeps_the_error_unchanged() {
    let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"))
        .context("direct fallback adoption failed for peer p1 on receive path");
    let e = peer_step(false, "p1", "adoption", r, &NoLog).unwrap_err();
    assert_eq!(
        format!("{e:#}"),
        "direct fallback adoption failed for peer p1 on receive path: ICE config: no answer within 3s"
    );
}

/// The daemon's skip line goes to the injected sink, not to a terminal.
#[test]
fn a_skipped_step_is_logged_to_the_sink() {
    let log = crate::host::VecLog::new();
    let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"));
    assert!(matches!(
        peer_step(true, "p1", "adoption", r, &log),
        Ok(None)
    ));
    let lines = log.take();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, crate::host::Level::Debug);
    assert!(
        lines[0]
            .1
            .contains("PEER-STEP-FAILED peer=p1 step=adoption"),
        "{:?}",
        lines[0].1
    );
}

/// Success passes the value through in both modes.
#[test]
fn success_passes_through() {
    assert!(matches!(
        peer_step(true, "p1", "adoption", Ok(true), &NoLog),
        Ok(Some(true))
    ));
    assert!(matches!(
        peer_step(false, "p1", "adoption", Ok(false), &NoLog),
        Ok(Some(false))
    ));
}
