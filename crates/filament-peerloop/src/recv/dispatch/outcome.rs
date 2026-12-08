//! How a receive ends: the typed dispatch failures, the deadline and
//! quiet-exit rules, the `--expect-sha256` checks, and the PAKE expiry line.

use super::*;

/// A dispatch failure that carries the host's exit class without naming a
/// process exit code. The CLI adapter maps these onto its own taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchFailureKind {
    Usage,
    Unreachable,
}

#[derive(Debug)]
pub struct DispatchFailure {
    pub kind: DispatchFailureKind,
    pub message: String,
}

impl std::fmt::Display for DispatchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for DispatchFailure {}

/// Why a code receive ended with no sender authenticated. "Older version" was
/// said for every expiry, including when other codes' senders sharing the room
/// ran their (current) ceremonies at us. Say it only when no peer ran one. Pure.
pub fn recv_pake_expired_message(any_pake_heard: bool, budget_secs: u64) -> String {
    if any_pake_heard {
        format!(
            "no device in the sender's room completed the encrypted handshake for this code within {budget_secs}s: \
             the code may be mistyped, or its sender stopped waiting. Nothing was received; ask for a FRESH code."
        )
    } else {
        "the other device uses an older version and can't send securely over a code. Update it (or this CLI) so the transfer runs the encrypted handshake. Nothing was received.".to_string()
    }
}

/// Whether a receive that has finished its files may start its quiet exit, and
/// the line it prints. Pure. `idle` = nothing in flight and no question open.
/// A one-time CODE receive also ends while its sender is still connected: a
/// browser keeps its tab and link open after the files are acked, so waiting for
/// the link to go (the rule for everyone else) waited forever (launch matrix B03).
pub fn quiet_exit_reason(
    completed: usize,
    keep_open: bool,
    idle: bool,
    links_clear: bool,
    code_only: bool,
) -> Option<&'static str> {
    if completed == 0 || keep_open || !idle {
        return None;
    }
    if links_clear {
        Some("  (peer-left never arrived, exiting on quiet)")
    } else if code_only {
        Some("  (the sender is still connected but sent nothing more; a code receive ends here, add --keep-open to wait for more files)")
    } else {
        None
    }
}

/// Whether a one-shot receive has waited past its deadline with nothing kept.
/// Pure so the boundary is testable without a socket. No timeout (or 0) means
/// "wait without limit"; anything already received means the deadline no
/// longer applies, because the transfer happened.
pub fn receive_timed_out(elapsed: Duration, timeout: Option<Duration>, completed: usize) -> bool {
    completed == 0 && timeout.is_some_and(|d| !d.is_zero() && elapsed >= d)
}

/// The real producer of an invalid `--expect-sha256` failure.
pub fn validate_expect_sha256(value: Option<&str>) -> Result<()> {
    match value {
        Some(expected) if !valid_sha256(expected) => Err(anyhow::Error::new(DispatchFailure {
            kind: DispatchFailureKind::Usage,
            message: "--expect-sha256 must be exactly 64 hexadecimal characters".into(),
        })),
        _ => Ok(()),
    }
}

/// The refusal a one-shot receive records for a sender it cut at bind
/// (frozen or removed in this device's access store). Pure.
pub fn cut_sender_refusal(sender: &str) -> String {
    format!("declined everything from '{sender}': device revoked (frozen or removed in this device's access store)")
}

/// A one-shot receive's refusal of a peer whose identity proof is of another
/// tunlion version (`recv::identity::proof_version_mismatch`): the line says
/// which side to update, classed Denied (the refused-peer exit). The reason
/// token in `--json` is `peer-version`.
pub fn note_version_refusal(report: &crate::recv::report::RecvReport, shown: &str, why: &str) {
    report.note_refused(shown, 0, "peer-version", why, crate::recv::report::RefusalClass::Denied);
}

/// The real producer of the one-shot "nothing arrived" failure.
pub fn receive_timeout_failure(secs: u64) -> DispatchFailure {
    DispatchFailure {
        kind: DispatchFailureKind::Unreachable,
        message: format!("nothing arrived within {secs}s: no sender offered a transfer"),
    }
}

pub(super) fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && hex::decode(value).is_ok_and(|digest| digest.len() == 32)
}

pub(super) fn sha256_matches(expected: &str, offered: Option<&str>) -> bool {
    let (Ok(expected), Some(offered)) = (hex::decode(expected), offered) else {
        return false;
    };
    expected.len() == 32
        && hex::decode(offered).is_ok_and(|offered| offered.len() == 32 && offered == expected)
}

/// CLI process adapter. The driver below returns after its owned cleanup;
/// only this adapter translates cancellation into the CLI signal exit policy.

// ---- moved from recv_driver/recv_run ----

/// The shared cancellation error.
pub fn cancelled() -> anyhow::Error {
    anyhow::anyhow!("cancelled")
}

#[cfg(test)]
mod cut_sender_tests {
    use super::cut_sender_refusal;
    use crate::recv::report::{OutcomeKind, RecvReport, RefusalClass};

    /// A sender cut at bind ends a one-shot receive as a denial that says why:
    /// nothing stored, the refusal names the device and the revocation.
    #[test]
    fn a_cut_sender_is_a_denied_outcome_that_says_revoked() {
        let report = RecvReport::new();
        assert!(report.refused_outcome().is_none());
        let msg = cut_sender_refusal("test-a");
        report.note_refused("test-a", 0, "device-revoked", &msg, RefusalClass::Denied);
        let out = report.refused_outcome().expect("a refusal is an outcome");
        assert_eq!(out.kind, OutcomeKind::Denied);
        assert!(out.message.contains("declined") && out.message.contains("revoked"), "{}", out.message);
        assert!(report.since_last_refusal().is_some(), "the exit check keys on the refusal time");
    }
}
