//! THE shape of an answer to a request made of tunlion: the daemon over its
//! control socket (the CLI and the app's core, through `tunlion_client`), or
//! the CLI run for its `--json` (the desktop, through
//! `tunlion_desktop_common::run_json`).
//!
//! Three outcomes, never fewer: it answered with a value, it answered with a
//! refusal that carries its own sentence, or no answer came, with the reason.
//! An `Option` or a `bool` folds "no daemon", "it timed out" and "it could
//! not be read" into "it said no" or "there is nothing there", and each caller
//! then guessed which: the tray told a person "no grant to extend here" when
//! the CLI had only timed out, and `mount` counted a refusal as mounted.
//!
//! This file stands alone (std only, no `crate::`): the desktop includes it by
//! path (desktop/common/src/lib.rs, desktop/scripts/check-deps.py).

/// The one answer to a request made of tunlion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonReply<T, R = String> {
    /// It answered, with this value.
    Answered(T),
    /// It answered no; the refusal carries its own words.
    Refused(R),
    /// No answer came; this says why. Never read as a no or as empty.
    NoAnswer(NoAnswer),
}

/// Why no answer came to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    /// Nothing serves the control socket: the daemon is not running.
    NotRunning,
    /// The daemon was not asked: the operator turned its use off
    /// (`TUNLION_NO_WARM_REUSE=1`).
    NotUsed,
    /// The program that answers could not be started (the desktop runs the
    /// CLI; it is missing or not runnable).
    CouldNotStart,
    /// It was asked and said nothing in the time allowed.
    TimedOut,
    /// The daemon said it holds the request for a link in flight, and no
    /// answer followed by the deadline it stated (`answer_within_ms`) plus
    /// `tunlion_client::HELD_ANSWER_SLACK`.
    HeldTooLong,
    /// Something answered, but not in a form this build reads: the socket
    /// closed mid-answer, or the line was not the expected JSON (a daemon of
    /// another version).
    Mismatch,
}

/// The sentence for [`NoAnswer::HeldTooLong`].
pub const HELD_NO_ANSWER: &str =
    "the daemon held the request for a link to that device and gave no answer by the time it said it would";

impl NoAnswer {
    /// One plain sentence for a person. THE wording of every "no answer".
    pub fn sentence(self) -> &'static str {
        match self {
            NoAnswer::NotRunning => "tunlion is not running on this device",
            NoAnswer::NotUsed => "the running daemon is not used (TUNLION_NO_WARM_REUSE=1)",
            NoAnswer::CouldNotStart => "tunlion could not be started on this device",
            NoAnswer::TimedOut => "tunlion did not answer in time",
            NoAnswer::HeldTooLong => HELD_NO_ANSWER,
            NoAnswer::Mismatch => {
                "tunlion's answer could not be read; the running daemon may be a different version, restart it"
            }
        }
    }
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.sentence())
    }
}

impl<T, R> DaemonReply<T, R> {
    /// The answered value, changed by `f`; a refusal and no answer pass
    /// through as they are.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> DaemonReply<U, R> {
        match self {
            DaemonReply::Answered(v) => DaemonReply::Answered(f(v)),
            DaemonReply::Refused(r) => DaemonReply::Refused(r),
            DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(n),
        }
    }

    /// The refusal, changed by `f`.
    pub fn map_refusal<S>(self, f: impl FnOnce(R) -> S) -> DaemonReply<T, S> {
        match self {
            DaemonReply::Answered(v) => DaemonReply::Answered(v),
            DaemonReply::Refused(r) => DaemonReply::Refused(f(r)),
            DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(n),
        }
    }

    /// A borrowed view, to look without taking.
    pub fn as_ref(&self) -> DaemonReply<&T, &R> {
        match self {
            DaemonReply::Answered(v) => DaemonReply::Answered(v),
            DaemonReply::Refused(r) => DaemonReply::Refused(r),
            DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(*n),
        }
    }
}

impl<T, R> DaemonReply<T, R> {
    /// The value when it answered. Only for a reader of data the daemon gave
    /// (the links it holds, to match names against) that tells a person
    /// nothing about the outcome; a caller that says anything about a
    /// refusal or a missing answer matches all three.
    pub fn answered(&self) -> Option<&T> {
        match self {
            DaemonReply::Answered(v) => Some(v),
            DaemonReply::Refused(_) | DaemonReply::NoAnswer(_) => None,
        }
    }

    /// Why no answer came, when none did.
    pub fn no_answer(&self) -> Option<NoAnswer> {
        match self {
            DaemonReply::NoAnswer(n) => Some(*n),
            DaemonReply::Answered(_) | DaemonReply::Refused(_) => None,
        }
    }
}

impl<T, R: std::fmt::Display> DaemonReply<T, R> {
    /// The value, or the sentence a person is told: the refusal's own words,
    /// or why no answer came. For a caller with nothing else to do on either.
    pub fn or_sentence(self) -> Result<T, String> {
        match self {
            DaemonReply::Answered(v) => Ok(v),
            DaemonReply::Refused(r) => Err(r.to_string()),
            DaemonReply::NoAnswer(n) => Err(n.sentence().to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_no_answer_has_its_own_plain_sentence() {
        let all = [
            NoAnswer::NotRunning,
            NoAnswer::NotUsed,
            NoAnswer::CouldNotStart,
            NoAnswer::TimedOut,
            NoAnswer::HeldTooLong,
            NoAnswer::Mismatch,
        ];
        let words: std::collections::HashSet<&str> = all.iter().map(|n| n.sentence()).collect();
        assert_eq!(words.len(), all.len(), "each reason says something different");
        for w in words {
            assert!(!w.contains('\u{2014}'), "no em dash: {w}");
            assert!(!w.to_lowercase().starts_with("no "), "a no-answer never reads as a no: {w}");
        }
    }

    #[test]
    fn a_refusal_and_no_answer_stay_apart() {
        let refused: DaemonReply<u8> = DaemonReply::Refused("not allowed".into());
        let silent: DaemonReply<u8> = DaemonReply::NoAnswer(NoAnswer::TimedOut);
        assert_eq!(refused.clone().or_sentence(), Err("not allowed".to_string()));
        assert_eq!(silent.clone().or_sentence(), Err(NoAnswer::TimedOut.sentence().to_string()));
        assert_eq!(refused.map(|v| v + 1), DaemonReply::Refused("not allowed".into()));
        assert_eq!(silent.map(|v| v + 1), DaemonReply::NoAnswer(NoAnswer::TimedOut));
    }
}
