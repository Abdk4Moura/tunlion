//! What a person is told when the server refuses a pairing code. One table:
//! the CLI, the core (Android) and the browser read it, so a refusal says the
//! same thing on every surface. The browser reads `table_json()` through the
//! checked-in `frontend/src/lib/pairWords.json`, which a test keeps equal.

/// The joiner-side sentence when the inviter says the code is spent.
pub const CODE_ALREADY_USED: &str = "This code was already used by another device.";

/// The kinds of refusal a person can act on differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairFailure {
    BadNameplate,
    SenderGone,
    Unknown,
    Taken,
    SlowDown,
    UpdateRequired,
    Other,
}

/// Every kind, in the order the table lists them.
pub const ALL: [PairFailure; 7] = [
    PairFailure::BadNameplate,
    PairFailure::SenderGone,
    PairFailure::Unknown,
    PairFailure::Taken,
    PairFailure::SlowDown,
    PairFailure::UpdateRequired,
    PairFailure::Other,
];

/// Which kind a server `pair-error` (its `error` and additive `why`) is.
/// Already-used is claimed only when the server said taken or used.
pub fn classify(error: &str, why: &str) -> PairFailure {
    if error == "taken" || why.contains("used") || why.contains("taken") {
        return PairFailure::Taken;
    }
    match (error, why) {
        (_, "bad-nameplate") => PairFailure::BadNameplate,
        (_, "sender-gone") => PairFailure::SenderGone,
        (_, "unknown") => PairFailure::Unknown,
        ("slow-down", _) => PairFailure::SlowDown,
        ("update-required", _) => PairFailure::UpdateRequired,
        _ => PairFailure::Other,
    }
}

/// The key the browser's table is looked up by.
pub fn key(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "bad-nameplate",
        PairFailure::SenderGone => "sender-gone",
        PairFailure::Unknown => "unknown",
        PairFailure::Taken => "taken",
        PairFailure::SlowDown => "slow-down",
        PairFailure::UpdateRequired => "update-required",
        PairFailure::Other => "other",
    }
}

/// What was seen, without a remedy.
pub fn seen(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "That code is not valid.",
        PairFailure::SenderGone => "That code is not waiting for anyone any more.",
        PairFailure::Unknown => "That code does not match a waiting device. It may be mistyped, expired or already used.",
        PairFailure::Taken => CODE_ALREADY_USED,
        PairFailure::SlowDown => "Too many tries just now.",
        PairFailure::UpdateRequired => "This server needs a newer app for joining with a code.",
        PairFailure::Other => "The code was not accepted.",
    }
}

/// What to do next, in words every surface can say.
pub fn remedy(f: PairFailure) -> &'static str {
    match f {
        PairFailure::BadNameplate => "Check the words and number (a full code looks like brave-otter-ruby-3141), then enter it again.",
        PairFailure::SenderGone => "Ask the other device for a fresh code.",
        PairFailure::Unknown | PairFailure::Taken | PairFailure::Other => {
            "A code works once and expires after 10 minutes, so ask for a fresh one."
        }
        PairFailure::SlowDown => "Wait a moment, then try again.",
        PairFailure::UpdateRequired => "Update the app, then try again.",
    }
}

/// What every surface prints: what was seen, the remedy and, unless the code
/// was already used (then it is the other device that joined), that nothing was
/// joined.
pub fn sentence(f: PairFailure) -> String {
    let tail = if f == PairFailure::Taken { "" } else { " Nothing was joined." };
    format!("{} {}{tail}", seen(f), remedy(f))
}

/// The sentence for a server `pair-error`.
pub fn pair_error_sentence(error: &str, why: &str) -> String {
    sentence(classify(error, why))
}

/// Server refusals the browser's lookup is checked against: each (error, why)
/// and the kind Rust says it is.
const CASES: [(&str, &str); 12] = [
    ("invalid", "bad-nameplate"),
    ("invalid", "sender-gone"),
    ("invalid", "unknown"),
    ("invalid", ""),
    ("taken", ""),
    ("invalid", "used"),
    ("invalid", "taken"),
    ("slow-down", ""),
    ("update-required", ""),
    ("?", ""),
    ("", ""),
    ("slow-down", "unknown"),
];

/// The table as JSON for the browser: `words` (key -> sentence) and `cases`
/// (error, why -> key), the page's own classifier is tested against the cases.
pub fn table_json() -> String {
    let words: Vec<String> = ALL.iter().map(|f| format!("    {:?}: {:?}", key(*f), sentence(*f))).collect();
    let cases: Vec<String> =
        CASES.iter().map(|(e, w)| format!("    [{e:?}, {w:?}, {:?}]", key(classify(e, w)))).collect();
    format!("{{\n  \"words\": {{\n{}\n  }},\n  \"cases\": [\n{}\n  ]\n}}\n", words.join(",\n"), cases.join(",\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_what_was_seen_and_that_nothing_was_joined() {
        for f in ALL {
            let s = sentence(f);
            assert!(s.ends_with("Nothing was joined.") || f == PairFailure::Taken, "{f:?}: {s}");
            assert!(s.contains(remedy(f)), "{f:?} says what to do");
            for raw in ["sender-gone", "bad-nameplate", "update-required", "slow-down"] {
                assert!(!s.contains(raw), "a raw server token reached the person: {s}");
            }
        }
        assert_eq!(classify("invalid", "unknown"), PairFailure::Unknown);
        assert_eq!(classify("invalid", "sender-gone"), PairFailure::SenderGone);
        assert_eq!(classify("invalid", "bad-nameplate"), PairFailure::BadNameplate);
        assert_eq!(classify("slow-down", ""), PairFailure::SlowDown);
        assert_eq!(classify("update-required", ""), PairFailure::UpdateRequired);
        assert_eq!(classify("?", ""), PairFailure::Other);
    }

    /// Already-used is claimed only when the server said taken or used.
    #[test]
    fn already_used_is_claimed_only_when_the_server_said_so() {
        assert!(pair_error_sentence("taken", "").starts_with(CODE_ALREADY_USED));
        assert!(pair_error_sentence("invalid", "used").starts_with(CODE_ALREADY_USED));
        for (e, w) in [("invalid", "unknown"), ("invalid", "sender-gone"), ("slow-down", ""), ("?", "")] {
            assert!(!pair_error_sentence(e, w).starts_with(CODE_ALREADY_USED), "{e} {w}");
        }
    }

    #[test]
    #[ignore]
    fn print_pair_words() {
        print!("{}", table_json());
    }
}
