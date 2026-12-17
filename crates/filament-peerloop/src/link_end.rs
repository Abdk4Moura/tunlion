//! How a warm link's end is said. One place composes the text, so an exec, a
//! send, a flush and the CLI that reads the daemon's error all say the same
//! words and one reader recognises them.

/// The words every "the link ended" error starts with.
const WARM_LINK_DIED: &str = "the warm link died";

/// "the warm link died <when>" and, when the cause is known, ": <why>".
pub fn warm_link_died(when: &str, why: Option<&str>) -> String {
    match why {
        Some(why) => format!("{WARM_LINK_DIED} {when}: {why}"),
        None => format!("{WARM_LINK_DIED} {when}"),
    }
}

/// The `end` field of a `warm-error` frame whose session ended because the
/// link did. The reader decides on this field, never on the sentence.
pub const END_LINK_DIED: &str = "link-died";

/// The `warm-error` frame for a link that ended: the sentence for a person
/// (`err`), the typed reason (`end`) and, when known, the cause (`cause`).
pub fn link_died_frame(when: &str, why: Option<&str>) -> serde_json::Value {
    let mut v = serde_json::json!({
        "type": "warm-error",
        "err": warm_link_died(when, why),
        "end": END_LINK_DIED,
        "when": when,
    });
    if let Some(why) = why {
        v["cause"] = serde_json::Value::from(why);
    }
    v
}

/// How a warm session ended, as the daemon says it and the CLI reads it: the
/// link died (typed, with the cause when known) or something else, in words.
/// The sentence is made from this, never the other way round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    LinkDied { when: String, cause: Option<String> },
    Other(String),
}

impl End {
    pub fn link_died(when: &str) -> End {
        End::LinkDied { when: when.to_string(), cause: None }
    }
    pub fn other(why: &str) -> End {
        End::Other(why.to_string())
    }
    /// The sentence for a person or a log.
    pub fn text(&self) -> String {
        match self {
            End::LinkDied { when, cause } => warm_link_died(when, cause.as_deref()),
            End::Other(w) => w.clone(),
        }
    }
    /// The `warm-error` frame that carries it.
    pub fn frame(&self) -> serde_json::Value {
        match self {
            End::LinkDied { when, cause } => link_died_frame(when, cause.as_deref()),
            End::Other(w) => serde_json::json!({ "type": "warm-error", "err": w }),
        }
    }
    /// Read a `warm-error` frame: the typed end when it has one, else the
    /// words the daemon sent (or `fallback`).
    pub fn from_frame(v: &serde_json::Value, fallback: &str) -> End {
        match link_died_in(v) {
            Some(cause) => End::LinkDied {
                when: v["when"].as_str().unwrap_or("during the send").to_string(),
                cause: cause.map(str::to_string),
            },
            None => End::Other(v["err"].as_str().unwrap_or(fallback).to_string()),
        }
    }
}

/// `Some(cause)` when `frame` says the link ended (the cause, if the daemon
/// knew one), `None` for any other frame. Text is never consulted.
pub fn link_died_in(frame: &serde_json::Value) -> Option<Option<&str>> {
    (frame["end"].as_str() == Some(END_LINK_DIED)).then(|| frame["cause"].as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_ended_text_is_composed_once_and_recognised_by_its_reader() {
        assert_eq!(warm_link_died("during exec", None), "the warm link died during exec");
        assert_eq!(
            warm_link_died("during exec", Some("no answer from the peer for 6s")),
            "the warm link died during exec: no answer from the peer for 6s"
        );
    }

    #[test]
    fn an_end_survives_the_frame_and_an_untyped_one_stays_words() {
        for e in [End::link_died("during the send"), End::LinkDied { when: "during exec".into(), cause: Some("six seconds of silence".into()) }] {
            assert_eq!(End::from_frame(&e.frame(), "x"), e);
        }
        let words = End::other("the client closed");
        assert_eq!(End::from_frame(&words.frame(), "x"), words);
        let same_words = serde_json::json!({ "type": "warm-error", "err": warm_link_died("during the send", None) });
        assert!(matches!(End::from_frame(&same_words, "x"), End::Other(_)), "words alone are not a link end");
    }

    #[test]
    fn a_link_end_travels_as_a_typed_field_with_its_cause() {
        let f = link_died_frame("during exec", Some("no answer from the peer for 6s"));
        assert_eq!(link_died_in(&f), Some(Some("no answer from the peer for 6s")));
        assert_eq!(link_died_in(&link_died_frame("during exec", None)), Some(None));
        // The same words with no typed end are not a link end: text is not read.
        let text_only = serde_json::json!({ "type": "warm-error", "err": warm_link_died("during exec", None) });
        assert_eq!(link_died_in(&text_only), None);
    }

    /// Nobody learns that a link ended by reading a sentence: the readers
    /// use the typed `end` field (`link_died_in`), not a substring test.
    #[test]
    fn no_reader_recognises_a_link_end_by_its_words() {
        let mut stray = Vec::new();
        for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src", "crates/tunlion-core/src"]) {
            let name = rel.rsplit('/').next().unwrap_or("");
            if name == "link_end.rs" || name.contains("test") {
                continue;
            }
            let src = tunlion_source_scan::read(path);
            let prod = tunlion_source_scan::production(&src);
            if prod.lines().any(|l| !l.trim_start().starts_with("//") && (l.contains("is_warm_link_died") || l.contains("WARM_LINK_DIED") || l.contains(".contains(\"control channel closed\")"))) {
                stray.push(rel);
            }
        }
        assert!(stray.is_empty(), "these read a link end from its words: {stray:?}");
    }

    /// No other file builds the words: the daemon's exec and send and the
    /// CLI's reader all go through this module.
    #[test]
    fn no_other_file_spells_the_link_ended_words() {
        let mut stray = Vec::new();
        for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src"]) {
            let name = rel.rsplit('/').next().unwrap_or("");
            if name == "link_end.rs" || name.contains("test") {
                continue;
            }
            let src = tunlion_source_scan::read(path);
            let prod = tunlion_source_scan::production(&src);
            if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains("warm link died")) {
                stray.push(rel);
            }
        }
        assert!(stray.is_empty(), "these spell the link-ended words themselves: {stray:?}");
    }
}
