//! How a warm link's end is said. One place composes the text, so an exec, a
//! send, a flush and the CLI that reads the daemon's error all say the same
//! words and one reader recognises them.

/// The words every "the link ended" error starts with.
pub const WARM_LINK_DIED: &str = "the warm link died";

/// "the warm link died <when>" and, when the cause is known, ": <why>".
pub fn warm_link_died(when: &str, why: Option<&str>) -> String {
    match why {
        Some(why) => format!("{WARM_LINK_DIED} {when}: {why}"),
        None => format!("{WARM_LINK_DIED} {when}"),
    }
}

/// Is `msg` a link-ended error composed by [`warm_link_died`]?
pub fn is_warm_link_died(msg: &str) -> bool {
    msg.contains(WARM_LINK_DIED)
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
        assert!(is_warm_link_died(&warm_link_died("while sending stdin", None)));
        assert!(!is_warm_link_died("the exec was refused"));
    }

    /// No other file builds the words: the daemon's exec and send and the
    /// CLI's reader all go through this module.
    #[test]
    fn no_other_file_spells_the_link_ended_words() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut stray = Vec::new();
        for dir in ["crates/filament-peerloop/src", "cli/src"] {
            let mut stack = vec![root.join(dir)];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).unwrap().flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "rs")
                        && !p.ends_with("link_end.rs")
                        && !p.file_name().unwrap().to_string_lossy().contains("test")
                    {
                        let src = std::fs::read_to_string(&p).unwrap();
                        let prod = src.split("#[cfg(test)]").next().unwrap_or("");
                        if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains("warm link died")) {
                            stray.push(p.strip_prefix(&root).unwrap().display().to_string());
                        }
                    }
                }
            }
        }
        assert!(stray.is_empty(), "these spell the link-ended words themselves: {stray:?}");
    }
}
