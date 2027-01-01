//! The lines of "is this one of your devices?" between `add --json` and the
//! program that runs it for a person (the desktop app's Make a code). The
//! desktop includes this file by path (`tunlion-desktop-common`), so it
//! depends on nothing. `pair_host` writes the event and reads these lines.

/// The `event` of the line `add --json` prints when it needs the person's
/// answer: `{"event":"confirm","name":..,"key":..,"full":..,"lines":[..]}`.
pub const CONFIRM_EVENT: &str = "confirm";

/// The first line a program writes on `add --json`'s stdin when a person is
/// at it to answer. Without it `--json` asks nobody and signs nothing.
pub const PERSON_HERE: &str = r#"{"person":"here"}"#;

/// The person's yes, one line on stdin.
pub const ANSWER_YES: &str = r#"{"answer":"yes"}"#;

/// The person's no, one line on stdin.
pub const ANSWER_NO: &str = r#"{"answer":"no"}"#;

/// The line for the person's answer. Pure.
pub fn answer_line(yes: bool) -> &'static str {
    if yes { ANSWER_YES } else { ANSWER_NO }
}
