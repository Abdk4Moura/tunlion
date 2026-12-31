//! The phone's "Let someone in": one call gives a path's preview sentence and
//! what its button does. The plans for your own devices are the desktop's
//! (`cli/src/let_in.rs`); what only the phone words is here. Pure.

use crate::let_in::{self, OwnJoin, KEY_LENGTHS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LetInPath {
    OwnDevice,
    Nobody,
    Person,
    Later,
}

/// What the person has filled on a path's page.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LetInForm {
    pub path: LetInPath,
    pub can_invite: bool,
    pub group: String,
    pub temporary: bool,
    pub many: bool,
    /// An index into [`let_in_lengths`] of the path.
    pub length: u32,
    /// Requests from other people waiting.
    pub waiting: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LetInAction {
    /// Make a code on this phone for one of your devices.
    OwnCode,
    /// Make a code on this phone for a person; 0 seconds is until midnight.
    PersonCode { seconds: u64 },
    /// A command for a computer: the phone cannot make this.
    Command { command: String },
    Requests,
}

/// `action` none: `line` says what is missing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LetInPlan {
    pub line: String,
    pub action: Option<LetInAction>,
}

/// How long a person's code can be used, as (label, seconds; 0 is until midnight).
const CODE_LENGTHS: [(&str, u64); 4] = [("1 hour", 3_600), ("Today", 0), ("7 days", 604_800), ("30 days", 2_592_000)];

/// The lengths a path offers, as labels.
#[uniffi::export]
pub fn let_in_lengths(path: LetInPath) -> Vec<String> {
    match path {
        LetInPath::Nobody => KEY_LENGTHS.iter().map(|(l, _)| l.to_string()).collect(),
        LetInPath::Person => CODE_LENGTHS.iter().map(|(l, _)| l.to_string()).collect(),
        LetInPath::OwnDevice | LetInPath::Later => Vec::new(),
    }
}

/// `arg` as one word of a POSIX shell: as it is when no shell reads it.
fn shell_word(arg: &str) -> String {
    if arg.chars().all(|c| c.is_ascii_alphanumeric() || "-_.=/".contains(c)) {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

/// A command to paste into a terminal: the window's `--json` is left off.
fn typed(argv: &[String]) -> Option<LetInAction> {
    let words: Vec<String> = argv.iter().filter(|a| *a != "--json").map(|a| shell_word(a)).collect();
    Some(LetInAction::Command { command: format!("tunlion {}", words.join(" ")) })
}

fn plan(line: impl Into<String>, action: Option<LetInAction>) -> LetInPlan {
    LetInPlan { line: line.into(), action }
}

fn elsewhere(line: &str, command: &str) -> LetInPlan {
    plan(line, Some(LetInAction::Command { command: command.into() }))
}

#[uniffi::export]
pub fn let_in_plan(form: LetInForm) -> LetInPlan {
    match form.path {
        LetInPath::OwnDevice if !form.can_invite => {
            elsewhere("This phone can't make this code. On the device you set up first, run the command below.", "tunlion add")
        }
        LetInPath::OwnDevice => plan(let_in::own_plan("", OwnJoin::AsksFirst, "this phone").line, Some(LetInAction::OwnCode)),
        LetInPath::Nobody => {
            let key = let_in::key_plan(&form.group, form.temporary, form.many, i32::try_from(form.length).unwrap_or(-1));
            match key.argv {
                Some(argv) => plan(format!("{} Run the command below on a computer of yours to make it.", key.line), typed(&argv)),
                None => plan(key.line, None),
            }
        }
        LetInPath::Person if !form.can_invite => elsewhere(
            "This phone can't make a code for a person. On a computer of yours, run the command below.",
            "tunlion add --for person",
        ),
        LetInPath::Person => {
            let (label, seconds) = *CODE_LENGTHS.get(form.length as usize).unwrap_or(&CODE_LENGTHS[0]);
            let works = if seconds == 0 { "until midnight tonight".to_string() } else { format!("for {label}") };
            plan(
                format!("Whoever uses this code can send files to this phone, nothing more. The code works {works}."),
                Some(LetInAction::PersonCode { seconds }),
            )
        }
        LetInPath::Later if form.waiting == 0 => {
            plan("Nothing is waiting. When someone asks, the request shows here and on Home.", None)
        }
        LetInPath::Later => {
            let what = if form.waiting == 1 { "1 request is waiting.".to_string() } else { format!("{} requests are waiting.", form.waiting) };
            plan(format!("{what} Nothing changes until you confirm one."), Some(LetInAction::Requests))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(path: LetInPath) -> LetInForm {
        LetInForm { path, can_invite: true, group: String::new(), temporary: false, many: false, length: 0, waiting: 0 }
    }

    fn command(p: &LetInPlan) -> &str {
        match &p.action {
            Some(LetInAction::Command { command }) => command,
            other => panic!("not a command: {other:?}"),
        }
    }

    #[test]
    fn own_device_makes_a_code_here_that_asks_first_or_says_where() {
        let p = let_in_plan(form(LetInPath::OwnDevice));
        assert_eq!(p.action, Some(LetInAction::OwnCode));
        assert_eq!(p.line, let_in::own_plan("", OwnJoin::AsksFirst, "this phone").line);
        let p = let_in_plan(LetInForm { can_invite: false, ..form(LetInPath::OwnDevice) });
        assert_eq!(command(&p), "tunlion add");
    }

    #[test]
    fn the_join_key_is_the_desktops_plan_run_on_a_computer() {
        let f = LetInForm { group: " ci ".into(), temporary: true, many: true, length: 0, ..form(LetInPath::Nobody) };
        let p = let_in_plan(f);
        assert_eq!(command(&p), "tunlion join-key create --group=ci --expires=1d --reusable --ephemeral");
        assert!(p.line.starts_with(&let_in::key_plan("ci", true, true, 0).line), "{}", p.line);
        assert!(p.line.ends_with("Run the command below on a computer of yours to make it."), "{}", p.line);
        let p = let_in_plan(LetInForm { group: "two words".into(), ..form(LetInPath::Nobody) });
        assert_eq!(p.action, None);
    }

    #[test]
    fn a_group_name_a_shell_would_read_is_quoted() {
        let p = let_in_plan(LetInForm { group: "a;rm".into(), length: 2, ..form(LetInPath::Nobody) });
        assert_eq!(command(&p), "tunlion join-key create '--group=a;rm' --expires=30d");
        let p = let_in_plan(LetInForm { group: "a'b".into(), length: 2, ..form(LetInPath::Nobody) });
        assert_eq!(command(&p), r"tunlion join-key create '--group=a'\''b' --expires=30d");
    }

    #[test]
    fn a_persons_code_sends_files_for_the_chosen_time() {
        let p = let_in_plan(LetInForm { length: 2, ..form(LetInPath::Person) });
        assert_eq!(p.action, Some(LetInAction::PersonCode { seconds: 604_800 }));
        assert_eq!(p.line, "Whoever uses this code can send files to this phone, nothing more. The code works for 7 days.");
        let p = let_in_plan(LetInForm { length: 1, ..form(LetInPath::Person) });
        assert_eq!(p.line, "Whoever uses this code can send files to this phone, nothing more. The code works until midnight tonight.");
        let p = let_in_plan(LetInForm { can_invite: false, ..form(LetInPath::Person) });
        assert_eq!(command(&p), "tunlion add --for person");
    }

    #[test]
    fn later_shows_what_is_waiting_and_each_path_has_its_lengths() {
        assert_eq!(let_in_plan(form(LetInPath::Later)).action, None);
        let p = let_in_plan(LetInForm { waiting: 1, ..form(LetInPath::Later) });
        assert_eq!(p.action, Some(LetInAction::Requests));
        assert!(p.line.starts_with("1 request is waiting."), "{}", p.line);
        assert!(let_in_plan(LetInForm { waiting: 2, ..form(LetInPath::Later) }).line.starts_with("2 requests are waiting."));
        assert_eq!(let_in_lengths(LetInPath::Person), ["1 hour", "Today", "7 days", "30 days"]);
        assert_eq!(let_in_lengths(LetInPath::Nobody), KEY_LENGTHS.map(|(l, _)| l.to_string()));
    }
}
