//! The phone's "Let someone in": one call gives a path's preview sentence and
//! what its button does. The plans for your own devices are the desktop's
//! (`cli/src/let_in.rs`); what only the phone words is here. Pure.

use crate::api_types::length_secs;
use crate::let_in::{self, OwnJoin, INVITE_DEFAULT_LENGTH, INVITE_LENGTHS, KEY_LENGTHS};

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
    /// Make a code on this phone for a person, whose access ends `seconds` on.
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

/// The lengths a path offers, as labels.
#[uniffi::export]
pub fn let_in_lengths(path: LetInPath) -> Vec<String> {
    match path {
        LetInPath::Nobody => KEY_LENGTHS.iter().map(|(l, _)| l.to_string()).collect(),
        LetInPath::Person => INVITE_LENGTHS.iter().map(|(l, _)| l.to_string()).collect(),
        LetInPath::OwnDevice | LetInPath::Later => Vec::new(),
    }
}

/// The length a path picks first, an index into [`let_in_lengths`].
#[uniffi::export]
pub fn let_in_default_length(path: LetInPath) -> u32 {
    match path {
        LetInPath::Nobody => 2,
        LetInPath::Person => INVITE_DEFAULT_LENGTH as u32,
        LetInPath::OwnDevice | LetInPath::Later => 0,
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
        LetInPath::OwnDevice => plan(let_in::own_plan("", OwnJoin::AsksFirst).line, Some(LetInAction::OwnCode)),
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
            // The shared lengths and words; a phone's code is an invitation, so
            // the access runs from now and the code lasts as long.
            let len = if (form.length as usize) < INVITE_LENGTHS.len() { form.length as usize } else { INVITE_DEFAULT_LENGTH };
            let Some(seconds) = length_secs(INVITE_LENGTHS[len].1) else { return plan("Pick how long.", None) };
            let gets = let_in::invite_gets(1, len as i32, "this phone");
            plan(
                format!("Whoever uses this code can {gets} from now, nothing more. The code can be used for that long."),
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
        assert_eq!(p.line, let_in::own_plan("", OwnJoin::AsksFirst).line);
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
        // Not temporary: the key's class knob says one of your own devices.
        let p = let_in_plan(LetInForm { group: "a;rm".into(), length: 2, ..form(LetInPath::Nobody) });
        assert_eq!(command(&p), "tunlion join-key create '--group=a;rm' --expires=30d --own-devices");
        let p = let_in_plan(LetInForm { group: "a'b".into(), length: 2, ..form(LetInPath::Nobody) });
        assert_eq!(command(&p), r"tunlion join-key create '--group=a'\''b' --expires=30d --own-devices");
    }

    #[test]
    fn a_persons_code_offers_the_shared_lengths_and_the_access_ends_when_picked() {
        assert_eq!(let_in_lengths(LetInPath::Person), INVITE_LENGTHS.map(|(l, _)| l.to_string()));
        assert_eq!(let_in_default_length(LetInPath::Person) as usize, INVITE_DEFAULT_LENGTH);
        for (i, (_, expires)) in INVITE_LENGTHS.iter().enumerate() {
            let p = let_in_plan(LetInForm { length: i as u32, ..form(LetInPath::Person) });
            let Some(LetInAction::PersonCode { seconds }) = p.action else { panic!("{p:?}") };
            assert_eq!(Some(seconds), length_secs(expires));
            // The invitation the phone mints ends then, and access ends with it
            // (recv/enrollment.rs: access_end = the invitation's end).
            let request = crate::join_codes::JoinCodeRequest {
                length_secs: Some(seconds), name: None, capabilities: Vec::new(), reuse: None, confirm_remote_authority: false,
            };
            let request = crate::join_codes::policy_request(crate::join_codes::JoinCodeKind::Person, &request, "me".into()).unwrap();
            assert_eq!(filament_peerloop::invitation::preview_request(&request, 1_000).unwrap().expires, 1_000 + seconds);
        }
        let p = let_in_plan(LetInForm { length: 3, ..form(LetInPath::Person) });
        assert_eq!(p.line, "Whoever uses this code can use this phone for files, for 1 week from now, nothing more. The code can be used for that long.");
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
        assert_eq!(let_in_lengths(LetInPath::Nobody), KEY_LENGTHS.map(|(l, _)| l.to_string()));
    }
}
