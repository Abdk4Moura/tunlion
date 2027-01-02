//! "Let someone in": the preview sentence and what the button runs, made
//! together, for every window that offers it. The desktop includes this file
//! by path (`tunlion-desktop-common`) and so does the phone's core
//! (`tunlion-core`), so it depends on nothing. Pure.

/// What a path will do, worded and run from one place, so the sentence and
/// the command cannot disagree. `argv` None: nothing to run yet, and `line`
/// says what is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub line: String,
    pub argv: Option<Vec<String>>,
}

/// How a pairing code makes the device that uses it one of yours. Where
/// `add --for device` would refuse, the window shows the CLI's refusal
/// instead (`owner list --json` `own_device_refused`): no sentence here
/// guesses another outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnJoin {
    /// This device makes it yours: the code alone does.
    Owner,
    /// The device that shows the code asks you first (the phone).
    AsksFirst,
}

/// Whether `n` is a device name that is never read as a flag or a line.
pub fn plain_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('-') && !n.chars().any(char::is_control)
}

/// Make a code for a device of mine: `tunlion add --for device [--name NAME]
/// --via code --json`. The name is optional, as it is for `add`: with none,
/// the device is called by the name it gives itself. None for a name typed
/// that is not plain. A person's code is [`invite_plan`]'s.
pub fn own_code_args(name: &str) -> Option<Vec<String>> {
    let name = name.trim();
    let mut argv: Vec<String> = ["add", "--for", "device"].map(String::from).to_vec();
    if !name.is_empty() {
        if !plain_name(name) {
            return None;
        }
        argv.extend(["--name".to_string(), name.to_string()]);
    }
    argv.extend(["--via", "code", "--json"].map(String::from));
    Some(argv)
}

/// My own new device, someone at it: a pairing code.
pub fn own_plan(name: &str, join: OwnJoin) -> Plan {
    let n = name.trim();
    let Some(argv) = own_code_args(n) else {
        return Plan { line: "Use a plain name: letters and numbers, not starting with -.".into(), argv: None };
    };
    let called = if n.is_empty() { " under the name it gives itself".to_string() } else { [" as ", n].concat() };
    let once = "The code works once, for 10 minutes, and only proves someone typed it, not whose device it is.";
    let line = match join {
        OwnJoin::Owner => format!("Whoever uses this code joins your devices{called}. {once}"),
        OwnJoin::AsksFirst => format!(
            "The device that uses this code joins your devices{called} only after you check its name and key here and say yes."
        ),
    };
    Plan { line, argv: Some(argv) }
}

/// Make a join key: how long devices can join with it, as (label,
/// `--expires`).
pub const KEY_LENGTHS: [(&str, &str); 4] = [("1 day", "1d"), ("7 days", "7d"), ("30 days", "30d"), ("90 days", "90d")];

/// `join-key create`. `group`: optional ("" is none). `temporary`: the
/// key's class knob, each device a temporary member removed when it ends
/// (`--ephemeral`), else each one of your own devices (`--own-devices`).
/// `reusable`: any number of devices (else one).
pub fn key_argv(group: &str, temporary: bool, reusable: bool, expires: &str) -> Vec<String> {
    let mut a: Vec<String> = vec!["join-key".into(), "create".into()];
    if !group.is_empty() {
        a.push(format!("--group={group}"));
    }
    a.push(format!("--expires={expires}"));
    if reusable {
        a.push("--reusable".into());
    }
    a.push(if temporary { "--ephemeral" } else { "--own-devices" }.into());
    a.push("--json".into());
    a
}

/// A device with nobody at it: a join key. The group is optional (owner,
/// 2027-01-02: a group is a choice, never what makes a device what it is).
pub fn key_plan(group: &str, temporary: bool, many: bool, len: i32) -> Plan {
    let g = group.trim();
    if g.len() > 64 || g.chars().any(char::is_whitespace) || g.starts_with('-') {
        return Plan { line: "A group is one word, such as ci, or none.".into(), argv: None };
    }
    let l = usize::try_from(len).ok().and_then(|i| KEY_LENGTHS.get(i)).unwrap_or(&KEY_LENGTHS[2]);
    let who = if many { "Any number of devices" } else { "One device" };
    let (class, stay) = if temporary {
        ("as a temporary member", "each is removed when it ends")
    } else {
        ("as one of your own devices", "each stays until you remove it")
    };
    Plan {
        line: format!(
            "{who} can join{} with this key for {}, {class}; {stay}. The key is shown once.",
            if g.is_empty() { String::new() } else { format!(" group {g}") },
            l.0
        ),
        argv: Some(key_argv(g, temporary, many, l.1)),
    }
}

/// Let someone in, another person: what a code lets them do, in the page's
/// order, as (the box's label, the `--allow` value, the word in a
/// sentence). Only what a pairing grants (the CLI's `verb_of_request`:
/// transfer, mount, shell); a service is not one of them, so it is not
/// offered. A pairing grants on this device only, so there is no "on which
/// of your devices" either.
pub const INVITE_WHATS: [(&str, &str, &str); 3] = [("Send files", "transfer", "files"), ("Open folders", "mount", "folders"), ("Open a shell", "shell", "a shell")];

/// Another person: how long their access lasts, as (label, `--expires`).
/// A pairing's access counts from when the code is used (the CLI's
/// `introduce_paired`).
pub const INVITE_LENGTHS: [(&str, &str); 4] = [("1 hour", "1h"), ("8 hours", "8h"), ("1 day", "24h"), ("1 week", "7d")];

/// The length picked first: 1 day, [`PERSON_PAIR_SECS`].
pub const INVITE_DEFAULT_LENGTH: usize = 2;

/// How long a person's pairing lasts when no length is given: the CLI's own
/// default for `add --for person`.
pub const PERSON_PAIR_SECS: u64 = 24 * 3600;

/// The boxes ticked (bit i: INVITE_WHATS[i]) as words: "files and folders".
fn invite_words(mask: i32) -> Vec<&'static str> {
    INVITE_WHATS.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, w)| w.2).collect()
}

fn and_list(v: &[&str]) -> String {
    match v {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// What they get, as a clause: "use this Mac for files and folders, for 1
/// day". Empty when nothing is ticked. Pure.
pub fn invite_gets(mask: i32, len: i32, here: &str) -> String {
    let what = invite_words(mask);
    if what.is_empty() {
        return String::new();
    }
    let l = usize::try_from(len).ok().and_then(|i| INVITE_LENGTHS.get(i)).unwrap_or(&INVITE_LENGTHS[INVITE_DEFAULT_LENGTH]);
    format!("use {here} for {}, for {}", and_list(&what), l.0)
}

/// Another person: a pairing code with exactly the access and the length
/// picked (`add --for person --allow CAPS --expires LEN --via code --json`).
/// Pure.
pub fn invite_plan(mask: i32, len: i32, here: &str) -> Plan {
    let caps: Vec<&str> = INVITE_WHATS.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, w)| w.1).collect();
    if caps.is_empty() {
        return Plan { line: "Pick what they may do.".into(), argv: None };
    }
    let l = usize::try_from(len).ok().and_then(|i| INVITE_LENGTHS.get(i)).unwrap_or(&INVITE_LENGTHS[INVITE_DEFAULT_LENGTH]);
    Plan {
        line: format!("Whoever uses this code can {}, counted from when they join. The code works once, for 10 minutes.", invite_gets(mask, len, here)),
        argv: Some(["add", "--for", "person", "--allow", &caps.join(","), "--expires", l.1, "--via", "code", "--json"].map(String::from).to_vec()),
    }
}

/// How a code pairing ended, from the `outcome` word of `add --json`'s
/// result line, as (tone, sentence): tone 1 done, 2 not done, 3 the person
/// here chose it. `name` is what the device is called. The one mapping from
/// an outcome to its words: the desktop shows it, and the terminal says
/// the person's own no in it. Pure.
pub fn code_outcome(outcome: Option<&str>, name: &str) -> (i32, String) {
    match outcome {
        Some("member") => (1, format!("They used the code. {name} is one of your devices now.")),
        Some("paired") => (1, format!("They used the code. {name} is paired with this device.")),
        Some("declined") => (3, format!("You said {name} is not one of your devices, so nothing was signed. It is paired with this device: you can send each other files.")),
        Some("browser") => (1, format!("A browser used the code. {name} is paired with this device, but a browser can't be one of your devices.")),
        Some("external") => (2, format!("{name} is paired with this device, but it belongs to another owner, so it is not one of your devices.")),
        Some("unconfirmed") => (2, format!("{name} was certified here but didn't confirm it. If {name} doesn't list your devices, make a code again.")),
        _ => (1, format!("They used the code. Devices shows what {name} became.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The person's no is said as their choice, never as another owner's
    /// device.
    #[test]
    fn a_no_is_said_as_the_persons_choice() {
        let (tone, line) = code_outcome(Some("declined"), "pixel");
        assert_eq!(tone, 3);
        assert!(line.starts_with("You said pixel is not one of your devices") && !line.contains("another owner"), "{line}");
        assert!(code_outcome(Some("external"), "pixel").1.contains("another owner"));
    }

    #[test]
    fn the_length_picked_first_is_the_clis_default() {
        assert_eq!(INVITE_LENGTHS[INVITE_DEFAULT_LENGTH].1, format!("{}h", PERSON_PAIR_SECS / 3600));
    }
}
