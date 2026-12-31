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

/// How a pairing code makes the device that uses it one of yours, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnJoin {
    /// This device holds your owner key: the code alone makes it yours.
    Owner,
    /// It does not: the code only pairs the two.
    Paired,
    /// The device that shows the code asks you first (the phone).
    AsksFirst,
}

/// Whether `n` is a device name that is never read as a flag or a line.
pub fn plain_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('-') && !n.chars().any(char::is_control)
}

/// Make a code: `tunlion add --for device|person [--name NAME] --via code
/// --json`. `kind` 0 is a device of mine, 1 a person; a window that grants a
/// person access words that code with its access and length itself. The name
/// is optional, as it is for `add`: with none, the device is called by the
/// name it gives itself. None for a name typed that is not plain.
pub fn code_args(kind: i32, name: &str) -> Option<Vec<String>> {
    let name = name.trim();
    let who = if kind == 1 { "person" } else { "device" };
    let mut argv: Vec<String> = ["add", "--for", who].map(String::from).to_vec();
    if !name.is_empty() {
        if !plain_name(name) {
            return None;
        }
        argv.extend(["--name".to_string(), name.to_string()]);
    }
    argv.extend(["--via", "code", "--json"].map(String::from));
    Some(argv)
}

/// My own new device, someone at it: a pairing code. `here` is this device in
/// words ("this Mac").
pub fn own_plan(name: &str, join: OwnJoin, here: &str) -> Plan {
    let n = name.trim();
    let Some(argv) = code_args(0, n) else {
        return Plan { line: "Use a plain name: letters and numbers, not starting with -.".into(), argv: None };
    };
    let called = if n.is_empty() { " under the name it gives itself".to_string() } else { format!(" as {n}") };
    let once = "The code works once, for 10 minutes, and only proves someone typed it, not whose device it is.";
    let line = match join {
        OwnJoin::Owner => format!("Whoever uses this code joins your devices{called}. {once}"),
        OwnJoin::Paired => format!(
            "Whoever uses this code is paired with {here}{called}. Only a device that holds your owner key can make it one of your devices. {once}"
        ),
        OwnJoin::AsksFirst => format!(
            "The device that uses this code joins your devices{called} only after you check its name and key here and say yes."
        ),
    };
    Plan { line, argv: Some(argv) }
}

/// Make a join key: how long devices can join with it, as (label,
/// `--expires`).
pub const KEY_LENGTHS: [(&str, &str); 4] = [("1 day", "1d"), ("7 days", "7d"), ("30 days", "30d"), ("90 days", "90d")];

/// `join-key create`. `temporary`: each device is removed when it ends
/// (`--ephemeral`). `reusable`: any number of devices (else one).
pub fn key_argv(group: &str, temporary: bool, reusable: bool, expires: &str) -> Vec<String> {
    let mut a: Vec<String> = vec!["join-key".into(), "create".into(), format!("--group={group}"), format!("--expires={expires}")];
    if reusable {
        a.push("--reusable".into());
    }
    if temporary {
        a.push("--ephemeral".into());
    }
    a.push("--json".into());
    a
}

/// My own device, nobody at it: a join key.
pub fn key_plan(group: &str, temporary: bool, many: bool, len: i32) -> Plan {
    let g = group.trim();
    if g.is_empty() || g.len() > 64 || g.chars().any(char::is_whitespace) || g.starts_with('-') {
        return Plan { line: "Name the group the devices join: one word, such as ci.".into(), argv: None };
    }
    let l = usize::try_from(len).ok().and_then(|i| KEY_LENGTHS.get(i)).unwrap_or(&KEY_LENGTHS[2]);
    let who = if many { "Any number of devices" } else { "One device" };
    let stay = if temporary { "each is removed when it ends" } else { "each stays until you remove it" };
    Plan {
        line: format!("{who} can join group {g} with this key for {}; {stay}. It can send files, nothing more, unless you grant it. The key is shown once.", l.0),
        argv: Some(key_argv(g, temporary, many, l.1)),
    }
}
