//! One decision, one function: guards that fail when a second copy appears
//! in a client (the desktop window, popover and tray, the CLI, the phone's
//! core).
//!
//! - Which name `rules`/`groups --json` call a device the window addresses by
//!   its key name: only access_ui::rules_name asks the common rule
//!   (`access::rules_name`); every page goes through it.
//! - Which tunlion a window or popover runs: only which_cli::command_exe
//!   reads the tray's choice from state.json.
//! - Who may approve a request: the core's `approve_with`, carried on the
//!   row; no client reads `target_is_here` but the places listed here.
//!
//! Every file is read whole (recursively, `cli/src/dispatch/` included)
//! through `tunlion_source_scan`, with only its real test modules cut
//! (`production`): a test-gated `use` or fn early in a file does not hide
//! the rest of it.

/// The shipped code under `scopes`: production text (test modules cut, line
/// numbers kept) of every Rust file that is not a test file.
fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

/// Every client: the desktop (all of it), the CLI, the phone's core.
const CLIENTS: &[&str] = &["desktop", "cli/src", "crates/tunlion-core/src"];

fn calls(files: &[(String, String)], needles: &[&str]) -> Vec<String> {
    let mut hits = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            if needles.iter().any(|n| code.contains(n)) {
                hits.push(format!("{f}:{}", i + 1));
            }
        }
    }
    hits
}

#[test]
fn only_rules_name_meets_a_device_row_with_the_rules() {
    let files = shipped(&["desktop/popover/src"]);
    let hits = calls(&files, &["ax::rules_name(", "access::rules_name("]);
    assert_eq!(hits.len(), 1, "one place asks how the rules name a device: {hits:?}");
    assert!(hits[0].starts_with("desktop/popover/src/access_ui.rs:"), "{hits:?}");
    // And one asks the other way, which device the rules' name is.
    let back = calls(&files, &["ax::device_of_rules_name(", "access::device_of_rules_name("]);
    assert_eq!(back.len(), 1, "one place asks which device a rules name is: {back:?}");
    assert!(back[0].starts_with("desktop/popover/src/access_ui.rs:"), "{back:?}");
    // Nothing outside desktop/common walks the rules' device list itself.
    let all = shipped(&["desktop/popover/src", "desktop/tray/src"]);
    let walks = calls(&all, &["access.devices.iter()", "access.devices.first(", "access.devices.get("]);
    assert!(walks.is_empty(), "the rules' devices are met only in access::rules_name / device_of_rules_name: {walks:?}");
}

#[test]
fn only_command_exe_reads_the_trays_choice_of_tunlion() {
    let files = shipped(&["desktop"]);
    let hits = calls(&files, &["shared.cli"]);
    assert_eq!(hits.len(), 1, "one place reads which tunlion the tray chose: {hits:?}");
    assert!(hits[0].starts_with("desktop/common/src/which_cli.rs:"), "{hits:?}");
}

/// Every client line that reads `target_is_here`, and why it may. Who may
/// approve a request is the core's (`requests::approve_with`, carried as the
/// row's `approve_with`); a client that reads `target_is_here` to decide it
/// again, on one line or over several (`let route = matches!(..); if !route
/// && r.target_is_here`), is a reader not listed here.
const TARGET_READERS: &[(&str, &str, &str)] = &[
    ("cli/src/api_types.rs", "pub target_is_here: bool,", "the row's field"),
    ("desktop/popover/src/window_model.rs", "pub target_is_here: bool,", "the row's field, as the window keeps it"),
    ("desktop/popover/src/window_model.rs", "target_is_here: r.target_is_here,", "copied from the CLI's row"),
    ("desktop/common/src/request_ux.rs", "pub fn on(target: &str, target_is_here: bool, here: &str) -> String {", "display: \"on this device\""),
    ("desktop/common/src/request_ux.rs", "if target_is_here { here.to_lowercase_first() } else { shown(target) }", "display: \"on this device\""),
    ("desktop/popover/src/lib.rs", "let on = ux::on(&q.target, q.target_is_here, here);", "display, through ux::on"),
    ("desktop/tray/src/notice.rs", "let on = if q.target_is_here { HERE.to_lowercase_first() } else { ux::shown(&q.target) };", "display"),
    ("cli/src/signed_requests.rs", "target_is_here: r.target == *me,", "the CLI builds the row"),
    ("cli/src/signed_requests.rs", "let held = match (row.target_is_here, row.held.verb.verb()) {", "an approval's end words: the engine's hold, read only on the target"),
];

/// The client lines that read `target_is_here` and are not listed.
fn unlisted_target_readers(files: &[(String, String)]) -> Vec<String> {
    let mut hits = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default().trim();
            if !code.contains("target_is_here") {
                continue;
            }
            if !TARGET_READERS.iter().any(|(file, line, _)| file == f && *line == code) {
                hits.push(format!("{f}:{}: {code}", i + 1));
            }
        }
    }
    hits
}

#[test]
fn no_client_decides_who_approves_a_request() {
    let files = shipped(CLIENTS);
    let hits = unlisted_target_readers(&files);
    assert!(hits.is_empty(), "who approves is decided again outside approve_with (or a new reader of target_is_here): {hits:#?}");
    // Each listed reader is still there: a stale entry would let a copy back
    // in under its words.
    for (file, line, why) in TARGET_READERS {
        let text = &files.iter().find(|(f, _)| f == file).unwrap_or_else(|| panic!("{file} ({why}) is not scanned")).1;
        assert!(text.lines().any(|l| l.split("//").next().unwrap_or_default().trim() == *line), "{file} no longer has `{line}` ({why}): drop it from TARGET_READERS");
    }
    // The card's rule is one function, in the file every client compiles.
    let defs = calls(&files, &["fn card_here("]);
    let outside: Vec<_> = defs.iter().filter(|h| !h.starts_with("cli/src/api_types.rs:")).collect();
    for h in &outside {
        let (f, line) = h.rsplit_once(':').unwrap();
        let text = &files.iter().find(|(n, _)| n == f).unwrap().1;
        let body: String = text.lines().skip(line.parse::<usize>().unwrap()).take(4).collect();
        assert!(body.contains("api_types::card_here"), "{h} decides the card itself: {body}");
    }
}

/// The revert arm: the copies the old line-pair check let through are caught,
/// wherever they sit in a file (after a test-gated `use`, in dispatch/).
#[test]
fn a_reintroduced_approver_copy_is_caught() {
    // A test-gated `use` early in the file (built in pieces: this file cuts
    // nothing at the gate itself).
    let early_gate = ["#[cfg(", "test)]\nuse std::fmt;\n\nfn page() {}\n"].concat();
    for (f, copy) in [
        ("desktop/popover/src/model.rs", "    let route = matches!(r.held.verb, Asked::Route(_));\n    if !route && r.target_is_here {\n"),
        ("cli/src/dispatch/requests_view.rs", "    let device_key = q.target_is_here\n        && q.capability != \"route\";\n"),
        ("crates/tunlion-core/src/phone_net.rs", "    can_approve: r.target_is_here,\n"),
    ] {
        let text = tunlion_source_scan::production_keeping_lines(&format!("{early_gate}fn decide() {{\n{copy}}}\n"));
        let hits = unlisted_target_readers(&[(f.to_string(), text)]);
        assert_eq!(hits.len(), 1, "{f}: {copy}");
    }
}

/// Which name a printed command calls a device by is the CLI's resolver's
/// (`devices --json` `commandName`, `device_names::command_name_in`): the
/// window prints it and decides nothing about it.
#[test]
fn the_window_prints_the_clis_command_name() {
    let files = shipped(&["desktop/popover/src"]);
    let defs = calls(&files, &["fn command_name("]);
    assert_eq!(defs.len(), 1, "{defs:?}");
    let (f, line) = defs[0].rsplit_once(':').unwrap();
    assert_eq!(f, "desktop/popover/src/window_model.rs");
    let text = &files.iter().find(|(n, _)| n == f).unwrap().1;
    let def = text.lines().nth(line.parse::<usize>().unwrap() - 1).unwrap();
    assert!(def.contains("(&self)"), "it reads the row, never the other rows: {def}");
    let body: String = text.lines().skip(line.parse::<usize>().unwrap()).take(3).collect();
    assert!(body.contains("self.command"), "{body}");
}

/// "A link to an ask pins it on its asker's page" is one function (pin_ask):
/// the start, a reopen and Details all call it.
#[test]
fn one_function_pins_an_ask() {
    // window.rs's renders states (headless screenshots of fixtures, after
    // the window's own code) set what they draw directly.
    let files: Vec<(String, String)> = shipped(&["desktop/popover/src"])
        .into_iter()
        .map(|(f, t)| {
            let cut = if f.ends_with("/window.rs") { t.find("\n#[cfg(feature = \"renders\")]").map_or(t.as_str(), |i| &t[..i]).to_string() } else { t };
            (f, cut)
        })
        .collect();
    let pins = calls(&files, &["pinned = Some("]);
    assert_eq!(pins.len(), 1, "{pins:?}");
    assert!(pins[0].starts_with("desktop/popover/src/window.rs:"), "{pins:?}");
    let callers = calls(&files, &["pin_ask(&c,", "pin_ask(c,"]);
    assert_eq!(callers.len(), 3, "the start, a link, Details: {callers:?}");
}

/// A person's access lengths and the one the CLI gives when none is picked
/// live in the CLI's let_in.rs (its `OUTSIDER_PAIR_LIFETIME` reads them): no
/// other client file keeps a copy of either.
#[test]
fn the_persons_default_length_is_the_clis() {
    let files: Vec<(String, String)> = shipped(CLIENTS).into_iter().filter(|(f, _)| f != "cli/src/let_in.rs").collect();
    let copies = calls(&files, &["const INVITE_LENGTHS", "const INVITE_DEFAULT_LENGTH", "\"24h\")]"]);
    assert!(copies.is_empty(), "{copies:?}");
    let cli = tunlion_source_scan::workspace_read("cli/src/pair_cmd.rs");
    assert!(cli.contains("OUTSIDER_PAIR_LIFETIME: u64 = crate::let_in::PERSON_PAIR_SECS"), "the CLI's default is let_in's");
}

/// Every shipped line that names the `telemetry` setting, and why it may.
/// Whether connection diagnostics are on when never set is the settings
/// registry's `default` (cli/src/settings.rs, read through `resolve`,
/// `get_bool` and `default_on`): a line that reads the key to decide it
/// again (`global_get("telemetry").map_or(false, ..)`) is not listed here.
const TELEMETRY_READERS: &[(&str, &str, &str)] = &[
    ("cli/src/settings.rs", "key: \"telemetry\",", "the registry entry, whose default decides"),
    ("cli/src/settings.rs", "store: \"telemetry\",", "the registry entry"),
    ("cli/src/settings.rs", "(\"telemetry\", if telemetry { \"on\" } else { \"off\" }),", "setup writes the answer it was given"),
    ("cli/src/settings.rs", "let telemetry = if asked(\"telemetry\") {", "setup asks once"),
    ("cli/src/settings.rs", "Some(yes_no_answer(&crate::prompt_line(TELEMETRY_PROMPT).unwrap_or_default(), default_on(\"telemetry\")))", "setup's default, the registry's"),
    ("cli/src/settings.rs", "let [t, g] = privacy_values(telemetry.unwrap_or_else(|| default_on(\"telemetry\")), stun.unwrap_or(true));", "setup's default, the registry's"),
    ("cli/src/diag.rs", "crate::settings::get_bool(\"telemetry\", None)", "the daemon's reader, through the registry"),
    ("cli/src/set_menu.rs", "(\"This device\", &[\"name\", \"drop-dir\", \"auto-extract\", \"verbosity\", \"explicit-only\", \"lockdown\", \"telemetry\"]),", "the Settings group it is listed in"),
    ("desktop/popover/src/window.rs", "ui.set_set_telemetry(v(\"telemetry\").is_some_and(|x| x.value == \"on\"));", "shows the value the CLI resolved"),
    ("desktop/popover/ui/window.slint", "root.set-value(\"telemetry\", v ? \"on\" : \"off\", \"\", \"\");", "writes the owner's choice"),
];

/// The client lines that name the `telemetry` key and are not listed.
fn unlisted_telemetry_readers(files: &[(String, String)]) -> Vec<String> {
    let mut hits = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default().trim();
            if code.contains("\"telemetry\"") && !TELEMETRY_READERS.iter().any(|(file, line, _)| file == f && *line == code) {
                hits.push(format!("{f}:{}: {code}", i + 1));
            }
        }
    }
    hits
}

/// The shipped Rust and Slint of every client.
fn shipped_with_slint() -> Vec<(String, String)> {
    let mut files = shipped(CLIENTS);
    for (f, p) in tunlion_source_scan::workspace_files_with(&["desktop"], "slint") {
        files.push((f, tunlion_source_scan::read(p)));
    }
    files
}

/// Connection diagnostics are on by default (owner decision 2027-01-01, like
/// the Google STUN server), decided once: the registry entry's `default`.
#[test]
fn one_place_decides_diagnostics_are_on_by_default() {
    let files = shipped_with_slint();
    let hits = unlisted_telemetry_readers(&files);
    assert!(hits.is_empty(), "the telemetry default is decided again outside the settings registry (or a new reader of the key): {hits:#?}");
    for (file, line, why) in TELEMETRY_READERS {
        let text = &files.iter().find(|(f, _)| f == file).unwrap_or_else(|| panic!("{file} ({why}) is not scanned")).1;
        assert!(text.lines().any(|l| l.split("//").next().unwrap_or_default().trim() == *line), "{file} no longer has `{line}` ({why}): drop it from TELEMETRY_READERS");
    }
    // The registry entry says on: the line after `key: "telemetry",` that
    // sets `default:` is `default: "on",`.
    let settings = &files.iter().find(|(f, _)| f == "cli/src/settings.rs").unwrap().1;
    let entry: Vec<&str> = settings.lines().skip_while(|l| l.trim() != "key: \"telemetry\",").take(8).map(str::trim).collect();
    let default = entry.iter().find(|l| l.starts_with("default:")).unwrap_or_else(|| panic!("no default in {entry:?}"));
    assert_eq!(*default, "default: \"on\",", "connection diagnostics are on by default");
}

/// The revert arm: a second default, in any client, is caught.
#[test]
fn a_second_telemetry_default_is_caught() {
    for (f, copy) in [
        ("cli/src/doctor.rs", "    let on = global_get(\"telemetry\").map_or(false, |v| v == \"on\");\n"),
        ("desktop/popover/src/window.rs", "    ui.set_set_telemetry(v(\"telemetry\").map_or(false, |x| x.value == \"on\"));\n"),
        ("crates/tunlion-core/src/phone_net.rs", "    let on = settings.get(\"telemetry\").unwrap_or(\"off\") == \"on\";\n"),
    ] {
        let hits = unlisted_telemetry_readers(&[(f.to_string(), format!("fn decide() {{\n{copy}}}\n"))]);
        assert_eq!(hits.len(), 1, "{f}: {copy}");
    }
}

/// Whose own access on this device a grant is, and how it is ended and
/// extended, is decided once: `grant_cmd::access_here`, carried on each
/// `grants --json` row as `access`. No client finds a device's grants from
/// the words of a grant's summary (a device the window addresses by its key
/// name matched none, and End now said "No grant"), or moves an end itself:
/// the window and tray extend only through `grants::extend_args`, to the end
/// the CLI said.
#[test]
fn only_access_here_decides_a_devices_own_access_here() {
    let cli = shipped(&["cli/src", "crates/tunlion-core/src", "crates/filament-peerloop/src"]);
    let defs = calls(&cli, &["fn access_here("]);
    assert_eq!(defs.len(), 1, "one function decides a device's own access here: {defs:?}");
    assert!(defs[0].starts_with("cli/src/grant_cmd.rs:"), "{defs:?}");
    let desktop = shipped(&["desktop"]);
    let by_words = calls(&desktop, &["summary.starts_with(", "summary.contains(", "summary.find("]);
    assert!(by_words.is_empty(), "a client finds grants by their summary words: {by_words:?}");
}

/// Ending, extending and restoring a device's access are the CLI's actions
/// (`tunlion grants end|extend|restore KEY`: it picks the grants, signs and
/// revokes as one change, and says the words). The window's End now, Extend
/// and Undo, the popover and the tray run those and render the answer: none
/// of them builds a `grant` or `revoke` argv, or picks grants to sign.
#[test]
fn the_desktop_never_composes_an_access_end_or_extend() {
    let clients = shipped(&["desktop/common/src/grants.rs", "desktop/common/src/answer.rs", "desktop/popover/src/window.rs", "desktop/popover/src/lib.rs", "desktop/tray/src"]);
    assert!(clients.len() >= 5, "the scan saw {} files", clients.len());
    let composed = calls(
        &clients,
        &["\"grant\".into()", "\"revoke\".into()", "[\"grant\",", "[\"revoke\",", "grant_args(", "revoke_args(", "regrant_args(", "extends_to).min()", "+ 3600"],
    );
    assert!(composed.is_empty(), "a client composes an access change the CLI owns: {composed:?}");
    // And the CLI's actions are asked for only through grants.rs.
    let cli = shipped(&["cli/src"]);
    assert_eq!(calls(&cli, &["pub(crate) async fn access_cmd("]).len(), 1, "one CLI entry for grants end|extend|restore");
}

/// The Rules page's End now, Revoke and Extend are the CLI's actions by the
/// rule's name (`grants end-rule|extend-rule RULE`: it acts on the rule as it
/// lists it then, and signs the change as one). The page builds no revoke,
/// and no grant-then-revoke, of its own: that once revoked a rule Extend had
/// already replaced, so the replacement kept counting.
#[test]
fn the_rules_page_never_composes_a_rule_change() {
    let page = shipped(&["desktop/popover/src/access_ui.rs", "desktop/common/src/access.rs"]);
    assert_eq!(page.len(), 2, "the scan saw {} files", page.len());
    let composed = calls(&page, &["revoke_args(", "extend_args(", "grant_args(", "vec![\"revoke\"", "[\"revoke\",", "\"revoke\".into()"]);
    assert!(composed.is_empty(), "the Rules page composes a rule change the CLI owns: {composed:?}");
    let asked = calls(&page, &["end_rule_args(", "extend_rule_args("]);
    assert!(asked.len() >= 4, "the page asks the CLI's rule actions: {asked:?}");
}

/// Whether, and where, the owner device asks "is this one of your devices?"
/// is decided once: `pair_host::ask_channel` (a terminal prompt, a `confirm`
/// event for the program holding stdin, the app's screen, or nobody). Every
/// `EnrolOfferInputs` takes its `can_ask` from that channel; the CLI asks it
/// only in `ask_channel_here`, the phone's core only in `owner_join.rs`, and
/// the `--json` event and its answer line are spelled only in `pair_host.rs`.
#[test]
fn only_ask_channel_decides_whether_add_asks_a_person() {
    let files = shipped(&["cli/src", "crates/tunlion-core/src", "crates/filament-peerloop/src"]);
    let defs = calls(&files, &["fn ask_channel("]);
    assert_eq!(defs.len(), 1, "one function decides where add asks: {defs:?}");
    assert!(defs[0].starts_with("crates/filament-peerloop/src/pair_host.rs:"), "{defs:?}");
    let asks = calls(&files, &["ask_channel(AskFacts"]);
    let allowed = |h: &String| h.starts_with("cli/src/pair_cmd.rs:") || h.starts_with("crates/tunlion-core/src/owner_join.rs:");
    assert!(asks.len() == 2 && asks.iter().all(allowed), "ask_channel is asked only by the CLI's ask_channel_here and the phone's core: {asks:?}");
    let copies = unchannelled_can_ask(&files);
    assert!(copies.is_empty(), "an own-device offer decides whether a person is asked without ask_channel: {copies:?}");
    // The CLI's pairing spells neither the event nor the answer line: it
    // calls pair_host's one writer and readers.
    let cli = shipped(&["cli/src/pair_cmd.rs"]);
    for needle in ["\"confirm\"", "\"answer\"", "\"person\""] {
        let hits = calls(&cli, &[needle]);
        assert!(hits.is_empty(), "{needle} is spelled outside pair_host.rs: {hits:?}");
    }
}

/// Every `can_ask:` field of an `EnrolOfferInputs` that is not taken from an
/// `AskChannel` (`.can_ask()`), as `file:line`.
fn unchannelled_can_ask(files: &[(String, String)]) -> Vec<String> {
    let mut hits = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default().trim_start();
            if code.starts_with("can_ask:") && !code.contains(".can_ask()") {
                hits.push(format!("{f}:{}", i + 1));
            }
        }
    }
    hits
}

#[test]
fn the_ask_guard_sees_a_can_ask_decided_in_place() {
    for copy in [
        "can_ask: true,",
        "can_ask: interactive_allowed() && !crate::exit_codes::json_mode(),",
        "can_ask: json && piped,",
    ] {
        let hits = unchannelled_can_ask(&[("cli/src/x.rs".into(), format!("let i = EnrolOfferInputs {{\n    {copy}\n}};\n"))]);
        assert_eq!(hits.len(), 1, "{copy}");
    }
    let ok = "    can_ask: ask_channel_here().can_ask(),\n";
    assert!(unchannelled_can_ask(&[("cli/src/x.rs".into(), ok.into())]).is_empty());
}

/// One reader of the stdin a program holds, per process:
/// `cli/src/program_stdin.rs`. The pairing's question, its code withdrawal
/// and the phone proof's `next-proof` all hear the parent through it; a
/// second reader on that path would split the parent's lines between them.
#[test]
fn one_reader_hears_the_program_holding_stdin() {
    let files = shipped(&["cli/src"]);
    let readers = calls(&files, &["read_from(std::io::BufReader::new(std::io::stdin()))"]);
    assert!(readers.len() == 1 && readers[0].starts_with("cli/src/program_stdin.rs:"), "{readers:?}");
    let path = shipped(&["cli/src/pair_cmd.rs", "cli/src/phone_ask.rs", "cli/src/lockdown_off.rs", "cli/src/owner_ceremony.rs"]);
    let own = calls(&path, &["std::io::stdin()", "io::stdin().lock()"]);
    assert!(own.is_empty(), "a second stdin reader on the add and phone-proof path: {own:?}");
}

/// An owner action reaches the person who asked for it. The desktop runs
/// owner actions as `--json` with a person at the window, so every owner
/// action takes the one ceremony that unlocks the owner key there (the phone,
/// then Touch ID, Windows Hello or the OS password) and queues only where
/// this device can reach no proof: `Ceremony::begin_owner_unlock` then
/// `reaching`. End now on the primary device's Rules page once queued
/// ("Waiting for your primary device to confirm") with nothing to confirm it.
/// And every change on the Rules and Groups pages runs as the window's owner
/// proof run, never as a plain command the window waits on.
#[test]
fn every_owner_action_reaches_the_person() {
    let cli = shipped(&["cli/src"]);
    let queue_only = calls(&cli, &["Ceremony::begin(", "mode_here("]);
    assert!(queue_only.is_empty(), "an owner action begins a ceremony that queues where a person is at the window: {queue_only:?}");
    let reaching = calls(&cli, &[".reaching("]);
    assert!(reaching.iter().any(|h| h.starts_with("cli/src/grant_cmd.rs:")), "grant, revoke, never and the rule actions settle the unlock: {reaching:?}");
    let pages = shipped(&["desktop/popover/src/access_ui.rs"]);
    let plain = calls(&pages, &["run_cli_said(", "run_cli(", "run_cmd("]);
    assert!(plain.is_empty(), "a Rules or Groups change runs as a plain command, not the owner proof run: {plain:?}");
    let runners = calls(&pages, &["super::start_proof("]);
    assert!(!runners.is_empty(), "the pages' changes run through the window's owner proof run");
}

/// Where a queued owner action is confirmed is the CLI's one rule
/// (`owner_ceremony::confirm_here`: on this device, at its terminal, when it
/// holds an owner key no OS prompt can use), carried on the queued answer as
/// `confirm_here`. The window never decides it: it reads that field, shows
/// Approve in a terminal and runs the argv the CLI named. On the primary
/// itself it once said "Waiting for your primary device".
#[test]
fn the_window_never_decides_where_an_owner_action_is_confirmed() {
    let cli = shipped(&["cli/src"]);
    let rule = calls(&cli, &["fn confirm_here("]);
    assert_eq!(rule.len(), 1, "one rule for where a queued owner action is confirmed: {rule:?}");
    assert!(rule[0].starts_with("cli/src/owner_ceremony.rs:"), "{rule:?}");
    let clients = shipped(&["desktop/popover/src", "desktop/tray/src", "desktop/common/src"]);
    let read = calls(&clients, &["grants::confirm_here("]);
    assert!(read.iter().all(|h| h.starts_with("desktop/popover/src/access_ui.rs:")) && !read.is_empty(), "the pages read the CLI's confirm_here: {read:?}");
    let decided = calls(&clients, &["\"pending\", \"confirm\"", "[\"pending\", \"confirm\"]", "\"pending\".into(), \"confirm\""]);
    assert!(decided.is_empty(), "a client builds the confirm command itself instead of the CLI's confirm_here: {decided:?}");
}
