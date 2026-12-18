//! A sentence names a device the way a person knows it. A verb is handed the
//! device's ADDRESS (the key name a member is addressed by), and the owner kept
//! meeting raw keys in output: "transfers to faa5bb4f8746192f8c24 start at
//! once", "establishment FAILED: 'faa5bb4f8746192f8c24' is a member ...".
//!
//! So a format string in the CLI that interpolates a device address variable
//! (`peer`, `peer_name`, `device`, `device_name`) takes it through one of the
//! named forms, at the point the sentence is built:
//!
//! - `device_names::shown` (or `address_shown`/`shown_in`, and `ping::shown_text`
//!   or `named_for_display` for a lower layer's whole sentence): the name a
//!   person knows the device by;
//! - `device_names::address_form`: the address itself, for what a program
//!   reads (an argument a command line passes on, an ssh host alias, a file
//!   name).
//!
//! A key that is meant to show has its own explicit forms already
//! (`device_ref`'s and `owner_words`' "key 3d0d 9df3"), which take key bytes,
//! not an address variable. `ui::debug`/`ui::trace` lines are diagnostics for
//! a log and keep the address. Anything else fails here, naming the line.

const ADDR: &[&str] = &["peer", "peer_name", "device", "device_name"];
const MACROS: &[&str] = &["format!(", "bail!(", "anyhow!(", "println!(", "eprintln!(", "print!(", "eprint!(", "write!(", "writeln!(", "outln!(", "ensure!("];
const ALLOWED: &[&str] = &["address_form(", "shown(", "address_shown(", "shown_in(", "named_for_display(", "shown_text("];

/// The index just past the `)` that closes the call opened before `i`.
fn close_of(s: &[u8], mut i: usize) -> usize {
    let (mut depth, mut instr, mut esc) = (1i32, false, false);
    while i < s.len() && depth > 0 {
        let c = s[i];
        if instr {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                instr = false;
            }
        } else if c == b'"' {
            instr = true;
        } else if b"([{".contains(&c) {
            depth += 1;
        } else if b")]}".contains(&c) {
            depth -= 1;
        }
        i += 1;
    }
    i - 1
}

/// Every macro call: (start of the name, start of the arguments, the closing paren).
fn calls(s: &str) -> Vec<(usize, usize, usize)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    for m in MACROS {
        let mut from = 0;
        while let Some(at) = s[from..].find(m) {
            let start = from + at;
            // A whole macro name: `format!(`, not `my_format!(`.
            let whole = start == 0 || !(b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_');
            let open = start + m.len();
            if whole {
                out.push((start, open, close_of(b, open)));
            }
            from = open;
        }
    }
    out.sort();
    out
}

/// The call's own arguments, with nested macro calls blanked (their strings
/// are theirs).
fn own_args(s: &str, open: usize, close: usize, all: &[(usize, usize, usize)]) -> String {
    let mut body: Vec<u8> = s.as_bytes()[open..close].to_vec();
    for &(a, _, c) in all {
        if a > open && c < close {
            for k in (a - open)..=(c - open) {
                if body[k] != b'\n' {
                    body[k] = b' ';
                }
            }
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Split at top-level commas, strings respected.
fn split_args(body: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut depth, mut instr, mut esc) = (0i32, false, false);
    for c in body.chars() {
        if instr {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                instr = false;
            }
            continue;
        }
        match c {
            '"' => instr = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// The `{name}` / `{name:...}` captures in the string literals of `args`.
fn captures(args: &[String]) -> Vec<String> {
    let mut caps = Vec::new();
    for a in args {
        let mut rest = a.as_str();
        while let Some(q) = rest.find('"') {
            let after = &rest[q + 1..];
            let mut end = 0;
            let bytes = after.as_bytes();
            let mut esc = false;
            while end < bytes.len() {
                if esc {
                    esc = false;
                } else if bytes[end] == b'\\' {
                    esc = true;
                } else if bytes[end] == b'"' {
                    break;
                }
                end += 1;
            }
            let lit = &after[..end.min(after.len())];
            let mut l = lit;
            while let Some(o) = l.find('{') {
                let t = &l[o + 1..];
                let name: String = t.chars().take_while(|c| c.is_ascii_lowercase() || *c == '_').collect();
                if !name.is_empty() && t[name.len()..].starts_with(['}', ':']) {
                    caps.push(name);
                }
                l = t;
            }
            rest = &after[(end + 1).min(after.len())..];
        }
    }
    caps
}

fn offenders(rel: &str, text: &str) -> Vec<String> {
    let all = calls(text);
    let mut out = Vec::new();
    for &(start, open, close) in &all {
        let before = &text[start.saturating_sub(40)..start];
        let before = before.trim_end().trim_end_matches('&').trim_end();
        if before.ends_with("debug(") || before.ends_with("trace(") {
            continue;
        }
        let args = split_args(&own_args(text, open, close, &all));
        let named: Vec<(String, String)> = args
            .iter()
            .filter_map(|a| {
                let (k, v) = a.split_once('=')?;
                let k = k.trim();
                (!v.starts_with('=') && !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
                    .then(|| (k.to_string(), v.to_string()))
            })
            .collect();
        let line = text[..start].matches('\n').count() + 1;
        for cap in captures(&args) {
            if !ADDR.contains(&cap.as_str()) {
                continue;
            }
            let through = named.iter().find(|(k, _)| *k == cap).is_some_and(|(_, v)| ALLOWED.iter().any(|f| v.contains(f)));
            if !through {
                out.push(format!("{rel}:{line}: {{{cap}}} is printed as it is"));
            }
        }
        for a in args.iter().skip(1) {
            let t = a.trim().trim_start_matches('&');
            if ADDR.contains(&t) {
                out.push(format!("{rel}:{line}: argument `{t}` is printed as it is"));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn every_device_in_a_cli_sentence_goes_through_a_named_form() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        found.extend(offenders(&rel, &tunlion_source_scan::production_keeping_lines(&text)));
    }
    assert!(
        found.is_empty(),
        "{} sentence(s) print a device address as it is; take it through device_names::shown (a person reads it) \
         or device_names::address_form (a program reads it):\n{}",
        found.len(),
        found.join("\n")
    );
}

/// The guard's own reading of a format call, on fixed text.
#[test]
fn the_guard_reads_captures_named_arguments_and_nesting() {
    let bad = r#"fn f(peer: &str) { let _ = format!("link to {peer} is back"); }"#;
    assert_eq!(offenders("x.rs", bad).len(), 1);
    let positional = r#"fn f(peer: &str) { let _ = format!("link to {} is back", peer); }"#;
    assert_eq!(offenders("x.rs", positional).len(), 1);
    let shown = r#"fn f(peer: &str) { let _ = format!("link to {peer} is back", peer = crate::device_names::shown(&peer)); }"#;
    assert!(offenders("x.rs", shown).is_empty());
    let machine = r#"fn f(peer: &str) { let _ = format!(" forward {peer}:22", peer = crate::device_names::address_form(&peer)); }"#;
    assert!(offenders("x.rs", machine).is_empty());
    let nested = r#"fn f(peer: &str) { let _ = format!("check: {}", paint(&format!("tunlion reach {peer}"))); }"#;
    assert_eq!(offenders("x.rs", nested).len(), 1, "the inner call is the offender, once");
    let debug = r#"fn f(peer: &str) { ui::debug(&format!("tunnel up to '{peer}'")); }"#;
    assert!(offenders("x.rs", debug).is_empty(), "a debug line keeps the address");
    let other = r#"fn f(port: u16) { let _ = format!("port {port}"); }"#;
    assert!(offenders("x.rs", other).is_empty());
}

/// Every verb entry (and the helpers it hands the device to) that takes a
/// device as a `DeviceAddr`. A verb joins this list when it is converted.
const TAKES_DEVICE_ADDR: &[(&str, &str)] = &[
    ("cli/src/ping.rs", "pub async fn ping_cmd("),
    ("cli/src/ping.rs", "pub async fn reach_sibling("),
    ("cli/src/ping.rs", "pub async fn reach_until_direct("),
    ("cli/src/ping.rs", "pub(crate) async fn how_reached("),
    ("cli/src/doctor.rs", "pub async fn doctor_cmd("),
    ("cli/src/exec_send.rs", "pub(crate) async fn exec_cmd("),
    ("cli/src/exec_warm.rs", "pub(crate) async fn try_exec("),
    ("cli/src/l2/terminal.rs", "pub async fn pty_cmd("),
    ("cli/src/l2/ssh.rs", "pub async fn ssh_cmd("),
    ("cli/src/l2/ssh.rs", "pub(crate) async fn ensure_peer_bootstrap("),
    ("cli/src/l2/ssh.rs", "pub(crate) async fn rebootstrap_peer("),
    ("cli/src/send_cmd.rs", "pub(crate) async fn send_cmd("),
    ("cli/src/send_cmd/wording.rs", "pub(crate) fn unreachable_from_here_message("),
    ("cli/src/send_cmd/wording.rs", "pub(crate) fn offline_message_with("),
    ("cli/src/send_cmd/wording.rs", "pub(crate) fn final_refusal_remedy("),
    ("cli/src/send_cmd/wording.rs", "pub(crate) fn unrecognized_message("),
    ("cli/src/l2.rs", "pub async fn netcat_cmd("),
    ("cli/src/l2.rs", "pub async fn forward_cmd("),
    ("cli/src/l2.rs", "pub(crate) fn forward_denied_line("),
    ("cli/src/l2.rs", "pub(crate) fn forward_unreachable_line("),
    ("cli/src/l2.rs", "pub(crate) fn forward_exposed_note("),
    ("cli/src/l2.rs", "pub async fn mount_cmd("),
    ("cli/src/mount.rs", "pub async fn mount_cmd("),
    ("cli/src/sync_cmd.rs", "pub(crate) async fn run("),
    ("cli/src/backup.rs", "pub async fn backup_cmd("),
    ("cli/src/lockdown_off.rs", "pub(crate) async fn run_remote("),
    ("cli/src/refusal.rs", "pub(crate) fn head("),
    ("cli/src/refusal.rs", "pub(crate) fn explain("),
    ("cli/src/refusal.rs", "pub(crate) fn explain_frame("),
    ("cli/src/refusal.rs", "pub(crate) fn explain_refused("),
    ("cli/src/refusal.rs", "pub(crate) fn remedy_for_device("),
    ("cli/src/refusal.rs", "pub(crate) fn lockdown_refusal("),
    ("cli/src/access_ask.rs", "pub(crate) fn refused_from("),
    ("cli/src/access_ask.rs", "pub(crate) fn queued_text("),
    ("cli/src/access_ask.rs", "pub(crate) fn ask_cmd("),
    ("cli/src/pair_cmd.rs", "pub(crate) fn expose_unmet_msg("),
    ("cli/src/pair_cmd.rs", "pub(crate) fn external_pairing_notice("),
    ("cli/src/pair_cmd.rs", "pub(crate) fn enrolled_final_line("),
    ("cli/src/fleet_ui/pair_ui.rs", "pub fn render_same_person_banner("),
    ("cli/src/fleet_ui/requests.rs", "pub fn render_approve_success("),
    ("cli/src/render.rs", "pub(crate) fn l2_opening("),
    ("cli/src/render.rs", "pub(crate) fn ping_header("),
    ("cli/src/forward_view.rs", "pub(crate) fn summary_line("),
    ("cli/src/identity_flow.rs", "pub(crate) fn link_died_error("),
    ("cli/src/identity_state.rs", "pub(crate) fn ceiling_refusal_here("),
    ("cli/src/reset_hints.rs", "pub(crate) fn offline_hint("),
    ("cli/src/l2.rs", "pub(crate) fn key_member_unreachable("),
    ("cli/src/l2.rs", "pub async fn dial_cmd("),
];

/// `DeviceAddr` carries a device's address and can reach output only through
/// `shown()` or `address_form()`: the compiler is the guard for every
/// variable that holds one, whatever it is called. That holds only while the
/// type has no other way out: no `Display`, `Debug`, `Deref` or `AsRef`, and
/// a field no other module can read.
#[test]
fn a_device_address_has_no_way_into_output_but_its_two_forms() {
    let names = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/device_names.rs"));
    assert!(names.contains("pub(crate) struct DeviceAddr(String);"), "DeviceAddr's field is private to device_names");
    let decl = names.find("pub(crate) struct DeviceAddr(").expect("DeviceAddr");
    let derive = names[..decl].rsplit("#[derive(").next().and_then(|d| d.split(')').next()).unwrap_or_default();
    assert!(!derive.contains("Debug"), "DeviceAddr derives Debug: `{{:?}}` would print the address");
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        let prod = tunlion_source_scan::production(&text);
        for line in prod.lines().filter(|l| l.contains("for DeviceAddr") || l.contains("for crate::device_names::DeviceAddr")) {
            panic!("{rel}: `{}`: DeviceAddr gets another way into output", line.trim());
        }
    }
    // The verbs that take a device through it, each from its entry.
    for (rel, head) in TAKES_DEVICE_ADDR {
        let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        let at = text.find(head).unwrap_or_else(|| panic!("{rel}: {head} gone"));
        let sig = &text[at..at + text[at..].find('{').unwrap_or(300)];
        assert!(sig.contains("DeviceAddr"), "{rel}: {head} takes the device as a plain string again");
    }
}
