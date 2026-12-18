//! A sentence names a device the way a person knows it. A verb is handed the
//! device's ADDRESS (the key name a member is addressed by), and the owner kept
//! meeting raw keys in output: "transfers to faa5bb4f8746192f8c24 start at
//! once", "establishment FAILED: 'faa5bb4f8746192f8c24' is a member ...".
//!
//! A device address is a `DeviceAddr` (cli/src/device_names.rs): no `Display`,
//! no `Debug`, a private field, so it reaches output only through `shown()`
//! (the name a person knows the device by) or `address_form()` (what a
//! program reads). The compiler keeps it out of a sentence whatever the
//! variable is called. This file keeps the type honest (no other way out),
//! pins the verbs that take it, and pins the machine boundary: the few
//! functions that still take an address as a plain string, each handing it
//! to a program.

/// The machine boundary: the only functions in `cli/src` that may take a
/// device's address as a plain string. Each hands it to a program, never to
/// a person: a control-socket request (`ctl`), a cache or store lookup, the
/// ssh plumbing (host alias, cache key, transport args), the daemon host's
/// trait. Every other function that takes a device takes a `DeviceAddr`, so
/// the compiler, not a pattern, keeps the address out of a sentence. A new
/// string device parameter anywhere else fails here; adding one to this list
/// is a decision that it reaches no person.
const ADDRESS_BOUNDARY: &[(&str, &str, &str)] = &[
    ("cli/src/main.rs", "default_mount_point", "peer"),
    ("cli/src/main.rs", "request_bar", "peer"),
    ("cli/src/main.rs", "request_bar_in", "peer"),
    ("cli/src/main.rs", "withdraw_requests_for", "peer"),
    ("cli/src/ctl.rs", "forward_probe", "peer"),
    ("cli/src/ctl.rs", "try_bootstrap", "peer"),
    ("cli/src/ctl.rs", "try_dial", "peer"),
    ("cli/src/ctl.rs", "try_dial_reason", "peer"),
    ("cli/src/ctl.rs", "try_mount", "peer"),
    ("cli/src/ctl.rs", "try_open", "peer"),
    ("cli/src/ctl.rs", "try_open_reason", "peer"),
    ("cli/src/ctl.rs", "try_ping", "peer"),
    ("cli/src/ctl.rs", "try_ping_verdict", "peer"),
    ("cli/src/ctl.rs", "try_pty_reason", "peer"),
    ("cli/src/ctl.rs", "try_remote_lockdown", "peer"),
    ("cli/src/ctl.rs", "try_stream", "peer"),
    ("cli/src/daemon_health.rs", "refusal_from", "peer"),
    ("cli/src/device_names.rs", "mount_peer_in", "peer"),
    ("cli/src/expose.rs", "is_keyword", "peer"),
    ("cli/src/expose.rs", "peer_name", "peer"),
    ("cli/src/first_screen.rs", "remember_shell", "device"),
    ("cli/src/host_impl.rs", "enqueue_request_if_requestable", "peer"),
    ("cli/src/host_impl.rs", "prepare_mount_transport", "peer"),
    ("cli/src/host_impl.rs", "request_bar", "peer"),
    ("cli/src/l2/proxy.rs", "access_member_for", "peer"),
    ("cli/src/l2/proxy.rs", "mesh_peer_known", "peer"),
    ("cli/src/l2/proxy.rs", "serve_mesh_connect", "peer"),
    ("cli/src/l2.rs", "forward_target_is_self", "peer"),
    ("cli/src/l2.rs", "note_presence", "peer_name"),
    ("cli/src/l2.rs", "note_route", "peer"),
    ("cli/src/l2.rs", "take_route", "peer"),
    ("cli/src/l2/ssh.rs", "l3_mesh_addr", "peer"),
    ("cli/src/l2/ssh.rs", "login_cache_key", "peer"),
    ("cli/src/l2/ssh.rs", "ssh_host_alias", "peer"),
    ("cli/src/l2/ssh.rs", "ssh_transport_args", "peer"),
    ("cli/src/lockdown_off.rs", "prompt_name", "device"),
    ("cli/src/owner_proof.rs", "resolve_expose_peer_device_key", "peer"),
    ("cli/src/platform/member_stream.rs", "open", "peer"),
    ("cli/src/refusal.rs", "is_own_device", "peer"),
    ("cli/src/refusal.rs", "key_member", "peer"),
    ("cli/src/refusal.rs", "peer_facts", "peer"),
    ("cli/src/reset_hints.rs", "successor_of", "peer"),
    ("cli/src/runtime_support.rs", "add_pending_request", "peer"),
    ("cli/src/send_warm.rs", "handshake", "peer"),
    ("cli/src/send_warm.rs", "try_send_link_at", "peer"),
    ("cli/src/send_warm.rs", "try_send_link", "peer"),
    ("cli/src/settings.rs", "peer_get_at", "device"),
    ("cli/src/settings.rs", "peer_get", "device"),
    ("cli/src/sshkeys.rs", "bootstrap_cache_clear", "device"),
    ("cli/src/sshkeys.rs", "bootstrap_cache_get", "device"),
    ("cli/src/sshkeys.rs", "bootstrap_cache_put", "device"),
];

/// Every function in `cli/src` production code with a `peer`, `peer_name`,
/// `device` or `device_name` parameter of type `&str`: (file, fn, param).
fn string_device_params() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        let prod = tunlion_source_scan::production(&text);
        let mut rest = prod.as_str();
        while let Some(at) = rest.find("fn ") {
            let after = &rest[at + 3..];
            let name: String = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let Some(open) = after.find('(') else { break };
            let Some(body) = after.find('{') else { break };
            if !name.is_empty() && open < body {
                let params = &after[open..body];
                for v in ["peer", "peer_name", "device", "device_name"] {
                    for pat in [format!("{v}: &str"), format!("{v}: &'_ str")] {
                        let hit = params.match_indices(&pat).any(|(i, _)| {
                            i == 0 || !params.as_bytes()[i - 1].is_ascii_alphanumeric() && params.as_bytes()[i - 1] != b'_'
                        });
                        if hit {
                            out.push((rel.clone(), name.clone(), v.to_string()));
                        }
                    }
                }
            }
            rest = &after[name.len().max(1)..];
        }
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn a_device_address_is_a_plain_string_only_at_the_machine_boundary() {
    let found = string_device_params();
    let strays: Vec<String> = found
        .iter()
        .filter(|(f, n, v)| !ADDRESS_BOUNDARY.iter().any(|(bf, bn, bv)| bf == f && bn == n && bv == v))
        .map(|(f, n, v)| format!("{f}: fn {n}({v}: &str)"))
        .collect();
    assert!(
        strays.is_empty(),
        "these take a device as a plain string outside the machine boundary; take a DeviceAddr:\n{}",
        strays.join("\n")
    );
    let gone: Vec<String> = ADDRESS_BOUNDARY
        .iter()
        .filter(|(f, n, v)| !found.iter().any(|(ff, fnn, fv)| ff == f && fnn == n && fv == v))
        .map(|(f, n, v)| format!("{f}: fn {n}({v})"))
        .collect();
    assert!(gone.is_empty(), "no longer at the boundary (drop them from the list):\n{}", gone.join("\n"));
}


/// Where a device's ADDRESS (`address_form()`) is written into text, by file
/// and a piece of the call that names it: only strings a program reads (an
/// ssh ProxyCommand, an invitation's file name). A sentence names the device
/// with `shown()`; a sentence built with `address_form()` printed the key
/// that the reach header showed until this guard.
const ADDRESS_IN_TEXT: &[(&str, &str)] = &[
    ("cli/src/identity_state.rs", "-invite.txt"),
    ("cli/src/l2/ssh.rs", " forward {peer}:{rport} --stdio"),
];

const MACROS: &[&str] = &["format!(", "bail!(", "anyhow!(", "println!(", "eprintln!(", "print!(", "eprint!(", "write!(", "writeln!(", "outln!(", "ensure!("];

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

#[test]
fn an_address_is_written_into_text_only_where_a_program_reads_it() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        let prod = tunlion_source_scan::production_keeping_lines(&text);
        let all = calls(&prod);
        for &(start, open, close) in &all {
            let before = prod[start.saturating_sub(40)..start].trim_end().trim_end_matches('&').trim_end();
            if before.ends_with("debug(") || before.ends_with("trace(") {
                continue;
            }
            let own = own_args(&prod, open, close, &all);
            if !own.contains(".address_form()") {
                continue;
            }
            if ADDRESS_IN_TEXT.iter().any(|(f, piece)| *f == rel && own.contains(piece)) {
                continue;
            }
            let line = prod[..start].matches('\n').count() + 1;
            found.push(format!("{rel}:{line}"));
        }
    }
    assert!(found.is_empty(), "a device's address is written into text a person reads; name it with shown():\n{}", found.join("\n"));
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
    ("cli/src/l2.rs", "pub(crate) async fn bring_up_to_known("),
    ("cli/src/l2.rs", "pub async fn establish_probe_within("),
    ("cli/src/status_cmd.rs", "pub(crate) fn clamped_line("),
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

/// Inside `send_cmd`, the target a transfer is for is a `DeviceAddr` at every
/// binding that carries it (the --to device, the key-member and warm-link
/// targets, the pairing and local-network targets, the fleet target, the
/// repaired-link target), so no sentence in the transfer machinery can be
/// built from its raw string. The link manager's match pair is the one
/// machine copy, named so (`known_target_pair`).
#[test]
fn send_carries_its_target_as_a_device_addr() {
    let send = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/send_cmd.rs"));
    for binding in [
        "let mut to: Option<DeviceAddr> = to;",
        "let key_target: Option<DeviceAddr> =",
        "let warm_name: Option<DeviceAddr> =",
        "let lan_target: Option<(DeviceAddr, String)> =",
        "let fleet_target_name: DeviceAddr =",
        "let brokered_target: Option<(DeviceAddr, String)> =",
        "let known_target: Option<(DeviceAddr, String)> =",
        "let retry_target: Option<(DeviceAddr, Option<String>)> =",
    ] {
        assert!(send.contains(binding), "send_cmd.rs: `{binding}` is gone; its target is a plain string again");
    }
    for plain in ["let to: Option<String>", "let mut to: Option<String>", "known_target: Option<(String, String)>"] {
        assert!(!send.contains(plain), "send_cmd.rs carries its target as a plain string: `{plain}`");
    }
}
