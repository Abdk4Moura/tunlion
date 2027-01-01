//! Which link reaches a device is ONE decision for every verb that connects
//! to one: ssh, shell, exec, forward, nc and mount.
//!
//! - The daemon carries a verb's request on the link `conn::warm_link_for`
//!   picks, and a request that finds none yet is held or answered by
//!   `conn::hold_or_answer_miss`, for every verb alike (`ReqKind::holdable`).
//! - The CLI, when the daemon did not carry the request, reaches the device by
//!   one rule, `l2::dials_cold_to`: a pairing is dialled, a member is not,
//!   over the one reach decision `device_names::reach_of`.
//! - ssh reads the acceptor's bootstrap answer in one place, so the copy the
//!   daemon relays and the one a cold dial hears cannot mean different things.
//!
//! 2027-01-01: `tunlion exec macs-macbook-pro` ran while `tunlion ssh
//! macs-macbook-pro` said "the daemon holds no link to it" 10 of 10 times.
//! ssh read the daemon's answer (no host keys: no sshd there) as a miss and
//! fell to a cold dial a member never has; and right after a daemon start its
//! bootstrap and data link were refused where an exec was held for the link.

/// Production text (test modules cut, lines kept) of every non-test Rust file
/// under `scopes`.
fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

fn file<'a>(files: &'a [(String, String)], rel: &str) -> &'a str {
    &files.iter().find(|(f, _)| f == rel).unwrap_or_else(|| panic!("{rel} is scanned")).1
}

/// `file:line` of every line in `files` whose code (before a `//`) contains
/// `needle`.
fn hits(files: &[(String, String)], needle: &str) -> Vec<String> {
    let mut out = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            if l.split("//").next().unwrap_or_default().contains(needle) {
                out.push(format!("{f}:{}", i + 1));
            }
        }
    }
    out
}

/// Every daemon handler that carries a verb to a device over its link.
const CARRIERS: &[(&str, &str, &str)] = &[
    ("crates/filament-peerloop/src/daemon_ctl.rs", "pub async fn handle_warm_open(", "nc, ssh's data link, forward"),
    ("crates/filament-peerloop/src/daemon_ctl.rs", "pub async fn handle_warm_bootstrap(", "ssh's host-key bootstrap"),
    ("crates/filament-peerloop/src/daemon_ctl.rs", "pub async fn handle_warm_pty(", "shell"),
    ("crates/filament-peerloop/src/daemon_ctl.rs", "pub async fn handle_warm_stream(", "mount (a member's stream)"),
    ("crates/filament-peerloop/src/l2/warm_exec.rs", "pub async fn handle_warm_exec(", "exec"),
    ("crates/filament-peerloop/src/l2/warm_send.rs", "let Some((pid, t)) = warm_link_for(conn, &peer) else {", "send"),
];

#[test]
fn the_daemon_carries_every_verb_on_the_one_link_decision() {
    let files = shipped(&["crates/filament-peerloop/src"]);
    for (rel, head, verb) in CARRIERS {
        let text = file(&files, rel);
        let start = text.find(head).unwrap_or_else(|| panic!("{rel}: no `{head}` ({verb})"));
        // To the end of the function: its closing line at the left margin.
        let body = &text[start..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        assert!(body.contains("warm_link_for(conn, &peer)"), "{rel} ({verb}): its link is not `warm_link_for`'s");
        assert!(
            body.contains("hold_or_answer_miss("),
            "{rel} ({verb}): a request that finds no link yet is not held or answered by `hold_or_answer_miss`"
        );
    }
    // No second way to pick a device's link by its name.
    let pickers = hits(&files, "warm_link_for_in(");
    assert!(
        pickers.len() == 2 && pickers.iter().all(|h| h.starts_with("crates/filament-peerloop/src/conn.rs:")),
        "`warm_link_for_in` is defined and called once, in conn.rs by `warm_link_for`: {pickers:?}"
    );
    // Every carried verb is held alike while its link is in flight.
    let control = file(&files, "crates/filament-peerloop/src/control.rs");
    let holdable = tunlion_source_scan::body_of(control, "pub fn holdable(", "    }");
    for kind in ["Pty", "Exec", "SendLink", "Open", "Stream", "Bootstrap"] {
        assert!(
            holdable.contains(&format!("ReqKind::{kind} {{ peer, hold_until, .. }}")),
            "ReqKind::{kind} is not held for a link in flight like the others"
        );
    }
}

#[test]
fn a_verb_the_daemon_did_not_carry_reaches_the_device_by_one_rule() {
    let files = shipped(&["cli/src"]);
    // The rule, once: `dials_cold` is defined and read in `dials_cold_to` only.
    let rule = hits(&files, "dials_cold(");
    assert!(
        rule.len() == 2 && rule.iter().all(|h| h.starts_with("cli/src/l2.rs:")),
        "`l2::dials_cold` is read only by `l2::dials_cold_to`: {rule:?}"
    );
    let l2 = file(&files, "cli/src/l2.rs");
    let to = tunlion_source_scan::body_of(l2, "pub(crate) fn dials_cold_to(", "}");
    assert!(to.contains("dials_cold(crate::device_names::reach_of(peer.address_form()))"), "{to}");
    assert!(to.contains("peer: &crate::device_names::DeviceAddr"), "the rule takes a device, not a string");
    // How a name is reached (a pairing, the fleet, the daemon's link, or no
    // device) is decided once, by `device_names::reach_of`, over the facts
    // `reach_in` orders. 2027-01-01 agent demo: `exec studio` ran while
    // `forward studio:11434` said "no known device named 'studio'": forward
    // and the proxy asked their own "pairing or key member", which missed an
    // owner device a key member met. No verb asks a fact of reach itself.
    let names = file(&files, "cli/src/device_names.rs");
    let reach = tunlion_source_scan::body_of(names, "pub(crate) fn reach_of(", "}");
    for fact in ["pairing_of(name)", "is_key_member_only(name)", "is_unpaired_owner_device(name)", "fleet_indexed_name(name)"] {
        assert!(reach.contains(fact), "reach_of reads {fact}: {reach}");
    }
    let reachable = tunlion_source_scan::body_of(names, "pub(crate) fn is_reachable_name(", "}");
    assert!(reachable.contains("reach_of(name) != Reach::Unknown"), "is_reachable_name is reach_of's: {reachable}");
    for fact in ["is_key_member_only(", "is_unpaired_owner_device("] {
        let askers: Vec<String> = hits(&files, fact)
            .into_iter()
            .filter(|h| !h.starts_with("cli/src/device_names.rs:"))
            .collect();
        assert!(askers.is_empty(), "`{fact}` is a fact of `device_names::reach_of`, never a verb's own question: {askers:?}");
    }
    for (verb, needle) in [
        ("cli/src/send_cmd.rs", "crate::device_names::reach_of(name) == crate::device_names::Reach::DaemonLink"),
        ("cli/src/l2/proxy.rs", "crate::device_names::is_reachable_name(peer)"),
        ("cli/src/l2.rs", "if !crate::device_names::is_reachable_name(peer.address_form())"),
    ] {
        assert!(file(&files, verb).contains(needle), "{verb} asks the one reach decision");
    }
    // A verb never picks the secret a cold dial uses: that is `bring_up_to_known`'s.
    for verb in [
        "cli/src/l2/ssh.rs",
        "cli/src/l2/terminal.rs",
        "cli/src/exec_send.rs",
        "cli/src/exec_warm.rs",
        "cli/src/mount.rs",
        "cli/src/ping.rs",
        "cli/src/sync_cmd.rs",
    ] {
        let text = file(&files, verb);
        for needle in ["pairing_of(", "fleet::rv(", "try_fleet_rendezvous(", "is_unpaired_owner_device("] {
            assert!(!text.contains(needle), "{verb}: `{needle}` picks how to reach a device outside the one rule");
        }
    }
}

#[test]
fn ssh_reads_the_bootstrap_answer_in_one_place() {
    let files = shipped(&["cli/src/l2"]);
    let ssh = file(&files, "cli/src/l2/ssh.rs");
    let reads = ssh.matches("v[\"hostkeys\"]").count();
    assert_eq!(reads, 1, "ssh reads the acceptor's host keys in `bootstrap_info` only");
    let body = tunlion_source_scan::body_of(ssh, "fn bootstrap_info(", "}");
    assert!(body.contains("v[\"hostkeys\"]"), "the host keys are read in `bootstrap_info`");
    assert!(ssh.contains("Some(\"shell-bootstrap-ack\") => break bootstrap_info(&v),"), "the cold ack goes through `bootstrap_info`");
    let warm = tunlion_source_scan::body_of(ssh, "fn warm_bootstrap_answer(", "}");
    assert!(warm.contains("Some(bootstrap_info(v))"), "the relayed ack goes through `bootstrap_info`");
}

/// A request the daemon holds is waited on in one place, with the one
/// ceiling: `tunlion_client::read_past_held`. A loop of its own over `held`
/// lines had no bound, and a daemon that never answered hung the verb.
#[test]
fn a_held_request_is_waited_on_in_one_place() {
    let files = shipped(&["cli/src", "crates/tunlion-client/src", "crates/tunlion-core/src", "desktop"]);
    let loops = hits(&files, "is_held(");
    assert!(
        loops.iter().all(|h| h.starts_with("crates/tunlion-client/src/lib.rs:")) && loops.len() == 2,
        "`is_held` is defined and read once, by `read_past_held`: {loops:?}"
    );
    let client = file(&files, "crates/tunlion-client/src/lib.rs");
    let wait = tunlion_source_scan::body_of(client, "pub async fn read_past_held<", "    }");
    assert!(wait.contains("held_answer_within(&line)") && wait.contains("HELD_ANSWER_SLACK"), "the wait past `held` is bounded by the deadline the daemon stated");
}

/// Whether a held request's client is still there is asked in one place,
/// where held requests are released (`Conn::take_ready_held`), through
/// `Req::client_gone`: a request whose client left is never sent.
#[test]
fn a_held_request_is_released_only_while_its_client_is_there() {
    let files = shipped(&["crates/filament-peerloop/src", "cli/src"]);
    let asks = hits(&files, "client_gone(");
    assert!(
        asks.len() == 2
            && asks.iter().any(|h| h.starts_with("crates/filament-peerloop/src/control.rs:"))
            && asks.iter().any(|h| h.starts_with("crates/filament-peerloop/src/conn.rs:")),
        "`Req::client_gone` is defined once and asked once, by `take_ready_held`: {asks:?}"
    );
    let conn = file(&files, "crates/filament-peerloop/src/conn.rs");
    let release = tunlion_source_scan::body_of(conn, "pub fn take_ready_held(", "    }");
    assert!(release.contains("if req.client_gone() {"), "the release point drops a request whose client left");
}
