//! Link consumers must use the generation's verdict (`link_liveness`), and
//! only `Liveness::Up` is live. Tokenize instead of grepping lines: comments and
//! strings aren't reads, and splitting a field access over multiple lines must
//! not bypass the guard.
use proc_macro2::{TokenStream, TokenTree};

struct Consumer<'a> {
    file: &'a str,
    fn_name: &'a str,
    forbid_established_at: bool,
}

const CONSUMERS: &[Consumer<'_>] = &[
    // warm-hold
    Consumer {
        file: "crates/filament-peerloop/src/conn.rs",
        fn_name: "warm_hold_tick_with",
        forbid_established_at: true,
    },
    // exec routing & link_reaches_in
    Consumer {
        file: "crates/filament-peerloop/src/conn.rs",
        fn_name: "with_link_observations",
        forbid_established_at: false,
    },
    Consumer {
        file: "crates/filament-peerloop/src/daemon_ctl.rs",
        fn_name: "log_warm_miss",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/daemon_ctl.rs",
        fn_name: "log_warm_pick",
        forbid_established_at: true,
    },
    // LAN discovery dedup
    Consumer {
        file: "crates/filament-peerloop/src/lan_glue.rs",
        fn_name: "has_lan_link_to",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/lan_glue.rs",
        fn_name: "lan_duplicates_for",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/lan_glue.rs",
        fn_name: "direct_paths",
        forbid_established_at: true,
    },
    // status display
    Consumer {
        file: "crates/filament-peerloop/src/daemon_ctl.rs",
        fn_name: "handle_list_warm",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/conn/digest.rs",
        fn_name: "prune_roster_absent",
        forbid_established_at: true,
    },
    // fleet arm & quiet exit & upkeep consumers
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/fleet_link.rs",
        fn_name: "fleet_arm_blocked_by_pair_link",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/phases/exit.rs",
        fn_name: "exit_checks",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs",
        fn_name: "cert_renewal",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs",
        fn_name: "object_gossip",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs",
        fn_name: "owed_fleet_arms",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs",
        fn_name: "owner_ask_push",
        forbid_established_at: true,
    },
    Consumer {
        file: "crates/filament-peerloop/src/conn.rs",
        fn_name: "on_known_peer_left",
        forbid_established_at: true,
    },
    // CLI send loop (link choice, reuse, and down-window tracking)
    Consumer {
        file: "cli/src/send_cmd.rs",
        fn_name: "send_cmd",
        forbid_established_at: true,
    },
];

fn fn_body(tokens: TokenStream, target: &str) -> Option<TokenStream> {
    let mut iter = tokens.into_iter().peekable();
    while let Some(tok) = iter.next() {
        match tok {
            TokenTree::Ident(id) if id == "fn" => {
                if let Some(TokenTree::Ident(name)) = iter.peek() {
                    if name == target {
                        for t in iter.by_ref() {
                            if let TokenTree::Group(g) = t {
                                if g.delimiter() == proc_macro2::Delimiter::Brace {
                                    return Some(g.stream());
                                }
                            }
                        }
                    }
                }
            }
            TokenTree::Group(g) => {
                if let Some(found) = fn_body(g.stream(), target) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

fn raw_reads(tokens: TokenStream, forbid_established_at: bool, hits: &mut Vec<(usize, String)>) {
    let mut member = false;
    for token in tokens {
        match &token {
            TokenTree::Group(g) => raw_reads(g.stream(), forbid_established_at, hits),
            TokenTree::Ident(id) if member => {
                let name = id.to_string();
                let forbidden = matches!(
                    name.as_str(),
                    "is_alive"
                        | "is_dead"
                        | "is_connected"
                        | "has_live_transport"
                        | "link_carries"
                ) || (forbid_established_at && name == "established_at");
                if forbidden {
                    hits.push((id.span().start().line, name));
                }
            }
            _ => {}
        }
        member = matches!(token, TokenTree::Punct(p) if matches!(p.as_char(), '.' | ':'));
    }
}

#[test]
fn link_verdict_guard() {
    let mut hits = Vec::new();
    for c in CONSUMERS {
        let source = tunlion_source_scan::workspace_read(c.file);
        let stream: TokenStream = source
            .parse()
            .unwrap_or_else(|e| panic!("parse {}: {e}", c.file));
        let body = fn_body(stream, c.fn_name)
            .unwrap_or_else(|| panic!("missing fn {} in {}", c.fn_name, c.file));
        let mut reads = Vec::new();
        raw_reads(body, c.forbid_established_at, &mut reads);
        for (line, name) in reads {
            hits.push(format!("{}:{line} ({}): {name}", c.file, c.fn_name));
        }
    }
    hits.sort();
    assert!(hits.is_empty(), "read the link verdict instead:\n{}", hits.join("\n"));
}

/// Strip `#[cfg(test)]` items from a parsed token stream so unit tests on
/// `Transport` impls are not flagged.
fn strip_cfg_test(tokens: TokenStream) -> TokenStream {
    let list: Vec<TokenTree> = tokens.into_iter().collect();
    let mut out = Vec::with_capacity(list.len());
    let mut i = 0;
    while i < list.len() {
        let is_cfg_test = matches!(&list[i], TokenTree::Punct(p) if p.as_char() == '#')
            && matches!(list.get(i + 1), Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Bracket && g.stream().to_string().replace(' ', "") == "cfg(test)");
        if is_cfg_test {
            // Skip `#[cfg(test)]` and the item it annotates (`mod ... { ... }` or `fn ... { ... }`).
            i += 2;
            while i < list.len() {
                let is_semi = matches!(&list[i], TokenTree::Punct(p) if p.as_char() == ';');
                let is_brace = matches!(&list[i], TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace);
                i += 1;
                if is_semi || is_brace {
                    break;
                }
            }
            continue;
        }
        match &list[i] {
            TokenTree::Group(g) => {
                let mut ng = proc_macro2::Group::new(g.delimiter(), strip_cfg_test(g.stream()));
                ng.set_span(g.span());
                out.push(TokenTree::Group(ng));
            }
            other => out.push(other.clone()),
        }
        i += 1;
    }
    out.into_iter().collect()
}

/// CLI files outside `send_cmd.rs` / `temporary_session.rs` / `membership.rs` that
/// legitimately touch session-internal transport I/O or implement `Transport`.
const CLI_SESSION_IO_ALLOWED: &[&str] = &[
    // Active exec session `mux.transport().is_dead()` inside `exec_run` select loop.
    "cli/src/exec_send.rs",
    // One-shot session handshake / presence stamp / peer establishing_progress.
    "cli/src/l2.rs",
    // Active proxy / terminal session `mux.transport().is_alive()` I/O loops.
    "cli/src/l2/proxy.rs",
    "cli/src/l2/terminal.rs",
    // Implements `Transport::is_alive` / `is_dead` for WarmSendTransport.
    "cli/src/send_warm.rs",
];

#[test]
fn cli_link_verdict_guard() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, source) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        let rel = rel.as_str();
        if rel.ends_with("_tests.rs")
            || rel.ends_with("tests.rs")
            || CLI_SESSION_IO_ALLOWED.contains(&rel)
        {
            continue;
        }
        scanned += 1;
        let stream: TokenStream = source
            .parse()
            .unwrap_or_else(|e| panic!("parse {rel}: {e}"));
        let mut reads = Vec::new();
        raw_reads(strip_cfg_test(stream), true, &mut reads);
        for (line, name) in reads {
            hits.push(format!("{rel}:{line}: {name}"));
        }
    }
    assert!(scanned > 40, "guard scanned only {scanned} files");
    hits.sort();
    assert!(
        hits.is_empty(),
        "CLI code outside session-internal I/O must read the link verdict:\n{}",
        hits.join("\n")
    );
}


/// The liveness verdict is a pure function of query time (`verdict_at(now)`).
/// Nobody may read a stored verdict: a process frozen past the ACK windows
/// would keep serving a stale `Up` until the next loop pass.
#[test]
fn no_caller_reads_a_stored_liveness_verdict() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, source) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "pake/src"]) {
        let rel = rel.as_str();
        if rel.ends_with("link_verdict_guard.rs") {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&source).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(".verdict()") {
                hits.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    for (rel, source) in tunlion_source_scan::workspace_sources(&["frontend/src"]) {
        let rel = rel.as_str();
        if rel.ends_with("pake/filament_pake.js") {
            continue;
        }
        scanned += 1;
        for (i, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(".verdict()") || code.contains(".rttMs()") {
                hits.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(scanned > 50, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "read the liveness verdict at query time with verdictAt(now)/rttMs(now):\n{}",
        hits.join("\n")
    );
}
