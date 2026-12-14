//! Link consumers must use the generation's verdict (`link_liveness`), and
//! only `Liveness::Up` is live. Tokenize instead of grepping lines: comments and
//! strings aren't reads, and splitting a field access over multiple lines must
//! not bypass the guard.
use proc_macro2::{TokenStream, TokenTree};
use std::path::Path;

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
    // digest & roster
    Consumer {
        file: "crates/filament-peerloop/src/conn/digest.rs",
        fn_name: "start_owner_sends",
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let mut hits = Vec::new();
    for c in CONSUMERS {
        let source = std::fs::read_to_string(root.join(c.file))
            .unwrap_or_else(|e| panic!("read {}: {e}", c.file));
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
