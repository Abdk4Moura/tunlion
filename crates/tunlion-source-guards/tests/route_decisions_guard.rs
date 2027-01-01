//! Subnet routes and exit nodes: each decision has one function, and the
//! sites that need it call that function rather than deciding again.
//!
//! - which prefixes a router serves: `mesh::route::served_prefixes`
//! - whether a device can forward: `mesh::route::can_forward`
//! - which exit node is in use: `mesh::route::exit_choice`
//! - which prefixes owner grants name a router for: `Engine::route_prefixes_on`
//! - which networks a device is on: `tunlion_lan::iface::lan_networks`
//! - what a device offers as a router, and its words: `api_types::route_offers`,
//!   `api_types::route_offer_words` (the CLI and the window both)
//! - the exit node picker's rows: `api_types::exit_choices` (both clients)
//! - whether a route grant asks the owner instead: `grant_cmd::route_ask_path`
//! - which exit grants a new one replaces: `owner_plan::exit_grants_replaced`
//! - which routes this device installs for its exit node now, on every
//!   platform: `l3::exit_route::exit_plan`
//! - whether the exit node is in use (status `inUse`): `l3::exit_in_use_now`,
//!   from what the system reports capturing (`exit_route::policy_pass`,
//!   `exit_route::split_pass`), never from the choice or a memory
//! - keeping tunlion's own traffic off an exit route: the sockets, marked
//!   where they are made (`underlay::bind_underlay`); never a list of their
//!   addresses
//! - why a device cannot forward: `mesh::route::forward_block`; which granted
//!   exits cannot be used here: `mesh::route::unusable_exits`; their words:
//!   `api_types::exit_unusable_words` (the CLI and the window both)
//!
//! A second definition anywhere fails here, and so does a client site that
//! stops calling its decision.

/// (the definition's text, the one file that may hold it)
const HOMES: &[(&str, &str)] = &[
    ("fn served_prefixes(", "crates/filament-peerloop/src/mesh/route.rs"),
    ("fn can_forward(", "crates/filament-peerloop/src/mesh/route.rs"),
    ("fn exit_choice(", "crates/filament-peerloop/src/mesh/route.rs"),
    ("fn route_prefixes_on(", "crates/tunlion-access/src/engine.rs"),
    ("fn lan_networks(", "crates/tunlion-lan/src/iface.rs"),
    ("fn route_offers(", "cli/src/api_types.rs"),
    ("fn route_offer_words(", "cli/src/api_types.rs"),
    ("fn exit_choices(", "cli/src/api_types.rs"),
    ("fn route_ask_path(", "cli/src/grant_cmd.rs"),
    ("fn exit_grants_replaced<", "crates/filament-peerloop/src/owner_plan.rs"),
    ("fn exit_plan(", "crates/filament-peerloop/src/l3/exit_route.rs"),
    ("fn exit_in_use_now(", "crates/filament-peerloop/src/l3/mod.rs"),
    ("fn policy_pass(", "crates/filament-peerloop/src/l3/exit_route.rs"),
    ("fn split_pass(", "crates/filament-peerloop/src/l3/exit_route.rs"),
    ("fn forward_block(", "crates/filament-peerloop/src/mesh/route.rs"),
    ("fn unusable_exits<", "crates/filament-peerloop/src/mesh/route.rs"),
    ("fn exit_unusable_words(", "cli/src/api_types.rs"),
];

/// (a site, the call it must make)
const CALLERS: &[(&str, &str)] = &[
    ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", "served_prefixes("),
    ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", "can_forward("),
    ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", "lan_networks("),
    ("crates/filament-peerloop/src/access_gate.rs", "route_prefixes_on("),
    ("crates/filament-peerloop/src/l3/mod.rs", "exit_choice("),
    ("cli/src/grant_pick.rs", "can_forward("),
    ("cli/src/grant_pick.rs", "lan_networks("),
    ("cli/src/grant_pick.rs", "route_offers("),
    ("cli/src/grant_pick.rs", "route_offer_words("),
    ("cli/src/set_menu.rs", "exit_choices("),
    ("cli/src/grant_cmd.rs", "owner_plan::exit_grants_replaced("),
    ("desktop/popover/src/window_model.rs", "route_offers("),
    ("desktop/popover/src/window_model.rs", "route_offer_words("),
    ("desktop/popover/src/window_model.rs", "exit_choices("),
    ("crates/filament-peerloop/src/l3/mod.rs", "exit_route::exit_plan("),
    ("crates/filament-peerloop/src/l3/mod.rs", "exit_in_use_now("),
    ("crates/filament-peerloop/src/l3/mod.rs", "exit_route::policy_pass("),
    ("crates/filament-peerloop/src/l3/mod.rs", "exit_route::split_pass("),
    // Every socket tunlion opens to the underlay is marked where it is made.
    ("crates/filament-transport/src/direct/handshake.rs", "underlay::bind_underlay("),
    ("crates/filament-transport/src/relay/turn_client.rs", "underlay::bind_underlay("),
    ("crates/filament-transport/src/turn_bridge.rs", "underlay::connect_tcp("),
    ("crates/filament-transport/src/live.rs", "set_socket_setup("),
    ("crates/filament-peerloop/src/holepunch.rs", "underlay::bind_underlay("),
    ("crates/filament-signal/src/lib.rs", "underlay::connect_tcp("),
    ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", "forward_block("),
    ("crates/filament-peerloop/src/recv/dispatch/phases/ctl.rs", "unusable_exits("),
    ("cli/src/status_cmd.rs", "exit_unusable_words("),
    ("desktop/popover/src/window_model.rs", "exit_unusable_words("),
    ("crates/filament-peerloop/src/recv/dispatch/phases/ctl.rs", "\"inUse\": exits.in_use"),
];

/// `status` says an exit node is in use only from the installed routes: no
/// site reports the choice as in use (the Mac that said `inUse: dovm` while
/// its daemon ignored the route), and no platform installs exit routes from
/// a plan of its own.
#[test]
fn in_use_is_never_the_choice_and_no_second_exit_plan_exists() {
    let mut wrong = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let body = tunlion_source_scan::production(&text);
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("\"inUse\":exits.chosen") || compact.contains("\"inUse\":e.chosen") {
            wrong.push(format!("{rel} reports the chosen exit as in use"));
        }
        for renderer in ["install_plan(", "helper_lines("] {
            let calls = body.match_indices(renderer).filter(|(i, _)| !body[..*i].ends_with("fn ")).count();
            if calls > 0 && rel != "crates/filament-peerloop/src/l3/mod.rs" && rel != "crates/filament-peerloop/src/l3/exit_route.rs" {
                wrong.push(format!("{rel} renders exit routes ({renderer}) outside the L3 reconcile"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn each_route_decision_is_defined_once_in_its_home() {
    let mut found: Vec<(String, String)> = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let body = tunlion_source_scan::production(&text);
        for (def, _) in HOMES {
            for (i, _) in body.match_indices(def) {
                // `fn route_offers(` but not `fn x_route_offers(`.
                if body[..i].ends_with(|c: char| c == ' ' || c == '\n' || c == '(') || i == 0 {
                    found.push((def.to_string(), rel.clone()));
                }
            }
        }
    }
    let mut wrong = Vec::new();
    for (def, home) in HOMES {
        let at: Vec<&String> = found.iter().filter(|(d, _)| d == def).map(|(_, r)| r).collect();
        if at.len() != 1 || at[0] != home {
            wrong.push(format!("{def} should be defined once, in {home}; found in {at:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_site_asks_its_route_decision() {
    let mut missing = Vec::new();
    for (rel, call) in CALLERS {
        let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        if !text.contains(call) {
            missing.push(format!("{rel} does not call {call}"));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// Tunlion's own traffic is kept off an exit route by marking its sockets,
/// not by listing addresses: no address-list machinery comes back.
#[test]
fn no_address_list_keeps_traffic_off_an_exit_route() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let body = tunlion_source_scan::production(&text);
        for gone in ["fn underlay_now(", "fn set_link_underlay(", "fn pair_underlay(", "fn refresh_underlay(", "fn underlay_addrs_for(", "fn relay_urls("] {
            if body.contains(gone) {
                found.push(format!("{rel}: {gone}"));
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The body of `fn <name>(` in `text`: from its signature to the next
/// `    pub fn ` or `    fn ` at the same indent.
fn fn_body<'a>(text: &'a str, name: &str) -> &'a str {
    let start = text.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("no fn {name}"));
    let rest = &text[start + 3..];
    let end = ["\n    pub fn ", "\n    fn "].iter().filter_map(|n| rest.find(n)).min().unwrap_or(rest.len());
    &text[start..start + 3 + end]
}

/// "Which live owner route grants join t and s" is one iterator,
/// `Engine::live_route_grants_between`, which holds the precondition (both
/// in good standing, one mesh); "at what rank a route installs" is one rule,
/// `net::min_route_rank`. The install rank (`route_prefix_rank`) and the
/// overlay admission a grant gives (`route_relates`) read them and decide
/// nothing of their own, so the two can never disagree on which grants count.
#[test]
fn route_rank_and_route_admission_read_one_iterator_and_one_rank_rule() {
    let engine = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("crates/tunlion-access/src/engine.rs"));
    assert_eq!(engine.matches("fn live_route_grants_between").count(), 1);
    for name in ["route_prefix_rank", "route_relates"] {
        let body = fn_body(&engine, name);
        assert!(body.contains("live_route_grants_between("), "{name} reads the one iterator:\n{body}");
        for own in ["device_ok(", "shares_mesh(", "live_route_grant(", "self.objs", "EXIT_MIN_RANK", "is_exit()"] {
            assert!(!body.contains(own), "{name} decides `{own}` itself:\n{body}");
        }
    }
    assert!(fn_body(&engine, "route_relates").contains("min_route_rank("), "admission asks the install rank rule");
    let route = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("crates/filament-peerloop/src/mesh/route.rs"));
    assert!(fn_body(&route, "decide_route").contains("min_route_rank("), "the route decision asks the one rank rule");
    let net = tunlion_source_scan::workspace_read("crates/tunlion-access/src/net.rs");
    assert_eq!(net.matches("pub fn min_route_rank(").count(), 1);
    // The private list an exit never carries is one, in tunlion_access::net:
    // the client's carve-out re-exports it.
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel == "crates/tunlion-access/src/net.rs" || rel.contains("/tests/") || rel.contains("/target/") {
            continue;
        }
        let body = tunlion_source_scan::production(&text);
        assert!(!body.contains("\"192.168.0.0/16\"]"), "{rel}: a second private list; read tunlion_access::net::PRIVATE_V4");
        assert!(!body.contains("const PRIVATE_V4"), "{rel}: a second PRIVATE_V4");
    }
}

/// Whether this device installs kernel routes at all is a fact of THE route
/// decision (`RouteFacts::kernel_routes`, refused as `NoKernelRoute`), read
/// from the overlay itself (`is_userspace`) at each place a route is judged,
/// so the installer's userspace return never drops a route the decision
/// accepted, and the clients say why through the unusable rows.
#[test]
fn the_route_decision_knows_whether_this_device_installs_kernel_routes() {
    let route = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("crates/filament-peerloop/src/mesh/route.rs"));
    let decide = fn_body(&route, "decide_route");
    assert!(decide.contains("facts.kernel_routes"), "decide_route reads the plane:\n{decide}");
    for (rel, needle) in [
        ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", "kernel_routes: !l3.is_userspace()"),
        ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", "let kernel_routes = !l3.is_userspace();"),
        ("crates/filament-peerloop/src/recv/dispatch/phases/ctl.rs", "m.is_userspace().then_some(crate::mesh::route::ForwardBlock::Userspace)"),
    ] {
        let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        assert!(text.contains(needle), "{rel} judges routes without this device's plane (`{needle}`)");
    }
}

/// A router is shown to the person by THE naming rule
/// (`device_name::router_names` over `display_names`), which the daemon puts
/// beside each exit value (`l3.exits.labels`, `routes[].name`, the unusable
/// rows); no client row takes its name from the overlay label
/// (`mesh::l3_peer_name`), and every client shows an exit through
/// `api_types::exit_label`.
#[test]
fn routers_are_named_by_the_one_rule_in_every_client() {
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "desktop", "crates/tunlion-core"]) {
        if rel.contains("/tests/") || rel.contains("/target/") {
            continue;
        }
        let body = tunlion_source_scan::production(&text);
        assert!(!body.contains("l3_peer_name("), "{rel}: a client names a router by its overlay label");
    }
    let ctl = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("crates/filament-peerloop/src/recv/dispatch/phases/ctl.rs"));
    assert!(ctl.contains("device_name::router_names("), "the status names routers by the one rule");
    assert!(!ctl.contains("c.who"), "a status row shows a claim's overlay name");
    for rel in ["cli/src/status_cmd.rs", "desktop/popover/src/window_model.rs", "cli/src/api_types.rs"] {
        let body = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        assert!(body.contains("exit_label("), "{rel} shows exits without their names");
    }
}
