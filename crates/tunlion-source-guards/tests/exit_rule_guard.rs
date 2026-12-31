//! "Is this prefix an exit" and "an exit needs rank 2" are each written once,
//! in tunlion-access (`net::is_exit_len`, `Prefix::is_exit`,
//! `net::EXIT_MIN_RANK`): the engine's answer rule, the route installer, the
//! owner ceremony, the CLI and the phone's core call them. A second copy (a
//! `len == 0` or `is_empty()` test on a route prefix, a literal rank 2 next to
//! an exit) fails here.

const HOME: &str = "crates/tunlion-access/src/net.rs";

/// `needle` in `code` as a whole word at its start (`p.is_empty()` but not
/// `by_prefix.is_empty()`).
fn has_word(code: &str, needle: &str) -> bool {
    code.match_indices(needle).any(|(i, _)| !code[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

fn exit_copy(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or_default();
    // `p.len() == 0` is the objects `Prefix` (a route's) on its own.
    if has_word(code, "p.len() == 0") {
        return true;
    }
    let zero = ["len == 0", "len() == 0", "prefix.is_empty()", "p.is_empty()", "len < 1"].iter().any(|n| has_word(code, n));
    let about_a_route = ["route(", "prefix", "exit", "default_route", "cidr", "parse_net"].iter().any(|n| code.to_lowercase().contains(n));
    // A literal rank 2 on a route's rank (`RouteFacts::rank`) or next to an exit.
    let rank = ["rank < 2", "rank >= 2", "rank > 1"].iter().any(|n| code.contains(n))
        && (code.contains("facts.rank") || code.to_lowercase().contains("exit"));
    (zero && about_a_route) || rank
}

#[test]
fn the_exit_rule_has_one_home() {
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel == HOME || rel.contains("/tests/") || rel.ends_with("_tests.rs") || rel.contains("/target/") {
            continue;
        }
        for (i, l) in tunlion_source_scan::production(&text).lines().enumerate() {
            if exit_copy(l) {
                hits.push(format!("{rel}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    assert!(hits.is_empty(), "the exit rule is written again outside {HOME}: {hits:#?}");
}

#[test]
fn the_guard_sees_the_copies_it_replaced() {
    for old in [
        "matches!(self, Asked::Route(p) if p.len == 0)",
        "let exit = |g: &Grant| matches!(&g.verb, GrantVerb::Route(p) if p.len() == 0);",
        r#"let word = if prefix.is_empty() { "exit" } else { "route" };"#,
        "        if facts.rank < 2 {",
        "Asked::Route(_) => answer.from == AnswerFrom::TargetOwner && (!req.verb.is_exit() || answer.rank >= 2),",
        "let exit = tunlion_lan::iface::parse_net(cidr).is_some_and(|(_, len)| len == 0);",
        "                let title = if p.len() == 0 {",
    ] {
        assert!(exit_copy(old), "{old}");
    }
    assert!(!exit_copy("if !prefix_ok && by_label.is_empty() && !by_prefix.is_empty() {"));
}
