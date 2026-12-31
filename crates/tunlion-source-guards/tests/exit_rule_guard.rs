//! "Is this prefix an exit" and "an exit needs rank 2" are each written once,
//! in tunlion-access (`net::is_exit_len`, `Prefix::is_exit`,
//! `net::EXIT_MIN_RANK`): the engine's answer rule, the route installer, the
//! owner ceremony, the CLI and the phone's core call them. A second copy (a
//! `len == 0` or `is_empty()` test on a route prefix, a literal rank 2 next to
//! an exit) fails here.
//!
//! Clients that hold a prefix as text (the desktop, the phone's Kotlin, the
//! std-only `api_types`) read the `exit` the core puts beside it in the JSON
//! (`access_gate::is_exit_cidr`). Deciding it from the text (`"0.0.0.0/0" |
//! "::/0"`, `ends_with("/0")`, a comparison with either literal) or adding a
//! second condition to the rule (`is_unspecified()` next to it) fails here,
//! in Rust under crates/, cli/src and desktop/, and in Kotlin under android/.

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

/// The exit rule decided from a prefix's text, or with a condition of its
/// own: a match on or comparison with an exit literal, a `/0` suffix test,
/// `is_unspecified()` beside the rule.
fn exit_text_copy(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or_default();
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let literal = ["\"0.0.0.0/0\"", "\"::/0\""].iter().any(|l| {
        [format!("=={l}"), format!("!={l}"), format!("{l}=="), format!("{l}!="), format!("{l}|"), format!("|{l}"), format!("{l}=>"), format!("{l}->")]
            .iter()
            .any(|f| compact.contains(f.as_str()))
    });
    let suffix = ["ends_with(\"/0\")", "endsWith(\"/0\")"].iter().any(|n| compact.contains(n));
    let extra = compact.contains("is_unspecified()") && ["is_exit_len(", ".is_exit()", "is_default_route("].iter().any(|n| compact.contains(n));
    literal || suffix || extra
}

/// Production Rust under `scopes` and Kotlin under android/, minus tests:
/// (file, line number, line) for each line `hit` flags.
fn text_copies(hit: fn(&str) -> bool) -> Vec<String> {
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel == HOME || rel.contains("/tests/") || rel.ends_with("_tests.rs") || rel.contains("/target/") {
            continue;
        }
        for (i, l) in tunlion_source_scan::production_keeping_lines(&text).lines().enumerate() {
            if hit(l) {
                hits.push(format!("{rel}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    for (rel, path) in tunlion_source_scan::workspace_files_with(&["android"], "kt") {
        if rel.contains("/test/") || rel.contains("/androidTest/") || rel.contains("/build/") {
            continue;
        }
        let Ok(text) = tunlion_source_scan::read_to_string(&path) else { continue };
        for (i, l) in text.lines().enumerate() {
            if hit(l) {
                hits.push(format!("{rel}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    hits
}

#[test]
fn no_client_decides_an_exit_from_its_text() {
    let hits = text_copies(exit_text_copy);
    assert!(hits.is_empty(), "an exit decided from a prefix's text, not the core's `exit`: {hits:#?}");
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

/// The text forms this guard replaced (audit 0.9.10 #2), each flagged; the
/// code that replaced them, and plain uses of an exit literal as a value,
/// are not.
#[test]
fn the_guard_sees_the_text_copies_it_replaced() {
    for old in [
        r#"    matches!(cidr.trim(), "0.0.0.0/0" | "::/0")"#,
        r#"    cidr.trim().ends_with("/0")"#,
        "    tunlion_access::net::is_exit_len(len) && net.is_unspecified()",
        r#"        if cidr == "0.0.0.0/0" {"#,
        r#"    val exit = cidr.endsWith("/0")"#,
        r#"        "::/0" -> true"#,
    ] {
        assert!(exit_text_copy(old), "{old}");
    }
    for ok in [
        r#"pub const EXIT_ROUTE: &str = "0.0.0.0/0";"#,
        "    let exit = tunlion_access::Prefix::new(net, len).is_some_and(|p| p.is_exit());",
        r#"    debug_assert!(!exit || net.is_unspecified(), "an installed prefix is normalized: {net}/{len}");"#,
        r#"    if !cidr.is_empty() && !exit && !out.iter().any(|o| o.cidr == cidr) {"#,
    ] {
        assert!(!exit_text_copy(ok), "{ok}");
    }
}
