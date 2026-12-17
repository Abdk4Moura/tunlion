//! One matcher for a typed device name. `device_name::key_named` (and
//! `name_matches`, which it is built on) is the only place a name is compared
//! with a device's name. The places that used to carry their own rule (the CLI
//! name resolver, the placement of a request on a link, the dial resolver) ask
//! it, so a name that one verb takes is taken by all of them.

/// Files that decide which device a typed name means.
const FILES: &[&str] = &[
    "cli/src/device_names.rs",
    "crates/filament-peerloop/src/link_manager.rs",
    "crates/filament-peerloop/src/mesh.rs",
];

/// Lines of `src` that compare a string ignoring case, with their numbers.
fn case_compares(src: &str) -> Vec<(usize, String)> {
    src.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//") && l.contains("eq_ignore_ascii_case("))
        .map(|(i, l)| (i + 1, l.trim().to_string()))
        .collect()
}

#[test]
fn no_name_is_compared_outside_the_one_matcher() {
    let mut seen = 0;
    for (f, src) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if !FILES.contains(&f.as_str()) {
            continue;
        }
        seen += 1;
        let hits = case_compares(&tunlion_source_scan::production(&src));
        assert!(hits.is_empty(), "{f} compares a name itself, ask device_name::name_matches or key_named: {hits:?}");
    }
    assert_eq!(seen, FILES.len(), "every guarded file was scanned");
}

/// The forgiving match (`match_key`) and the clash rule live in the one
/// resolver file; no other production file builds its own.
#[test]
fn the_forgiving_match_and_clash_rule_live_in_the_resolver() {
    let mut hits = Vec::new();
    for (f, src) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if f.starts_with("crates/tunlion-source-guards/") || f.ends_with("peerloop/src/device_name.rs") {
            continue;
        }
        for (n, l) in tunlion_source_scan::production(&src).lines().enumerate() {
            let t = l.trim_start();
            if !t.starts_with("//") && (l.contains("match_key(") || l.contains("fn names_two_keys")) && !t.starts_with("pub(crate) use") {
                hits.push(format!("{f}:{}: {}", n + 1, l.trim()));
            }
        }
    }
    assert!(hits.is_empty(), "the name rules belong to device_name.rs: {hits:#?}");
}

#[test]
fn the_guard_sees_a_private_comparison() {
    let src = "fn f(n: &str, peer: &str) -> bool {\n    n.eq_ignore_ascii_case(peer)\n}\n// n.eq_ignore_ascii_case(x)\n";
    assert_eq!(case_compares(src).len(), 1);
    let test_only = "fn f() {}\n#[cfg(test)]\nmod t {\n    fn g(a: &str) {\n        a.eq_ignore_ascii_case(\"x\");\n    }\n}\n";
    assert!(case_compares(&tunlion_source_scan::production(test_only)).is_empty());
}
