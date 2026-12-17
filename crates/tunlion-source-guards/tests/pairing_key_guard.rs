//! A device is found by its key, not by a name. The one name-to-key step is the
//! resolver (`device_names::key_named`); the store's own files define the
//! lookups. Every other production use of a store lookup that takes or yields a
//! record name is a place a rename can break a pairing. The count of those
//! places may only go down: it is held per file in `name_lookups.baseline`, a
//! lower count must lower the baseline in the same commit, and a new file may
//! not appear in it.
//!
//! Regenerate after converting a site: `TUNLION_WRITE_BASELINE=1 cargo test -p
//! tunlion-source-guards --test pairing_key_guard`.

use std::collections::BTreeMap;

const LOOKUPS: &[&str] = &[
    "known_by_secret(",
    "devices_load(",
    "device_cert_for(",
    "device_cert_valid_for(",
    "device_record_exists(",
    "device_record_revoked(",
    "store_record_revoked(",
    "revoked_record_names(",
    "device_proves_key(",
];

/// Files that define the lookups or are the resolver.
const OWNERS: &[&str] = &[
    "crates/filament-peerloop/src/recv/store.rs",
    "crates/filament-peerloop/src/host.rs",
    "cli/src/device_names.rs",
    "cli/src/devices_store.rs",
];

const BASELINE: &str = "crates/tunlion-source-guards/name_lookups.baseline";

fn is_test_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || rel.contains("/tests/")
        || rel.contains("/store/tests")
        || rel.starts_with("crates/tunlion-source-guards/")
}

fn count(text: &str) -> usize {
    let body = tunlion_source_scan::production(text);
    body.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .map(|l| {
            LOOKUPS
                .iter()
                .map(|p| {
                    let defs = l.matches(&format!("fn {p}")).count();
                    l.matches(p).count().saturating_sub(defs)
                })
                .sum::<usize>()
        })
        .sum()
}

fn current() -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if OWNERS.contains(&rel.as_str()) || is_test_file(&rel) {
            continue;
        }
        let n = count(&text);
        if n > 0 {
            out.insert(rel, n);
        }
    }
    out
}

fn parse(text: &str) -> BTreeMap<String, usize> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (n, path) = l.split_once(' ')?;
            Some((path.trim().to_string(), n.parse().ok()?))
        })
        .collect()
}

#[test]
fn store_lookups_by_name_only_go_down() {
    let now = current();
    if std::env::var_os("TUNLION_WRITE_BASELINE").is_some() {
        let mut out = String::from("# Production uses of a store lookup keyed by a record name, per file. Only goes down.\n");
        for (path, n) in &now {
            out.push_str(&format!("{n} {path}\n"));
        }
        std::fs::write(tunlion_source_scan::workspace_root().join(BASELINE), out).unwrap();
        return;
    }
    let base = parse(&tunlion_source_scan::workspace_read(BASELINE));
    let mut problems = Vec::new();
    for (path, n) in &now {
        match base.get(path) {
            None => problems.push(format!("{path}: {n} new name lookup(s); find the device by key through the resolver")),
            Some(b) if n > b => problems.push(format!("{path}: {n} name lookups, baseline {b}")),
            Some(b) if n < b => problems.push(format!("{path}: {n} name lookups, baseline {b}; lower the baseline in this commit")),
            _ => {}
        }
    }
    for path in base.keys().filter(|p| !now.contains_key(*p)) {
        problems.push(format!("{path}: no name lookups left; remove it from the baseline"));
    }
    assert!(problems.is_empty(), "store lookups by name:\n{}", problems.join("\n"));
}

#[test]
fn the_counter_sees_a_lookup_and_skips_definitions_and_tests() {
    assert_eq!(count("fn f(h: &H) { h.devices_load(); h.known_by_secret(); }"), 2);
    assert_eq!(count("fn devices_load(&self) {}"), 0);
    assert_eq!(count("// h.devices_load();\nfn g() {}"), 0);
    assert_eq!(count("fn g() {}\n#[cfg(test)]\nmod t {\n    fn x(h: &H) { h.devices_load(); }\n}\n"), 0);
}
