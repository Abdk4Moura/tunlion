//! One key, one relationship. A device whose `Enrol` this device applies is a
//! member, so the pairing held for its key is retired, in one place: the access
//! store's write paths. Every function there that appends objects to the log
//! calls `retire_pairings_of_new_enrols`, except the one that appends this
//! device's own history entries (never an `Enrol`).

const FILE: &str = "crates/filament-peerloop/src/access_store.rs";
const HOOK: &str = "retire_pairings_of_new_enrols(";
/// Appends only history entries.
const EXEMPT: &[&str] = &["append_history_with_caps"];

/// `(fn name, body)` for every function in `src` whose body appends to the log.
fn appenders(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim_start();
        let is_fn = t.starts_with("fn ") || t.starts_with("pub fn ") || t.starts_with("pub(crate) fn ");
        if is_fn && lines[i].starts_with("    ") && !lines[i].starts_with("     ") {
            let name = t.split("fn ").nth(1).and_then(|r| r.split(['(', '<']).next()).unwrap_or("").to_string();
            let mut j = i + 1;
            while j < lines.len() && lines[j] != "    }" {
                j += 1;
            }
            let body = lines[i..=j.min(lines.len() - 1)].join("\n");
            // Either form of the append: `append_object_log_as` names its
            // durability, and appends all the same.
            if body.contains("append_object_log(") || body.contains("append_object_log_as(") || body.contains("append_object_group(") {
                out.push((name, body));
            }
            i = j;
        }
        i += 1;
    }
    out
}

#[test]
fn every_access_store_write_path_retires_the_pairings_of_the_enrols_it_applies() {
    let (_, text) = tunlion_source_scan::workspace_sources(&["crates"])
        .into_iter()
        .find(|(rel, _)| rel == FILE)
        .expect("access_store.rs is scanned");
    let body = tunlion_source_scan::production_keeping_lines(&text);
    let found = appenders(&body);
    assert!(found.len() >= 4, "the scan saw {} appenders", found.len());
    let missing: Vec<&str> = found
        .iter()
        .filter(|(name, b)| !EXEMPT.contains(&name.as_str()) && !b.contains(HOOK))
        .map(|(n, _)| n.as_str())
        .collect();
    assert!(missing.is_empty(), "these write paths apply objects without {HOOK} {missing:?}");
}

#[test]
fn the_guard_sees_an_appender_without_the_hook() {
    let src = "impl X {\n    fn sneaky(&mut self) {\n        append_object_log(&p, &[]);\n    }\n}\n";
    let found = appenders(src);
    assert_eq!(found.len(), 1);
    assert!(!found[0].1.contains(HOOK));
    let batched = "impl X {\n    fn sneaky(&mut self) {\n        append_object_log_as(&p, &[], d);\n    }\n}\n";
    assert_eq!(appenders(batched).len(), 1, "an append that names its durability is an append");
}
