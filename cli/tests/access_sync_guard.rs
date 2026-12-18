//! The app's core writes through `tunlion_client::tell_daemon_access_changed`.
//!
//! A command that writes the owner's signed objects to the access store tells
//! the daemon here afterwards (`membership_confirm::after_change`, which sends
//! access-sync, or a revocation sync), and the daemon rebuilds the loop's
//! store facts before it answers. A file that inserts signed objects in
//! production code and never tells the daemon leaves the daemon deciding on
//! the store as it was.

/// Files that insert signed objects in production code, with the way each
/// tells the daemon (the file must name it).
const WRITERS: &[(&str, &str)] = &[
    ("cli/src/owner_sign.rs", "after_change"),
    ("cli/src/owner_ceremony.rs", "after_change"),
    ("cli/src/roaming.rs", "after_change"),
    ("cli/src/pair_cmd.rs", "tell_daemon"),
    ("crates/tunlion-core/src/owner_action.rs", "tell_daemon_access_changed"),
    ("crates/tunlion-core/src/owner_ask.rs", "tell_daemon_access_changed"),
    ("crates/tunlion-core/src/owner_key.rs", "tell_daemon_access_changed"),
    ("cli/src/owner_proof.rs", "after_change"),
    ("cli/src/auth_keys.rs", "after_change"),
];

#[test]
fn a_file_that_writes_signed_objects_tells_the_daemon() {
    let mut writers = Vec::new();
    for (file, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates/tunlion-core/src"]) {
        if file.contains("tests") {
            continue;
        }
        let production = tunlion_source_scan::production_keeping_lines(&text);
        if production.contains(".insert_signed(") {
            writers.push((file, production));
        }
    }
    assert!(!writers.is_empty(), "the scan found no writer: it is not looking");
    for (file, production) in &writers {
        let way = WRITERS
            .iter()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file} inserts signed objects and is not listed: it must tell the daemon (membership_confirm::after_change) and be added to WRITERS"));
        assert!(production.contains(way.1), "{file} inserts signed objects and never calls {}", way.1);
    }
}
