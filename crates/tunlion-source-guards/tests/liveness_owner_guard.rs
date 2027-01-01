//! A link's liveness has one owner: the link registry
//! (`filament-peerloop/src/link_manager/liveness/registry.rs`). It alone reads
//! a transport's own flags (`is_alive`, `is_dead`), through `carries` and
//! `writable`; everything else asks those, or the link's verdict
//! (`Conn::link_liveness`). When the registry gives a link up while its
//! transport still reads carrying (its session channel silent), it severs the
//! link in one place (`Conn::sever_silent`), so the two never disagree.
//!
//! Review 2027-01-01 (bug 2): ~25 readers asked the flags four different ways,
//! and l2/mod.rs handed sessions to a mux whose link the verdict called Down.

/// Production text of every Rust file under `scopes`, test modules cut.
fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

/// The owner, and the transport crate whose flags they are.
const OWNERS: &[&str] = &["crates/filament-peerloop/src/link_manager/liveness/registry.rs", "crates/filament-transport/"];

/// `file:line` of every direct flag read outside the owners. A `fn is_alive` or
/// `fn is_dead` that forwards to another transport (a handoff, the simulator's
/// model) is the flag itself, not a reader.
fn flag_reads(files: &[(String, String)]) -> Vec<String> {
    let mut hits = Vec::new();
    for (f, text) in files {
        if OWNERS.iter().any(|o| f.starts_with(o)) {
            continue;
        }
        let spans = tunlion_source_scan::fn_spans(text);
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if !code.contains(".is_alive()") && !code.contains(".is_dead()") {
                continue;
            }
            let in_flag_impl = tunlion_source_scan::enclosing_fn(&spans, i).is_some_and(|s| s.name == "is_alive" || s.name == "is_dead");
            if !in_flag_impl {
                hits.push(format!("{f}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    hits
}

#[test]
fn nothing_reads_a_transports_liveness_flags_but_the_registry() {
    let files = shipped(&["crates", "cli/src", "desktop"]);
    let hits = flag_reads(&files);
    assert!(
        hits.is_empty(),
        "ask link_manager::liveness::{{carries, writable}} or Conn::link_liveness, not the transport's flags:\n{}",
        hits.join("\n")
    );
}

#[test]
fn the_guard_sees_a_flag_read_and_spares_a_forwarding_impl() {
    let reader = "fn pick(t: &dyn Transport) -> bool {\n    t.is_alive() && !t.is_dead()\n}\n";
    assert_eq!(flag_reads(&[("crates/x/src/a.rs".into(), reader.into())]).len(), 1);
    let forward = "impl Transport for H {\n    fn is_alive(&self) -> bool {\n        self.current().is_alive()\n    }\n}\n";
    assert!(flag_reads(&[("crates/x/src/b.rs".into(), forward.into())]).is_empty());
    assert!(flag_reads(&[("crates/filament-transport/src/net.rs".into(), reader.into())]).is_empty());
}

/// The registry's give-up reaches the transport in one place: the silent
/// edge severs through the notified close, and nothing else severs a link.
#[test]
fn a_link_the_registry_gives_up_is_severed_in_one_place() {
    let files = shipped(&["crates/filament-peerloop/src", "cli/src"]);
    let mut callers = Vec::new();
    for (f, text) in &files {
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if code.contains("sever_after_notice(") && !code.contains("fn sever_after_notice(") {
                callers.push(format!("{f}:{}", i + 1));
            }
        }
    }
    assert!(
        callers.len() == 1 && callers[0].starts_with("crates/filament-peerloop/src/conn/heartbeat.rs:"),
        "a link is severed only by the registry's silent edge (Conn::sever_silent): {callers:?}"
    );
    let heartbeat = &files.iter().find(|(f, _)| f == "crates/filament-peerloop/src/conn/heartbeat.rs").expect("scanned").1;
    let observe = tunlion_source_scan::body_of(heartbeat, "pub fn observe_heartbeats(", "    }");
    assert!(observe.contains("self.sever_silent(&suspect);"), "every pass that observes verdicts severs what it gave up");
}
