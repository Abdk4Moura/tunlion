//! One composed answer to "does this live session end now": `liveness::session_end`.
//!
//! Each serving loop (exec, pty, the mux's streams, mount, sync) used to ask the
//! host's record half (`live_session_cut`) and the engine's half separately,
//! and ordered the reasons its own way. They take `session_end` now. Allowed:
//! the host definitions and the composer itself. A new mount request asks it too
//! (`access::request_admission`).



#[test]
fn serving_loops_ask_the_composed_session_end() {
    let root = tunlion_source_scan::workspace_root();
    let allow = [
        "crates/filament-peerloop/src/liveness.rs",
        "crates/filament-peerloop/src/host.rs",
        "cli/src/host_impl.rs",
    ];
    let files: Vec<std::path::PathBuf> = tunlion_source_scan::workspace_files(&["cli/src", "crates"]).into_iter().filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("_tests.rs") && !rel.ends_with("/tests.rs")).map(|(_, p)| p).collect();
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if allow.contains(&rel.as_str()) {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in body.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if t.contains(".live_session_cut(") || t.contains("identity_state::live_session_cut(") {
                hits.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "ask liveness::session_end, not the half: {hits:#?}");
}
